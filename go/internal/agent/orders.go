package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/nodeconnectivity"
)

// orders.go — issue #39 phase B: paid seat orders bought through the
// platform checkout reach the instance. The agent polls the centre
// (POST /instance/v1/orders, its DPoP-bound access token) and shares
// one hand-off directory with the instance web process (config
// "orders_dir"; the web creates it, default
// <data dir>/platform-orders):
//
//	checkout.json        written by the agent after every successful poll:
//	                     {"schema_version":1,"available":bool,"url":"...",
//	                     "instance_id":"..."} (the web trusts it for 15 min)
//	<ref>.order.json     written by the agent: one paid, unacknowledged order
//	<ref>.applied.json   written by the web after applying it; the agent
//	                     acknowledges it on its next poll and removes both
//	                     files once the centre confirms
//	market.json          written by the web: main-site selling announcement
//	                     {"schema_version":1,"endpoint":"https://..."}, sent
//	                     with each poll while fresh (central marketplace)
//	<seat>.cancel.json   written by the web: a buyer's "cancel auto-renew";
//	                     sent as a cancel request, removed once the centre
//	                     accepted it (#39 phase C)
//
// Delivery is at-least-once: an order is rewritten while the centre
// still sends it and acknowledged only after the web applied it; the
// web applies idempotently (receipt = order ref). Files written as root
// take the directory's owner. Failures back off 60 s -> 600 s.

// OrdersPollSeconds is the run-mode poll interval.
const OrdersPollSeconds = 60

const (
	ordersCheckoutName = "checkout.json"
	ordersOrderSuffix  = ".order.json"
	ordersDoneSuffix   = ".applied.json"
	ordersCancelSuffix = ".cancel.json"
	ordersMaxAcks      = 50
)

// OrdersSender is the transport surface (*connectivity.AgentTransport).
type OrdersSender interface {
	ExchangeOrders(ctx context.Context, acks []connectivity.OrderAck, cancels []connectivity.OrderCancel) (*connectivity.OrdersReply, error)
}

// MarketSender is the optional transport surface that also announces
// main-site selling (*connectivity.AgentTransport).
type MarketSender interface {
	ExchangeOrdersMarket(ctx context.Context, acks []connectivity.OrderAck, cancels []connectivity.OrderCancel, endpoint string) (*connectivity.OrdersReply, error)
}

// ordersMarketName is the web's main-site selling announcement
// {"schema_version":1,"endpoint":"https://..."}; used while at most
// ordersMarketFresh old (the web rewrites it every scan).
const (
	ordersMarketName  = "market.json"
	ordersMarketFresh = 15 * 60
)

type ordersMarketDoc struct {
	SchemaVersion int    `json:"schema_version"`
	Endpoint      string `json:"endpoint"`
}

// marketEndpoint returns the web's announced endpoint ("" = none).
func (s *OrdersSync) marketEndpoint() string {
	path := filepath.Join(s.Dir, ordersMarketName)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || s.now()-float64(st.ModTime().UnixNano())/1e9 > ordersMarketFresh {
		return ""
	}
	raw, err := readLimited(path, 4096)
	if err != nil {
		return ""
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d ordersMarketDoc
	if dec.Decode(&d) != nil || d.SchemaVersion != 1 || !connectivity.ValidMarketEndpoint(d.Endpoint) {
		return ""
	}
	return d.Endpoint
}

// OrdersSync moves orders between the centre and the hand-off dir.
type OrdersSync struct {
	Dir    string
	Sender OrdersSender
	Clock  func() float64

	mu       sync.Mutex
	State    string
	failures int
	nextTry  float64
	// lastExchangeNow: the last early exchange on the web's request.
	lastExchangeNow float64
	// node-config exchange (nodeconfig.go), its own backoff.
	cfgFailures int
	cfgNextTry  float64
	// wsHoldUntil: a centre that refused the workspace report (400/413,
	// an older centre) is sent none until then.
	wsHoldUntil float64
	// ideHoldUntil: the same for the IDE host report.
	ideHoldUntil float64
	// Release reads the node version and last automatic update
	// (release_source.go); relHoldUntil as wsHoldUntil.
	Release      func() *connectivity.NodeRelease
	relHoldUntil float64
	// UpdateDir is <data dir>/node-update (updatecheck.go; "" = no
	// update_check cap); capsHoldUntil as wsHoldUntil.
	UpdateDir     string
	capsHoldUntil float64
	// seatDiag: seat_error / ide_diag per seat_ref from the last usage
	// read (1.0.15, cap seat_diag)
	seatDiag map[string]connectivity.SeatDiag
	// seatActivity: last_active / conv_24h per seat_ref from the last
	// usage read (1.0.24, cap seat_activity)
	seatActivity map[string]connectivity.SeatActivity
	// accepts: the caps the centre's last reply acknowledged (1.0.15)
	accepts map[string]bool
	// instanceID: this node's id from the last orders reply (relays.json)
	instanceID string
	// resetHoldUntil: a centre refused "h5_reset" in the usage report;
	// send {h5, week} only until then.
	resetHoldUntil float64
	// Rebind: the owner rebind (owner_rebind.go; nil = no cap)
	Rebind *OwnerRebinder
	// Latency probes (latency.go, 1.0.21); nil seams = system resolver
	// and a direct dial
	latency latencyState
}

func hasString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (s *OrdersSync) now() float64 {
	if s.Clock != nil {
		return s.Clock()
	}
	return float64(time.Now().UnixNano()) / 1e9
}

type ordersDone struct {
	SchemaVersion int    `json:"schema_version"`
	OrderRef      string `json:"order_ref"`
	State         string `json:"state"`
	AppliedAt     int64  `json:"applied_at"`
}

// pendingAcks reads the web's results (oldest names first, <= 50).
func (s *OrdersSync) pendingAcks() ([]connectivity.OrderAck, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ordersDoneSuffix) && e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	acks := []connectivity.OrderAck{}
	for _, name := range names {
		ref := strings.TrimSuffix(name, ordersDoneSuffix)
		if !connectivity.ValidOrderRef(ref) || len(acks) == ordersMaxAcks {
			continue
		}
		raw, err := readLimited(filepath.Join(s.Dir, name), 4096)
		if err != nil {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var d ordersDone
		if dec.Decode(&d) != nil || d.SchemaVersion != 1 || d.OrderRef != ref || !connectivity.ValidAckState(d.State) {
			continue
		}
		acks = append(acks, connectivity.OrderAck{Ref: ref, State: d.State})
	}
	return acks, nil
}

type ordersCancelDoc struct {
	SchemaVersion int    `json:"schema_version"`
	SeatRef       string `json:"seat_ref"`
	BuyerRef      string `json:"buyer_ref"`
	RequestedAt   int64  `json:"requested_at"`
}

// pendingCancels reads the web's cancel requests (<= 50, valid only).
func (s *OrdersSync) pendingCancels() []connectivity.OrderCancel {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil
	}
	out := []connectivity.OrderCancel{}
	for _, e := range entries {
		seat, ok := strings.CutSuffix(e.Name(), ordersCancelSuffix)
		if !ok || !e.Type().IsRegular() || !connectivity.ValidOrderRef(seat) || len(out) == ordersMaxAcks {
			continue
		}
		raw, err := readLimited(filepath.Join(s.Dir, e.Name()), 4096)
		if err != nil {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var d ordersCancelDoc
		if dec.Decode(&d) != nil || d.SchemaVersion != 1 || d.SeatRef != seat || !connectivity.ValidBuyerRef(d.BuyerRef) {
			continue
		}
		out = append(out, connectivity.OrderCancel{SeatRef: seat, BuyerRef: d.BuyerRef})
	}
	return out
}

func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errors.New("file too large")
	}
	return raw, nil
}

// writeHandoff writes data to name in the directory atomically (0600,
// owned like the directory).
func (s *OrdersSync) writeHandoff(name string, data []byte) error {
	tmp, err := os.CreateTemp(s.Dir, ".agent-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := chownLikeDir(tmp.Name(), s.Dir); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(s.Dir, name))
}

// Sync runs one poll when due. States: no_dir (the web has not created
// the directory), backoff, synced, failed.
func (s *OrdersSync) Sync(ctx context.Context) error {
	if !s.mu.TryLock() {
		return nil
	}
	defer s.mu.Unlock()
	if st, err := os.Stat(s.Dir); err != nil || !st.IsDir() {
		s.State = "no_dir"
		return nil
	}
	now := s.now()
	if now < s.nextTry {
		s.State = "backoff"
		return nil
	}
	acks, err := s.pendingAcks()
	if err != nil {
		return err
	}
	cancels := s.pendingCancels()
	var reply *connectivity.OrdersReply
	if ms, ok := s.Sender.(MarketSender); ok {
		reply, err = ms.ExchangeOrdersMarket(ctx, acks, cancels, s.marketEndpoint())
	} else {
		reply, err = s.Sender.ExchangeOrders(ctx, acks, cancels)
	}
	if err != nil {
		s.failures++
		s.nextTry = now + math.Min(600, 60*math.Pow(2, float64(s.failures-1)))
		s.State = "failed"
		if s.Rebind != nil && s.Rebind.PendingGrant() {
			// owner rebind window (1.0.20): the orders exchange needs the
			// node's own access, which the transfer ended; the node-config
			// exchange runs on the kept new-owner grant and is the only way
			// the rebind token arrives
			_ = s.syncNodeConfig(ctx)
		}
		return err
	}
	s.failures, s.nextTry = 0, 0
	for _, ref := range reply.Acked {
		_ = os.Remove(filepath.Join(s.Dir, ref+ordersOrderSuffix))
		_ = os.Remove(filepath.Join(s.Dir, ref+ordersDoneSuffix))
	}
	for _, seat := range reply.Cancels {
		_ = os.Remove(filepath.Join(s.Dir, seat+ordersCancelSuffix))
	}
	var firstErr error
	for _, o := range reply.Orders {
		if _, err := os.Stat(filepath.Join(s.Dir, o.OrderRef+ordersDoneSuffix)); err == nil {
			continue // applied; acknowledged on the next poll
		}
		data, _ := json.Marshal(o)
		data = append(data, '\n')
		name := o.OrderRef + ordersOrderSuffix
		if old, err := os.ReadFile(filepath.Join(s.Dir, name)); err == nil && bytes.Equal(old, data) {
			continue
		}
		if err := s.writeHandoff(name, data); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	s.instanceID = reply.InstanceID
	doc, _ := json.Marshal(map[string]any{"schema_version": 1, "available": reply.Available, "url": reply.URL, "instance_id": reply.InstanceID})
	if err := s.writeHandoff(ordersCheckoutName, append(doc, '\n')); err != nil && firstErr == nil {
		firstErr = err
	}
	if firstErr != nil {
		s.State = "failed"
		return fmt.Errorf("orders hand-off: %w", firstErr)
	}
	s.State = "synced"
	// Marketplace phase 2: node settings; failures never touch orders.
	_ = s.syncNodeConfig(ctx)
	return nil
}

// CurrentState reports the last state ("" before the first attempt).
func (s *OrdersSync) CurrentState() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.State
}

// Run polls every OrdersPollSeconds until stop closes.
func (s *OrdersSync) Run(ctx context.Context, stop <-chan struct{}, wait WaitFunc) {
	for {
		_ = s.Sync(ctx)
		if wait(stop, OrdersPollSeconds) || ctx.Err() != nil {
			return
		}
	}
}
