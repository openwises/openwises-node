package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"

	"openwises/platform/internal/nodeconnectivity"
)

// Marketplace phase 2: the node's owner-managed settings. With every
// orders poll the agent also exchanges /instance/v1/node-config through
// the same hand-off directory:
//
//	node-config.json          agent: {"schema_version":1,"rev":N,"config":{...}}
//	                          (the centre document: plans, price table,
//	                          admin sign-in key), rewritten when it changes
//	node-config.applied.json  web: {"schema_version":1,"rev":N} once applied;
//	                          sent as applied_rev
//	usage.json                web: {"schema_version":1,"seats":[{"seat_ref",
//	                          "usage":{"claude":{"h5":40,"week":12,
//	                          "h5_reset":<unix s, optional>}}}]}, the
//	                          per-AI usage of main-site seats, sent while
//	                          at most 15 minutes old
//	workspaces.json           web: {"schema_version":1,"generated_at":N,
//	                          "host_keys":[…],"seats":[…]} — the cloud
//	                          workspace of each main-site seat (OpenWises
//	                          Desktop), sent as "workspaces" while at most
//	                          15 minutes old; a centre that refuses it
//	                          (400/413) gets the exchange again without it
//	                          and none for 30 minutes
//	ide-hosts.json            web: {"schema_version":1,"generated_at":N,
//	                          "hosts":["ide-<24 hex>",…]} — the cloud IDE
//	                          route label of each IDE user; sent as
//	                          "ide_hosts" while at most 15 minutes old so
//	                          the centre gives each one its public name
//	                          https://<label>.<zone> through this node's
//	                          tunnel; a centre that refuses it (400/413,
//	                          an older centre) gets the exchange again
//	                          without it and none for 30 minutes
//
// A centre without the endpoint (404) is asked again after 30 minutes;
// other failures back off 60 s -> 30 min. Orders are never affected.

// NodeConfigSender is the optional transport surface.
type NodeConfigSender interface {
	ExchangeNodeConfig(ctx context.Context, appliedRev int64, usage []connectivity.SeatUsage, workspaces *connectivity.SeatWorkspaces) (*connectivity.NodeConfigReply, error)
}

// NodeConfigIDESender also reports the node's IDE route labels
// (*connectivity.AgentTransport).
type NodeConfigIDESender interface {
	ExchangeNodeConfigIDE(ctx context.Context, appliedRev int64, usage []connectivity.SeatUsage, workspaces *connectivity.SeatWorkspaces, ideHosts []string) (*connectivity.NodeConfigReply, error)
}

const (
	nodeConfigName        = "node-config.json"
	nodeConfigAppliedName = "node-config.applied.json"
	nodeUsageName         = "usage.json"
	nodeWorkspacesName    = "workspaces.json"
	nodeIDEHostsName      = "ide-hosts.json"
	nodeUsageFresh        = 15 * 60
	nodeConfigMaxBackoff  = 1800
)

// appliedRev reads the web's applied revision (0 = none).
func (s *OrdersSync) appliedRev() int64 {
	raw, err := readLimited(filepath.Join(s.Dir, nodeConfigAppliedName), 4096)
	if err != nil {
		return 0
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d struct {
		SchemaVersion int   `json:"schema_version"`
		Rev           int64 `json:"rev"`
	}
	if dec.Decode(&d) != nil || d.SchemaVersion != 1 || d.Rev < 0 {
		return 0
	}
	return d.Rev
}

// seatUsage reads the web's usage report while fresh; an invalid file
// sends nothing.
func (s *OrdersSync) seatUsage() []connectivity.SeatUsage {
	path := filepath.Join(s.Dir, nodeUsageName)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || s.now()-float64(st.ModTime().UnixNano())/1e9 > nodeUsageFresh {
		return nil
	}
	raw, err := readLimited(path, 65536)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d struct {
		SchemaVersion int `json:"schema_version"`
		Seats         []struct {
			SeatRef string `json:"seat_ref"`
			Usage   map[string]struct {
				H5      int64 `json:"h5"`
				Week    int64 `json:"week"`
				H5Reset int64 `json:"h5_reset"`
			} `json:"usage"`
			// 1.0.15 (sent with cap seat_diag)
			SeatError json.RawMessage `json:"seat_error"`
			IDEDiag   json.RawMessage `json:"ide_diag"`
			// 1.0.24 (sent with cap seat_activity)
			LastActive *int64 `json:"last_active"`
			Conv24h    *int64 `json:"conv_24h"`
		} `json:"seats"`
	}
	if dec.Decode(&d) != nil || d.SchemaVersion != 1 || len(d.Seats) > connectivity.NodeConfigMaxUsage {
		return nil
	}
	out := []connectivity.SeatUsage{}
	seen := map[string]bool{}
	diag := map[string]connectivity.SeatDiag{}
	act := map[string]connectivity.SeatActivity{}
	defer func() { s.seatDiag, s.seatActivity = diag, act }()
	for _, x := range d.Seats {
		if x.LastActive != nil && x.Conv24h != nil {
			if a := (connectivity.SeatActivity{LastActive: *x.LastActive, Conv24h: *x.Conv24h}); a.Valid() {
				act[x.SeatRef] = a
			}
		}
		if len(x.SeatError) > 0 || len(x.IDEDiag) > 0 {
			diag[x.SeatRef] = connectivity.SeatDiag{SeatError: nullRaw(x.SeatError), IDEDiag: nullRaw(x.IDEDiag)}
		}
		u := connectivity.SeatUsage{SeatRef: x.SeatRef, Usage: map[string][2]int64{}}
		for f, v := range x.Usage {
			u.Usage[f] = [2]int64{v.H5, v.Week}
			// The centre takes a reset between now and now+6h: keep a
			// margin for clock skew, leave out anything else.
			if now := int64(s.now()); v.H5Reset >= now+60 && v.H5Reset <= now+6*3600-300 {
				if u.Reset == nil {
					u.Reset = map[string]int64{}
				}
				u.Reset[f] = v.H5Reset
			}
		}
		if !connectivity.ValidSeatUsage(u) || seen[u.SeatRef] {
			return nil
		}
		seen[u.SeatRef] = true
		out = append(out, u)
	}
	return out
}

// seatWorkspaces reads the web's workspace report while fresh; an
// invalid file sends nothing.
func (s *OrdersSync) seatWorkspaces() *connectivity.SeatWorkspaces {
	path := filepath.Join(s.Dir, nodeWorkspacesName)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || s.now()-float64(st.ModTime().UnixNano())/1e9 > nodeUsageFresh {
		return nil
	}
	raw, err := readLimited(path, 262144)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d struct {
		SchemaVersion int   `json:"schema_version"`
		GeneratedAt   int64 `json:"generated_at"`
		HostKeys      []struct {
			Type   string `json:"type"`
			SHA256 string `json:"sha256"`
		} `json:"host_keys"`
		Seats []struct {
			SeatRef string `json:"seat_ref"`
			SSH     struct {
				Host     string `json:"host"`
				Port     int64  `json:"port"`
				Username string `json:"username"`
			} `json:"ssh"`
			Fingerprint string          `json:"public_key_fingerprint"`
			Workspace   string          `json:"workspace"`
			Missing     []string        `json:"missing"`
			Storage     json.RawMessage `json:"storage"`
		} `json:"seats"`
		Disk json.RawMessage `json:"disk"`
	}
	if dec.Decode(&d) != nil || d.SchemaVersion != 1 || d.HostKeys == nil || d.Seats == nil {
		return nil
	}
	out := &connectivity.SeatWorkspaces{HostKeys: []connectivity.HostKey{}, Seats: []connectivity.SeatWorkspace{}}
	for _, k := range d.HostKeys {
		out.HostKeys = append(out.HostKeys, connectivity.HostKey{Type: k.Type, SHA256: k.SHA256})
	}
	for _, x := range d.Seats {
		missing := x.Missing
		if missing == nil {
			missing = []string{}
		}
		out.Seats = append(out.Seats, connectivity.SeatWorkspace{SeatRef: x.SeatRef, Host: x.SSH.Host, Port: x.SSH.Port, Username: x.SSH.Username,
			Fingerprint: x.Fingerprint, Workspace: x.Workspace, Missing: missing, Storage: wsStorage(x.Storage)})
	}
	out.Disk = wsDisk(d.Disk)
	if !connectivity.ValidSeatWorkspaces(out) {
		return nil
	}
	return out
}

// strictJSON decodes raw into v with no unknown key and no trailing data.
func strictJSON(raw json.RawMessage, v any) bool {
	if len(raw) == 0 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && !dec.More()
}

// wsStorage reads a seat's optional "storage" (node 1.0.32): exactly
// used/trash/quota/level, else nil (left out; the seat is still sent).
func wsStorage(raw json.RawMessage) *connectivity.SeatStorage {
	var v struct {
		Used  *int64  `json:"used"`
		Trash *int64  `json:"trash"`
		Quota *int64  `json:"quota"`
		Level *string `json:"level"`
	}
	if !strictJSON(raw, &v) || v.Used == nil || v.Trash == nil || v.Quota == nil || v.Level == nil {
		return nil
	}
	st := &connectivity.SeatStorage{Used: *v.Used, Trash: *v.Trash, Quota: *v.Quota, Level: *v.Level}
	if !st.Valid() {
		return nil
	}
	return st
}

// wsDisk reads the optional node "disk" (node 1.0.32): exactly
// total/free/nearly_full, else nil.
func wsDisk(raw json.RawMessage) *connectivity.WorkspaceDisk {
	var v struct {
		Total      *int64 `json:"total"`
		Free       *int64 `json:"free"`
		NearlyFull *bool  `json:"nearly_full"`
	}
	if !strictJSON(raw, &v) || v.Total == nil || v.Free == nil || v.NearlyFull == nil {
		return nil
	}
	d := &connectivity.WorkspaceDisk{Total: *v.Total, Free: *v.Free, NearlyFull: *v.NearlyFull}
	if !d.Valid() {
		return nil
	}
	return d
}

// ideHosts reads the web's IDE host report while fresh; a missing,
// stale or invalid file sends nothing (the centre keeps what it has).
func (s *OrdersSync) ideHosts() []string {
	path := filepath.Join(s.Dir, nodeIDEHostsName)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || s.now()-float64(st.ModTime().UnixNano())/1e9 > nodeUsageFresh {
		return nil
	}
	raw, err := readLimited(path, 8192)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d struct {
		SchemaVersion int      `json:"schema_version"`
		GeneratedAt   int64    `json:"generated_at"`
		Hosts         []string `json:"hosts"`
	}
	if dec.Decode(&d) != nil || d.SchemaVersion != 1 || d.Hosts == nil || !connectivity.ValidIDEHosts(d.Hosts) {
		return nil
	}
	return d.Hosts
}

// NodeConfigReleaseSender also reports the node's version and last
// automatic update (*connectivity.AgentTransport; release_source.go).
type NodeConfigReleaseSender interface {
	ExchangeNodeConfigFull(ctx context.Context, appliedRev int64, usage []connectivity.SeatUsage, workspaces *connectivity.SeatWorkspaces, ideHosts []string, release *connectivity.NodeRelease) (*connectivity.NodeConfigReply, error)
}

// NodeConfigExtraSender also sends the 1.0.15 additions.
type NodeConfigExtraSender interface {
	ExchangeNodeConfigExtra(ctx context.Context, appliedRev int64, usage []connectivity.SeatUsage, workspaces *connectivity.SeatWorkspaces, ideHosts []string, release *connectivity.NodeRelease, caps []string, extra connectivity.NodeConfigExtra) (*connectivity.NodeConfigReply, error)
}

// NodeConfigCapsSender also sends the node's caps (node 1.0.14).
type NodeConfigCapsSender interface {
	ExchangeNodeConfigCaps(ctx context.Context, appliedRev int64, usage []connectivity.SeatUsage, workspaces *connectivity.SeatWorkspaces, ideHosts []string, release *connectivity.NodeRelease, caps []string) (*connectivity.NodeConfigReply, error)
}

// exchange sends one node-config request, with the IDE hosts, the node
// release and the caps when the transport supports them.
func (s *OrdersSync) exchange(ctx context.Context, sender NodeConfigSender, applied int64, usage []connectivity.SeatUsage,
	ws *connectivity.SeatWorkspaces, ide []string, rel *connectivity.NodeRelease, caps []string) (*connectivity.NodeConfigReply, error) {
	if es, ok := sender.(NodeConfigExtraSender); ok && caps != nil {
		return es.ExchangeNodeConfigExtra(ctx, applied, usage, ws, ide, rel, caps, s.extra())
	}
	if cs, ok := sender.(NodeConfigCapsSender); ok && caps != nil {
		return cs.ExchangeNodeConfigCaps(ctx, applied, usage, ws, ide, rel, caps)
	}
	if rs, ok := sender.(NodeConfigReleaseSender); ok && rel != nil {
		return rs.ExchangeNodeConfigFull(ctx, applied, usage, ws, ide, rel)
	}
	if is, ok := sender.(NodeConfigIDESender); ok && ide != nil {
		return is.ExchangeNodeConfigIDE(ctx, applied, usage, ws, ide)
	}
	return sender.ExchangeNodeConfig(ctx, applied, usage, ws)
}

func refusedReport(err error) bool {
	var se *connectivity.StatusError
	return errors.As(err, &se) && (se.Status == 400 || se.Status == 413)
}

// syncNodeConfig runs one node-config exchange when due.
func (s *OrdersSync) syncNodeConfig(ctx context.Context) error {
	sender, ok := s.Sender.(NodeConfigSender)
	if !ok {
		return nil
	}
	now := s.now()
	if now < s.cfgNextTry {
		return nil
	}
	applied, usage := s.appliedRev(), s.seatUsage()
	resets := false
	for _, u := range usage {
		resets = resets || u.HasReset()
	}
	if resets && now < s.resetHoldUntil {
		usage, resets = connectivity.WithoutReset(usage), false
	}
	var ws *connectivity.SeatWorkspaces
	if now >= s.wsHoldUntil {
		ws = s.seatWorkspaces()
	}
	var ide []string
	if _, ok := sender.(NodeConfigIDESender); ok && now >= s.ideHoldUntil {
		ide = s.ideHosts()
	}
	var rel *connectivity.NodeRelease
	if _, ok := sender.(NodeConfigReleaseSender); ok && now >= s.relHoldUntil && s.Release != nil {
		rel = s.Release()
	}
	var caps []string
	if _, ok := sender.(NodeConfigCapsSender); ok && now >= s.capsHoldUntil {
		caps = s.updateCheckCaps()
		if _, ok := sender.(NodeConfigExtraSender); ok {
			caps = append(caps, connectivity.CapSeatPolicy, connectivity.CapUpstreamState, connectivity.CapUpstreamSpend, connectivity.CapSeatDiag, connectivity.CapRelayLegs)
			if s.Rebind != nil {
				caps = append(caps, connectivity.CapOwnerRebind)
			}
			caps = append(caps, s.seatIsolationCaps()...)
			caps = append(caps, connectivity.CapLatencyProbe, connectivity.CapSeatActivity, connectivity.CapRevokeRefunded)
		}
	}
	reply, err := s.exchange(ctx, sender, applied, usage, ws, ide, rel, caps)
	if err != nil && resets && refusedReport(err) {
		// A centre without "h5_reset" (before its 80% notice release):
		// drop the reset times first, the newest key.
		s.resetHoldUntil = now + nodeConfigMaxBackoff
		usage = connectivity.WithoutReset(usage)
		reply, err = s.exchange(ctx, sender, applied, usage, ws, ide, rel, caps)
	}
	if err != nil && caps != nil && refusedReport(err) {
		// A centre without caps (before its node 1.0.14 release): drop
		// the caps first, the newest key.
		s.capsHoldUntil = now + nodeConfigMaxBackoff
		caps = nil
		reply, err = s.exchange(ctx, sender, applied, usage, ws, ide, rel, nil)
	}
	if err != nil && rel != nil && refusedReport(err) {
		// An older centre: drop the newest report first.
		s.relHoldUntil = now + nodeConfigMaxBackoff
		reply, err = s.exchange(ctx, sender, applied, usage, ws, ide, nil, nil)
	}
	if err != nil && ide != nil && refusedReport(err) {
		// An older centre: drop the IDE report next.
		s.ideHoldUntil = now + nodeConfigMaxBackoff
		reply, err = s.exchange(ctx, sender, applied, usage, ws, nil, nil, nil)
	}
	if err != nil && ws != nil && refusedReport(err) {
		s.wsHoldUntil = now + nodeConfigMaxBackoff
		reply, err = s.exchange(ctx, sender, applied, usage, nil, nil, nil, nil)
	}
	if err != nil {
		var se *connectivity.StatusError
		if errors.As(err, &se) && se.Status == 404 {
			s.cfgFailures = 0
			s.cfgNextTry = now + nodeConfigMaxBackoff
			return nil
		}
		s.cfgFailures++
		s.cfgNextTry = now + math.Min(nodeConfigMaxBackoff, 60*math.Pow(2, float64(s.cfgFailures-1)))
		return err
	}
	s.cfgFailures, s.cfgNextTry = 0, 0
	if caps != nil && reply.RelaysSent {
		if err := s.writeRelays(reply.Relays); err != nil {
			return err
		}
	}
	if caps != nil {
		// the centre's acknowledgement of the 1.0.15 data (none = today's shape)
		s.accepts = map[string]bool{}
		for _, c := range reply.Accepts {
			s.accepts[c] = true
		}
	}
	if caps != nil && reply.UpdateCheckAt > 0 {
		s.handleUpdateCheck(reply.UpdateCheckAt)
	}
	if caps != nil && hasString(caps, connectivity.CapLatencyProbe) && reply.LatencyProbesSent {
		s.latency.update(reply.LatencyProbes, s.now())
	}
	if caps != nil && s.Rebind != nil && hasString(caps, connectivity.CapOwnerRebind) {
		if err := s.Rebind.Handle(reply); err != nil {
			return err
		}
	}
	if reply.Config == nil {
		return nil
	}
	cfg, err := reply.Config.MarshalJSON()
	if err != nil {
		return err
	}
	data := append([]byte(`{"schema_version":1,"rev":`+itoa(reply.Rev)+`,"config":`), cfg...)
	data = append(data, '}', '\n')
	if old, err := os.ReadFile(filepath.Join(s.Dir, nodeConfigName)); err == nil && bytes.Equal(old, data) {
		return nil
	}
	return s.writeHandoff(nodeConfigName, data)
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// 1.0.15: the instance web's upstream account report (upstream.json,
// {"schema_version":1,"generated_at":N,"upstream":[…]}), sent while at
// most 15 minutes old.
const nodeUpstreamName = "upstream.json"

func nullRaw(r json.RawMessage) json.RawMessage {
	if len(r) == 0 || string(bytes.TrimSpace(r)) == "null" {
		return nil
	}
	return r
}

// upstreamState reads upstream.json while fresh (nil: not sent).
func (s *OrdersSync) upstreamState() []connectivity.UpstreamRow {
	raw, err := readLimited(filepath.Join(s.Dir, nodeUpstreamName), 65536)
	if err != nil {
		return nil
	}
	var d struct {
		SchemaVersion int                        `json:"schema_version"`
		GeneratedAt   int64                      `json:"generated_at"`
		Upstream      []connectivity.UpstreamRow `json:"upstream"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&d) != nil || d.SchemaVersion != 1 || s.now()-float64(d.GeneratedAt) > nodeUsageFresh || d.Upstream == nil ||
		!connectivity.ValidUpstream(d.Upstream) {
		return nil
	}
	return d.Upstream
}

// extra is what a 1.0.15 exchange adds (seat diagnostics from the last
// usage read, the upstream report).
// Each part only after the centre's last reply accepted its cap (an older
// centre refuses unknown request keys with 400, which would cost the caps).
func (s *OrdersSync) extra() connectivity.NodeConfigExtra {
	var x connectivity.NodeConfigExtra
	if s.accepts[connectivity.CapUpstreamState] {
		x.Upstream = s.upstreamState()
		// 1.0.45: spend per account only to a centre that accepted it
		// (an older one refuses unknown upstream keys).
		x.UpstreamSpend = s.accepts[connectivity.CapUpstreamSpend]
	}
	if s.accepts[connectivity.CapSeatDiag] {
		x.SeatDiag = s.seatDiag
	}
	if s.Rebind != nil && s.accepts[connectivity.CapOwnerRebind] {
		x.RebindAck = s.Rebind.Ack()
	}
	if c, codes := s.seatIsolation(); c != "" && s.accepts[c] && len(codes) > 0 {
		x.SeatIsoCodes = codes
	}
	if s.accepts[connectivity.CapLatencyProbe] {
		x.Latency = s.latency.report()
	}
	if s.accepts[connectivity.CapSeatActivity] {
		x.SeatActivity = s.seatActivity
	}
	return x
}

// Seat isolation report (node 1.0.19): the root self-check writes
// <data dir>/node-update/seat-isolation.json every 10 minutes
// (openwises-seat-guard); the agent declares its result as a cap,
// seat_iso_ok or seat_iso_degraded, and its finding codes as
// "seat_iso_codes" only after the centre's reply accepted the cap (centre
// #169; older centres drop the unknown cap and refuse unknown keys).
// Missing: nothing; stale (> 1 hour): degraded with code selfcheck_stale.
const (
	seatIsolationName  = "seat-isolation.json"
	CapSeatIsoOK       = connectivity.CapSeatIsoOK
	CapSeatIsoDegraded = connectivity.CapSeatIsoDegraded
	seatIsolationFresh = 3600
)

// seatGuard returns the cap and the valid codes (deduplicated, at most
// 32) of a fresh report.
func (s *OrdersSync) seatGuard() (string, []string) {
	if s.UpdateDir == "" {
		return "", nil
	}
	raw, err := readLimited(filepath.Join(s.UpdateDir, seatIsolationName), 8192)
	if err != nil {
		return "", nil
	}
	var d struct {
		SchemaVersion int      `json:"schema_version"`
		At            int64    `json:"at"`
		Result        string   `json:"result"`
		Codes         []string `json:"codes"`
	}
	if json.Unmarshal(raw, &d) != nil || d.SchemaVersion != 1 {
		return "", nil
	}
	if s.now()-float64(d.At) > seatIsolationFresh {
		// the root self-check stopped running (its timer gone or broken):
		// a stale report is a seat-health finding, never silence (1.0.23)
		return CapSeatIsoDegraded, []string{"selfcheck_stale"}
	}
	codes := []string{}
	for _, c := range d.Codes {
		if len(codes) < connectivity.SeatIsoMaxCodes && connectivity.ValidSeatIsoCodes(append(append([]string{}, codes...), c)) {
			codes = append(codes, c)
		}
	}
	switch d.Result {
	case "ok":
		return CapSeatIsoOK, codes
	case "degraded":
		return CapSeatIsoDegraded, codes
	}
	return "", nil
}

func (s *OrdersSync) seatIsolationCaps() []string {
	if c, _ := s.seatIsolation(); c != "" {
		return []string{c}
	}
	return nil
}

// Route relays (speed plan 2b): relays.json in the hand-off directory,
// {"node":"<instance id>","relays":[{"id","url","ticket"}]} (0600); the
// instance web keeps idle legs to them (relay_legs.go there). An empty list
// turns the legs off.
const nodeRelaysName = "relays.json"

func (s *OrdersSync) writeRelays(list []connectivity.Relay) error {
	if list == nil {
		list = []connectivity.Relay{}
	}
	node := s.instanceID
	data, err := json.Marshal(map[string]any{"node": node, "relays": list})
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if old, err := os.ReadFile(filepath.Join(s.Dir, nodeRelaysName)); err == nil && bytes.Equal(old, data) {
		return nil
	}
	return s.writeHandoff(nodeRelaysName, data)
}

// ExchangeNowName is the web's request for an early exchange (1.0.18).
const ExchangeNowName = "exchange-now"

// ExchangeNowPollSeconds is how often the wait looks for it.
const ExchangeNowPollSeconds = 5.0

// exchangeNowMinGap keeps a busy web from turning it into a tight loop.
const exchangeNowMinGap = 10.0

// TakeExchangeNow removes the web's exchange-now marker and reports whether
// an early exchange is due (at most one per exchangeNowMinGap seconds).
func (s *OrdersSync) TakeExchangeNow() bool {
	path := filepath.Join(s.Dir, ExchangeNowName)
	if _, err := os.Lstat(path); err != nil {
		return false
	}
	now := s.now()
	s.mu.Lock()
	due := now-s.lastExchangeNow >= exchangeNowMinGap
	if due {
		s.lastExchangeNow = now
	}
	s.mu.Unlock()
	if !due {
		return false
	}
	_ = os.Remove(path)
	return true
}

// Seat gateway findings (node 1.0.41): the instance web's heal pass writes
// <orders dir>/seat-gateway.json (instanceweb.WriteSeatGatewayReport): codes
// "seat_gw_<finding>" while a seat's gateway address or key is wrong and
// "seat_gw_healed" for an hour after the node fixed one. They are reported
// with the seat health codes (cap seat_iso_degraded), which every centre
// since #169 takes without a release.
const seatGatewayReportName = "seat-gateway.json"

// seatGatewayCodes returns the fresh, well-formed codes (nil: none).
func (s *OrdersSync) seatGatewayCodes() []string {
	if s.Dir == "" {
		return nil
	}
	raw, err := readLimited(filepath.Join(s.Dir, seatGatewayReportName), 8192)
	if err != nil {
		return nil
	}
	var d struct {
		SchemaVersion int      `json:"schema_version"`
		GeneratedAt   int64    `json:"generated_at"`
		Codes         []string `json:"codes"`
	}
	if json.Unmarshal(raw, &d) != nil || d.SchemaVersion != 1 || s.now()-float64(d.GeneratedAt) > nodeUsageFresh {
		return nil
	}
	var out []string
	for _, c := range d.Codes {
		if strings.HasPrefix(c, "seat_gw_") && len(out) < 8 && connectivity.ValidSeatIsoCodes(append(append([]string{}, out...), c)) {
			out = append(out, c)
		}
	}
	return out
}

// seatIsolation is the seat health report: the root self-check result
// (seatGuard) plus the seat gateway findings, which make it degraded.
func (s *OrdersSync) seatIsolation() (string, []string) {
	c, codes := s.seatGuard()
	gw := s.seatGatewayCodes()
	if len(gw) == 0 {
		return c, codes
	}
	for _, g := range gw {
		if len(codes) < connectivity.SeatIsoMaxCodes && connectivity.ValidSeatIsoCodes(append(append([]string{}, codes...), g)) {
			codes = append(codes, g)
		}
	}
	return CapSeatIsoDegraded, codes
}
