package connectivity

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// OrdersPath is the issue #39 phase B paid seat order delivery
// endpoint (centre seatcheckout). Same authentication as the heartbeat
// and /instance/v1/offers: the DPoP-bound access token, a fresh proof
// per request.
const OrdersPath = "/instance/v1/orders"

// OrderAck acknowledges one applied order (State: applied |
// paid_review | duplicate | rejected).
type OrderAck struct{ Ref, State string }

// OrderCancel is a buyer's "cancel auto-renew" request for a seat.
type OrderCancel struct{ SeatRef, BuyerRef string }

// SeatOrder is one centre delivery (the wire object; JSON names are the
// wire names, also used for the instance hand-off file). Kind: grant
// (paid period up to PeriodEnd) | revoke | cancel_renewal.
type SeatOrder struct {
	OrderRef   string `json:"order_ref"`
	Kind       string `json:"kind"`
	SeatRef    string `json:"seat_ref"`
	OfferID    int64  `json:"offer_id"`
	PlanID     int64  `json:"plan_id"`
	Seats      int64  `json:"seats"`
	Period     string `json:"period"`
	BuyerRef   string `json:"buyer_ref"`
	PriceMinor int64  `json:"price_minor"`
	Currency   string `json:"currency"`
	PaidAt     int64  `json:"paid_at"`
	PeriodEnd  int64  `json:"period_end"`
	// Market is present on main-site seats only (central marketplace
	// phase 1): the per-seat key-link secret. Sent by the centre only to
	// polls that announced market support.
	Market *SeatMarket `json:"market,omitempty"`
	// Refunded (revoke only, agent for node 1.0.27): the centre refunded the
	// buyer. Optional on the wire (older centres never send it); absent or
	// false means the seat ended without a refund (instance shows 已结束).
	Refunded bool `json:"refunded,omitempty"`
}

// SeatMarket is the market part of a delivery.
type SeatMarket struct {
	Secret string `json:"secret"`
	// Manual: a seat assigned by the platform admin or the node owner
	// without payment (centre seatcheckout/manual.go): a zero-price grant
	// that is a seat of its own, not a grace period.
	Manual bool `json:"manual,omitempty"`
}

// OrdersReply is the validated response.
type OrdersReply struct {
	InstanceID string
	Acked      []string
	Cancels    []string
	Available  bool
	URL        string
	Orders     []SeatOrder
}

var (
	orderRefRe   = regexp.MustCompile(`^sco_[0-9a-f]{32}$`)
	buyerRefRe   = regexp.MustCompile(`^[A-Za-z0-9._:@-]{1,64}$`)
	currency3Re  = regexp.MustCompile(`^[A-Z]{3}$`)
	secret64Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ackStates    = map[string]bool{"applied": true, "paid_review": true, "duplicate": true, "rejected": true, "revoked": true}
	orderKinds   = map[string]bool{"grant": true, "revoke": true, "cancel_renewal": true}
	orderKeys    = []string{"buyer_ref", "currency", "kind", "offer_id", "order_ref", "paid_at", "period", "period_end", "plan_id", "price_minor", "seat_ref", "seats"}
	checkoutKeys = []string{"available", "url"}
	// orderKeysMarket: orderKeys plus "market" (sorted).
	orderKeysMarket = []string{"buyer_ref", "currency", "kind", "market", "offer_id", "order_ref", "paid_at", "period", "period_end", "plan_id", "price_minor", "seat_ref", "seats"}
)

// ValidOrderRef reports whether ref is a centre order reference.
func ValidOrderRef(ref string) bool { return orderRefRe.MatchString(ref) }

// ValidPeriod reports whether p is an offer billing period: month,
// half_year (6 months, #39 follow-up) or year.
func ValidPeriod(p string) bool { return p == "month" || p == "half_year" || p == "year" }

// ValidBuyerRef reports whether b is a buyer reference.
func ValidBuyerRef(b string) bool { return buyerRefRe.MatchString(b) }

// ValidAckState reports whether s is an acknowledgement state.
func ValidAckState(s string) bool { return ackStates[s] }

func keysExactly(r *Record, want []string) bool {
	got := r.Keys()
	if len(got) != len(want) {
		return false
	}
	sort.Strings(got)
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// withKey is keys plus k, sorted (keysExactly compares sorted lists).
func withKey(keys []string, k string) []string {
	out := append(append([]string(nil), keys...), k)
	sort.Strings(out)
	return out
}

func parseSeatOrder(v any) (SeatOrder, bool) {
	r, ok := v.(*Record)
	if !ok {
		return SeatOrder{}, false
	}
	var o SeatOrder
	keys, keysMarket := orderKeys, orderKeysMarket
	if r.Has("refunded") {
		// the one optional order key (revoke only, checked below)
		v, ok := r.Bool("refunded")
		if !ok {
			return SeatOrder{}, false
		}
		o.Refunded = v
		keys, keysMarket = withKey(orderKeys, "refunded"), withKey(orderKeysMarket, "refunded")
	}
	if mv, has := r.Get("market"); has {
		m, ok := mv.(*Record)
		if !ok || !(keysExactly(m, []string{"secret"}) || keysExactly(m, []string{"manual", "secret"})) || !keysExactly(r, keysMarket) {
			return SeatOrder{}, false
		}
		secret, ok := m.Str("secret")
		if !ok || !secret64Re.MatchString(secret) {
			return SeatOrder{}, false
		}
		o.Market = &SeatMarket{Secret: secret}
		if m.Has("manual") {
			if v, ok := m.Bool("manual"); !ok || !v {
				return SeatOrder{}, false
			}
			o.Market.Manual = true
		}
	} else if !keysExactly(r, keys) {
		return SeatOrder{}, false
	}
	var oks [12]bool
	o.Kind, oks[9] = r.Str("kind")
	o.SeatRef, oks[10] = r.Str("seat_ref")
	o.PeriodEnd, oks[11] = r.Int("period_end")
	o.OrderRef, oks[0] = r.Str("order_ref")
	o.OfferID, oks[1] = r.Int("offer_id")
	o.PlanID, oks[2] = r.Int("plan_id")
	o.Seats, oks[3] = r.Int("seats")
	o.Period, oks[4] = r.Str("period")
	o.BuyerRef, oks[5] = r.Str("buyer_ref")
	o.PriceMinor, oks[6] = r.Int("price_minor")
	o.Currency, oks[7] = r.Str("currency")
	o.PaidAt, oks[8] = r.Int("paid_at")
	for _, b := range oks {
		if !b {
			return SeatOrder{}, false
		}
	}
	if !orderRefRe.MatchString(o.OrderRef) || !orderRefRe.MatchString(o.SeatRef) || !orderKinds[o.Kind] || o.PeriodEnd < 0 || o.OfferID < 1 || o.PlanID < 1 || o.Seats < 1 || o.PriceMinor < 0 ||
		!ValidPeriod(o.Period) || !buyerRefRe.MatchString(o.BuyerRef) || !currency3Re.MatchString(o.Currency) || o.PaidAt < 0 {
		return SeatOrder{}, false
	}
	if o.Market != nil && o.Market.Manual && o.PriceMinor != 0 {
		return SeatOrder{}, false
	}
	if r.Has("refunded") && o.Kind != "revoke" {
		return SeatOrder{}, false
	}
	return o, true
}

// ExchangeOrders sends acks and buyer cancel requests (<= 50 each,
// validated) and returns the centre's unacknowledged deliveries of this
// instance, the accepted cancels, plus whether
// platform checkout is available. Any unexpected response shape is an
// error (nothing is applied from it). It never changes the credential
// record except through the shared DPoP nonce challenge handling.
func (t *AgentTransport) ExchangeOrders(ctx context.Context, acks []OrderAck, cancels []OrderCancel) (*OrdersReply, error) {
	return t.ExchangeOrdersMarket(ctx, acks, cancels, "")
}

// ValidMarketEndpoint reports whether ep may be announced: https, a
// host, no credentials, query or fragment, <= 300 bytes.
func ValidMarketEndpoint(ep string) bool {
	if len(ep) > 300 {
		return false
	}
	u, err := url.Parse(ep)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && !u.ForceQuery
}

// ExchangeOrdersMarket is ExchangeOrders that also announces main-site
// selling ("market":{"endpoint":ep}) when ep != "" (central marketplace
// phase 1); only such polls receive main-site seats.
func (t *AgentTransport) ExchangeOrdersMarket(ctx context.Context, acks []OrderAck, cancels []OrderCancel, ep string) (*OrdersReply, error) {
	if err := t.Gate(); err != nil {
		return nil, err
	}
	if ep != "" && !ValidMarketEndpoint(ep) {
		return nil, fmt.Errorf("%w: invalid market endpoint", ErrCredentials)
	}
	if len(acks) > 50 || len(cancels) > 50 {
		return nil, fmt.Errorf("%w: too many acks", ErrCredentials)
	}
	cancelList := []any{}
	sentCancel := map[string]bool{}
	for _, c := range cancels {
		if !orderRefRe.MatchString(c.SeatRef) || !buyerRefRe.MatchString(c.BuyerRef) || sentCancel[c.SeatRef] {
			return nil, fmt.Errorf("%w: invalid cancel", ErrCredentials)
		}
		sentCancel[c.SeatRef] = true
		cancelList = append(cancelList, map[string]any{"seat_ref": c.SeatRef, "buyer_ref": c.BuyerRef})
	}
	list := []any{}
	seen := map[string]bool{}
	for _, a := range acks {
		if !orderRefRe.MatchString(a.Ref) || !ackStates[a.State] || seen[a.Ref] {
			return nil, fmt.Errorf("%w: invalid ack", ErrCredentials)
		}
		seen[a.Ref] = true
		list = append(list, map[string]any{"order_ref": a.Ref, "state": a.State})
	}
	var reply *OrdersReply
	err := t.Credentials.Locked(func() error {
		rec, err := t.Credentials.Read()
		if err != nil {
			return err
		}
		phase, _ := rec.Str("phase")
		if phase != "ready" {
			return fmt.Errorf("%w: ready record required", ErrCredentials)
		}
		expiresAt, ok := rec.Int("access_expires_at")
		nowMs := int64(t.Credentials.Clock() * 1000)
		if !ok || expiresAt <= nowMs {
			return fmt.Errorf("%w: unexpired access required", ErrCredentials)
		}
		payload := map[string]any{
			"schema_version": int64(1),
			"instance_id":    t.Credentials.Binding.InstanceID,
			"acks":           list,
			"cancels":        cancelList,
		}
		if ep != "" {
			// "manual": this release applies manually assigned seats
			// (the centre sends them only to polls that say so).
			payload["market"] = map[string]any{"endpoint": ep, "manual": true}
		}
		access, _ := rec.Str("access")
		value, err := t.Request(ctx, rec, OrdersPath, payload, &access)
		if err != nil {
			return err
		}
		body, ok := value.(*Record)
		if !ok || !keysExactly(body, []string{"acked", "cancels", "checkout", "orders"}) {
			return fmt.Errorf("%w: orders response shape required", ErrCredentials)
		}
		out := &OrdersReply{InstanceID: t.Credentials.Binding.InstanceID}
		ackedRaw, ok1 := body.Get("acked")
		ackedList, ok2 := ackedRaw.([]any)
		if !ok1 || !ok2 {
			return fmt.Errorf("%w: orders acked required", ErrCredentials)
		}
		for _, v := range ackedList {
			ref, ok := v.(string)
			if !ok || !seen[ref] {
				return fmt.Errorf("%w: orders acked mismatch", ErrCredentials)
			}
			out.Acked = append(out.Acked, ref)
		}
		cancRaw, _ := body.Get("cancels")
		cancList, ok := cancRaw.([]any)
		if !ok {
			return fmt.Errorf("%w: orders cancels required", ErrCredentials)
		}
		for _, v := range cancList {
			ref, ok := v.(string)
			if !ok || !sentCancel[ref] {
				return fmt.Errorf("%w: orders cancels mismatch", ErrCredentials)
			}
			out.Cancels = append(out.Cancels, ref)
		}
		coRaw, _ := body.Get("checkout")
		co, ok := coRaw.(*Record)
		if !ok || !keysExactly(co, checkoutKeys) {
			return fmt.Errorf("%w: orders checkout required", ErrCredentials)
		}
		avail, ok1 := co.Bool("available")
		u, ok2 := co.Str("url")
		if !ok1 || !ok2 || (avail && !strings.HasPrefix(u, "https://")) {
			return fmt.Errorf("%w: orders checkout required", ErrCredentials)
		}
		out.Available, out.URL = avail, u
		ordersRaw, _ := body.Get("orders")
		orders, ok := ordersRaw.([]any)
		if !ok || len(orders) > 10 {
			return fmt.Errorf("%w: orders list required", ErrCredentials)
		}
		for _, v := range orders {
			o, ok := parseSeatOrder(v)
			if !ok {
				return fmt.Errorf("%w: order shape required", ErrCredentials)
			}
			out.Orders = append(out.Orders, o)
		}
		reply = out
		return nil
	})
	return reply, err
}
