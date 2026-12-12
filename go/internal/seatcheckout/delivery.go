package seatcheckout

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/payouts"
)

// OrdersPath is the instance-channel delivery endpoint.
//
// Wire (POST, DPoP-bound instance access token, scope
// license:heartbeat, the same authentication as /instance/v1/offers):
//
//	request  {"schema_version":1,"instance_id":"<id>",
//	          "acks":[{"order_ref":"sco_<32 hex>","state":"applied"}, ...],
//	          "cancels":[{"seat_ref":"sco_...","buyer_ref":"17"}, ...]}
//	response {"acked":["sco_..."],
//	          "cancels":["sco_..."],
//	          "checkout":{"available":true,"url":"https://openwises.com/seat-checkout"},
//	          "orders":[{"order_ref":"sco_...","kind":"grant","seat_ref":"sco_...",
//	                     "offer_id":2,"plan_id":2,"seats":1,"period":"month",
//	                     "buyer_ref":"17","price_minor":2250,"currency":"USD",
//	                     "paid_at":1762800000,"period_end":1765392000}, ...]}
//
// orders are deliveries: kind grant (a paid invoice: access up to
// period_end), revoke (full refund / lost dispute: end the seat now)
// or cancel_renewal (auto-renew stopped: the seat ends at period_end).
// A grant with price_minor 0 is a grace period after a failed renewal
// payment (lifecycle.go): access up to period_end = the grace end, no
// payment.
// order_ref is the delivery ref (the instance's receipt id), seat_ref
// the seat (subscription). Deliveries of this instance not yet
// acknowledged are sent oldest first, <= MaxDeliver per response, on
// every poll until acknowledged (at-least-once). acks (<= MaxAcks)
// carry the instance outcome (applied | paid_review | duplicate |
// rejected | revoked); "acked" lists the refs now acknowledged (also
// when they already were). cancels (<= MaxAcks, optional key) are
// buyers' "cancel auto-renew" requests checked against this
// instance's seats; "cancels" lists the seat refs accepted (renewal
// stopped or being stopped), so the agent can drop its request files.
//
// Marketplace (market.go): the request may carry
// "market":{"endpoint":"https://<gateway>"} (the node takes main-site
// seats); only such a poll receives main-site seats' deliveries, each
// with an extra "market":{"secret":"<64 hex>"} (the key-link secret).
const OrdersPath = "/instance/v1/orders"

// Limits.
const (
	MaxAcks    = 50
	MaxDeliver = 10
)

// Delivery kinds.
const (
	KindGrant         = "grant"
	KindRevoke        = "revoke"
	KindCancelRenewal = "cancel_renewal"
)

// AckStates are the instance outcomes an ack may carry.
var AckStates = map[string]bool{"applied": true, "paid_review": true, "duplicate": true, "rejected": true, "revoked": true}

// Ack is one acknowledgement.
type Ack struct{ Ref, State string }

// Cancel is one buyer request to stop a seat's auto-renewal.
type Cancel struct{ SeatRef, BuyerRef string }

// OrdersRequest is one validated poll.
type OrdersRequest struct {
	InstanceID string
	Acks       []Ack
	Cancels    []Cancel
	// Market is the optional market announcement (market.go); nil =
	// this agent/instance cannot take main-site seats.
	Market *MarketInfo
}

// ErrBadOrdersRequest is every shape refusal (400 invalid_request).
var ErrBadOrdersRequest = errors.New("invalid_request")

func asInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	}
	return 0, false
}

func pairList(v any, a, b string, valid func(x, y string) bool) ([][2]string, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > MaxAcks {
		return nil, false
	}
	out := [][2]string{}
	seen := map[string]bool{}
	for _, raw := range list {
		obj, ok := raw.(map[string]any)
		if !ok || len(obj) != 2 {
			return nil, false
		}
		x, ok1 := obj[a].(string)
		y, ok2 := obj[b].(string)
		if !ok1 || !ok2 || !valid(x, y) || seen[x] {
			return nil, false
		}
		seen[x] = true
		out = append(out, [2]string{x, y})
	}
	return out, true
}

// CapRevokeRefunded is the agent cap (node-config caps, node 1.0.27)
// for the optional "refunded" key of revoke orders.
const CapRevokeRefunded = "revoke_refunded"

// ParseOrders validates a request body (exact keys; "cancels" optional).
func ParseOrders(body map[string]any) (*OrdersRequest, error) {
	_, hasCancels := body["cancels"]
	_, hasMarket := body["market"]
	optional := 0
	if hasCancels {
		optional++
	}
	if hasMarket {
		optional++
	}
	if len(body) != 3+optional {
		return nil, ErrBadOrdersRequest
	}
	if v, ok := asInt(body["schema_version"]); !ok || v != 1 {
		return nil, ErrBadOrdersRequest
	}
	id, ok := body["instance_id"].(string)
	if !ok || !instanceIDRe.MatchString(id) {
		return nil, ErrBadOrdersRequest
	}
	acks, ok := pairList(body["acks"], "order_ref", "state", func(ref, st string) bool { return ValidOrderRef(ref) && AckStates[st] })
	if !ok {
		return nil, ErrBadOrdersRequest
	}
	req := &OrdersRequest{InstanceID: id, Acks: []Ack{}, Cancels: []Cancel{}}
	for _, p := range acks {
		req.Acks = append(req.Acks, Ack{Ref: p[0], State: p[1]})
	}
	if hasCancels {
		cancels, ok := pairList(body["cancels"], "seat_ref", "buyer_ref", func(ref, buyer string) bool {
			return ValidOrderRef(ref) && buyerRefRe.MatchString(buyer)
		})
		if !ok {
			return nil, ErrBadOrdersRequest
		}
		for _, p := range cancels {
			req.Cancels = append(req.Cancels, Cancel{SeatRef: p[0], BuyerRef: p[1]})
		}
	}
	if hasMarket {
		m, ok := parseMarket(body["market"])
		if !ok {
			return nil, ErrBadOrdersRequest
		}
		req.Market = m
	}
	return req, nil
}

// ChannelConn is the write surface inside the authorization
// transaction (identity.Conn).
type ChannelConn interface {
	Exec(query string, args ...any) (int64, error)
	Query(query string, args ...any) ([]*identity.Row, error)
}

// Channel configures the delivery endpoint.
type Channel struct {
	// CheckoutURL is the browser checkout page (<origin>/seat-checkout).
	CheckoutURL string
	// Available reports whether platform checkout is open (key file).
	Available func() bool
	// After runs after a committed exchange that queued Stripe calls
	// (buyer cancels); nil = left to the worker pass.
	After func()
}

// Exchange applies req's acks and cancel requests and returns the
// response value for the authenticated instance at now. It runs inside
// the authorization transaction; it makes no network calls (queued
// Stripe calls run in After / the worker pass). queued reports
// whether After should run.
func (ch *Channel) Exchange(c ChannelConn, req *OrdersRequest, now int64) (map[string]any, bool, error) {
	acked := []any{}
	for _, a := range req.Acks {
		if _, err := c.Exec(`UPDATE seat_deliveries SET acked_at=?,ack_state=? WHERE delivery_ref=? AND instance_id=? AND acked_at=0`,
			now, a.State, a.Ref, req.InstanceID); err != nil {
			return nil, false, err
		}
		rows, err := c.Query(`SELECT acked_at FROM seat_deliveries WHERE delivery_ref=? AND instance_id=?`, a.Ref, req.InstanceID)
		if err != nil {
			return nil, false, err
		}
		if len(rows) == 1 && rows[0].Int("acked_at") > 0 {
			acked = append(acked, a.Ref)
		}
	}
	cancels := []any{}
	queued := false
	for _, cr := range req.Cancels {
		q, err := requestCancel(context.Background(), channelCancel{c}, cr.SeatRef, req.InstanceID, cr.BuyerRef, now)
		if errors.Is(err, ErrNoSeat) {
			continue // not this instance's / buyer's seat
		}
		if err != nil {
			return nil, false, err
		}
		queued = queued || q
		cancels = append(cancels, cr.SeatRef)
	}
	if req.Market != nil {
		if err := recordMarket(c, req.InstanceID, req.Market, now); err != nil {
			return nil, false, err
		}
	}
	// Main-site seats (seat_market) go only to a poll that announced
	// market support: older agents reject unknown order keys and older
	// instance webs cannot provision a buyer.
	marketJoin, marketCols, marketWhere := "", ",'' AS secret,0 AS manual", ""
	if req.Market != nil {
		marketJoin, marketCols = " LEFT JOIN seat_market m ON m.seat_ref=d.seat_ref",
			",COALESCE(m.reveal_secret,'') AS secret,(SELECT count(*) FROM seat_manual x WHERE x.seat_ref=d.seat_ref) AS manual"
		if !req.Market.Manual {
			// Manually assigned seats (manual.go) only reach instance
			// webs that announced them: older ones read price 0 as grace.
			marketWhere = " AND d.seat_ref NOT IN (SELECT seat_ref FROM seat_manual)"
		}
	} else {
		marketWhere = " AND d.seat_ref NOT IN (SELECT seat_ref FROM seat_market)"
	}
	// centre 87: revoke orders carry "refunded" only for agents that
	// announced the cap revoke_refunded (node 1.0.27, node-config caps):
	// older agents reject unknown order keys and would lose the reply.
	refundedCap := false
	if crows, cerr := c.Query(`SELECT caps FROM node_caps WHERE instance_id=?`, req.InstanceID); cerr == nil && len(crows) == 1 {
		for _, x := range strings.Split(crows[0].Str("caps"), ",") {
			refundedCap = refundedCap || x == CapRevokeRefunded
		}
	}
	rows, err := c.Query(`SELECT d.delivery_ref,d.kind,d.seat_ref,d.period_end,d.created,o.offer_id,o.plan_id,o.seats,o.period,o.buyer_ref,o.price_minor,o.currency,o.refund_status`+marketCols+`
FROM seat_deliveries d JOIN seat_orders o ON o.order_ref=d.seat_ref`+marketJoin+`
WHERE d.instance_id=? AND d.acked_at=0`+marketWhere+` ORDER BY d.seq,d.delivery_ref LIMIT ?`, req.InstanceID, int64(MaxDeliver))
	if err != nil {
		return nil, false, err
	}
	orders := []any{}
	for _, r := range rows {
		ref := r.Str("delivery_ref")
		if !ValidOrderRef(ref) {
			continue
		}
		order := map[string]any{
			"order_ref": ref, "kind": r.Str("kind"), "seat_ref": r.Str("seat_ref"),
			"offer_id": r.Int("offer_id"), "plan_id": r.Int("plan_id"), "seats": r.Int("seats"),
			"period": r.Str("period"), "buyer_ref": r.Str("buyer_ref"), "price_minor": r.Int("price_minor"),
			"currency": strings.ToUpper(r.Str("currency")), "paid_at": r.Int("created"), "period_end": r.Int("period_end"),
		}
		if order["kind"] == KindGrace {
			// Grace period (lifecycle.go): a zero-price grant up to the
			// grace end, the only form the agent relays.
			order["kind"], order["price_minor"] = KindGrant, int64(0)
		}
		if refundedCap && order["kind"] == KindRevoke {
			rs := r.Str("refund_status")
			order["refunded"] = rs == payouts.RefundRefunded || rs == payouts.RefundLost
		}
		if secret := r.Str("secret"); secret != "" {
			mk := map[string]any{"secret": secret}
			if r.Int("manual") > 0 {
				mk["manual"] = true
				order["price_minor"] = int64(0)
			}
			order["market"] = mk
		}
		orders = append(orders, order)
		if _, err := c.Exec(`UPDATE seat_deliveries SET delivered_at=?,delivery_count=delivery_count+1 WHERE delivery_ref=?`, now, ref); err != nil {
			return nil, false, err
		}
	}
	available := ch.Available != nil && ch.Available() && ch.CheckoutURL != ""
	checkout := map[string]any{"available": available, "url": ""}
	if available {
		checkout["url"] = ch.CheckoutURL
	}
	return map[string]any{"acked": acked, "cancels": cancels, "checkout": checkout, "orders": orders}, queued, nil
}
