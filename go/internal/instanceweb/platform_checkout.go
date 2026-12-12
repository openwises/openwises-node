package instanceweb

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/nodepaymentprotocol"
)

// platform_checkout.go — issue #39 phase B, instance side: seats bought
// through the PLATFORM's Stripe account.
//
// The web process holds no instance credentials; the instance agent
// talks to the centre (POST /instance/v1/orders) and shares one
// hand-off directory with this process (PlatformOrdersDir, default
// <data dir>/platform-orders, created 0700 here; the agent writes its
// files with this directory's owner):
//
//	checkout.json            agent: {"schema_version":1,"available":bool,
//	                         "url":"https://<centre>/seat-checkout",
//	                         "instance_id":"<id>"}, rewritten every poll
//	<ref>.order.json         agent: one paid centre order (the
//	                         /instance/v1/orders order object)
//	<ref>.applied.json       web: {"schema_version":1,"order_ref","state",
//	                         "applied_at"}; the agent acknowledges it to
//	                         the centre and then removes both files
//	market.json              web: {"schema_version":1,"endpoint":"https://..."}
//	                         main-site selling announcement (market.go)
//	<seat>.cancel.json       web: a buyer's "cancel auto-renew" request
//	                         {"schema_version":1,"seat_ref","buyer_ref",
//	                         "requested_at"}; the agent sends it and
//	                         removes it once the centre accepted it
//
// Buy button: with PlatformCheckout "auto" (the default), a fresh
// checkout.json (at most PlatformCheckoutFresh old) saying available,
// and the offer in this instance's public snapshot (the centre only
// sells what the snapshot lists), the billing page shows one
// "通过 OpenWises 付款 / Pay via OpenWises" button and POST
// /portal/billing/checkout redirects to the centre checkout instead of
// this instance's own merchant checkout. Anything else (flag "off",
// agent not enrolled or not running, platform key not configured, plan
// not public) keeps the merchant path unchanged.
//
// #39 phase C: seats auto-renew (Stripe subscription at the centre).
// Each paid invoice arrives as a grant (period end = paid period end),
// a refund / lost dispute as a revoke (access ends now, the seat can
// never be granted again) and a stopped renewal as cancel_renewal. A
// platform seat is a payment_subscriptions row (id = seat ref,
// customer "platform"); its "取消自动续费 / Cancel auto-renew" button
// goes to the centre through the agent, never to the merchant account.
//
// Applying a grant reuses the merchant webhook's settle path
// (acctSettle, as payments.settle): a payment_orders row (provider
// "platform", kind "once", the delivered price) is created once per
// centre order ref, then settled with receipt id = the order ref, so a
// redelivered order is a "duplicate" and never extends twice. As with
// the instance's own checkout, an active user on the same plan is
// extended by the plan's days ("applied"); anything else is recorded
// "paid_review" for the administrator.

// Platform checkout modes (command-line flag -platform-checkout).
const (
	PlatformCheckoutAuto = "auto"
	PlatformCheckoutOff  = "off"
)

// PlatformCheckoutFresh is the maximum age of checkout.json.
const PlatformCheckoutFresh = 15 * time.Minute

// DefaultPlatformOrdersInterval is the hand-off directory scan interval.
const DefaultPlatformOrdersInterval = 15 * time.Second

const (
	platformCheckoutName = "checkout.json"
	platformOrderSuffix  = ".order.json"
	platformDoneSuffix   = ".applied.json"
	platformCancelSuffix = ".cancel.json"
	platformMaxFile      = 4096
)

var (
	platformRefRe      = regexp.MustCompile(`^sco_[0-9a-f]{32}$`)
	platformInstanceRe = regexp.MustCompile(`^[\x21-\x7e]{1,200}$`)
)

// DefaultPlatformOrdersDir is <data dir>/platform-orders.
func DefaultPlatformOrdersDir(s *Settings) string { return filepath.Join(s.DataDir, "platform-orders") }

type platformCheckoutDoc struct {
	SchemaVersion int    `json:"schema_version"`
	Available     bool   `json:"available"`
	URL           string `json:"url"`
	InstanceID    string `json:"instance_id"`
}

func readSmallStrict(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, platformMaxFile+1))
	if err != nil {
		return err
	}
	if len(raw) > platformMaxFile {
		return errors.New("hand-off file too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// platformCheckout returns the centre checkout page and this
// instance's id when buyers should be sent there.
func (a *App) platformCheckout() (string, string, bool) {
	if a.PlatformCheckout != PlatformCheckoutAuto || a.PlatformOrdersDir == "" {
		return "", "", false
	}
	path := filepath.Join(a.PlatformOrdersDir, platformCheckoutName)
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || a.Now().Sub(st.ModTime()) > PlatformCheckoutFresh {
		return "", "", false
	}
	var doc platformCheckoutDoc
	if readSmallStrict(path, &doc) != nil || doc.SchemaVersion != 1 || !doc.Available || !platformInstanceRe.MatchString(doc.InstanceID) {
		return "", "", false
	}
	u, err := url.Parse(doc.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/seat-checkout" {
		return "", "", false
	}
	return doc.URL, doc.InstanceID, true
}

// platformOffers is the set of offer ids (as strings) sold through
// the platform right now; empty when platform checkout is off.
func (a *App) platformOffers(ctx context.Context) map[string]any {
	out := map[string]any{}
	if _, _, ok := a.platformCheckout(); !ok {
		return out
	}
	snap, err := a.PublicOffersSnapshot(ctx)
	if err != nil {
		return out
	}
	for _, o := range snap.Offers {
		if o.Enabled && o.PriceMinor > 0 {
			out[strconv.FormatInt(o.ID, 10)] = true
		}
	}
	return out
}

// platformCheckoutTarget is the centre URL for uid buying offerID, or
// ok=false to keep the merchant checkout.
func (a *App) platformCheckoutTarget(r *http.Request, u map[string]any, offerID int64) (string, bool) {
	base, instanceID, ok := a.platformCheckout()
	if !ok || offerID < 1 {
		return "", false
	}
	if a.platformOffers(r.Context())[strconv.FormatInt(offerID, 10)] == nil {
		return "", false
	}
	if st := pyStr(u["status"]); st != "active" && st != "expired" {
		return "", false
	}
	q := url.Values{"instance": {instanceID}, "offer": {strconv.FormatInt(offerID, 10)},
		"buyer": {strconv.FormatInt(acctUID(u), 10)}, "lang": {map[bool]string{true: "en", false: "zh"}[a.lang(r) == "en"]}}
	return base + "?" + q.Encode(), true
}

// GET /portal/billing/platform-return?result=success|cancel — where the
// centre's Stripe page sends the buyer back.
func (a *App) handlePlatformReturn(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	_, sess, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	en := a.lang(r) == "en"
	if r.URL.Query().Get("result") == "success" {
		msg := "付款已提交。平台确认后约 2 分钟内为你开通或续期席位，请稍后刷新查看订单。"
		if en {
			msg = "Payment submitted. Your seat is activated or extended within about 2 minutes of the platform's confirmation; refresh to see the order."
		}
		return a.redirect("/portal/billing", sess, msg, ""), nil
	}
	msg := "已取消付款，未扣款。"
	if en {
		msg = "Payment cancelled; you were not charged."
	}
	return a.redirect("/portal/billing", sess, "", msg), nil
}

// PlatformOrder is one delivery from the centre (agent hand-off file):
// kind grant (a paid period up to period_end), revoke (refunded / lost
// dispute: the seat ends now) or cancel_renewal (auto-renew stopped).
// order_ref is the delivery ref (receipt id), seat_ref the seat
// (subscription; the payment_subscriptions id here).
type PlatformOrder struct {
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
	// Market is set on main-site seats only (market.go).
	Market *PlatformMarket `json:"market,omitempty"`
	// Refunded (revoke only, node 1.0.27): true when the centre refunded the
	// buyer (refund or lost dispute). Absent/false: revoked without a refund
	// (an administrator's 立即结束): the seat shows 已结束, not 已退款.
	Refunded bool `json:"refunded,omitempty"`
}

type platformDone struct {
	SchemaVersion int    `json:"schema_version"`
	OrderRef      string `json:"order_ref"`
	State         string `json:"state"`
	AppliedAt     int64  `json:"applied_at"`
}

// platformSeat upserts the seat's payment_subscriptions row (id =
// seat ref, customer "platform") inside conn and returns its state.
func (a *App) platformSeat(ctx context.Context, conn *sql.Conn, seat string, uid int64, firstOrder string) (string, error) {
	row, err := connRow(ctx, conn, "SELECT state,user_id,customer_id FROM payment_subscriptions WHERE id=?", seat)
	if err != nil {
		return "", err
	}
	if row != nil {
		if pyStr(row["customer_id"]) != "platform" {
			return "", acctPayErr("Subscription binding mismatch")
		}
		return pyStr(row["state"]), nil
	}
	_, err = conn.ExecContext(ctx, "INSERT INTO payment_subscriptions(id,order_id,user_id,customer_id,state,cancel_at_period_end,updated_at) VALUES(?,?,?,'platform','active',0,?)",
		seat, firstOrder, uid, a.nowUnix())
	return "active", err
}

// ApplyPlatformOrder applies one centre delivery. States: applied,
// paid_review (grant recorded for the administrator, as the instance's
// own checkout does for another plan), duplicate (already applied),
// revoked (revoke done), rejected (cannot be applied here: unknown
// buyer or plan, malformed, a grant for a revoked seat).
func (a *App) ApplyPlatformOrder(ctx context.Context, o PlatformOrder) (string, error) {
	cur := strings.ToLower(o.Currency)
	if !platformRefRe.MatchString(o.OrderRef) || !platformRefRe.MatchString(o.SeatRef) || o.OfferID < 1 || o.PriceMinor < 0 || len(cur) != 3 {
		return "rejected", nil
	}
	if o.Market != nil && o.Market.Manual && (o.PriceMinor != 0 || !marketSecretRe.MatchString(o.Market.Secret) || !marketBuyerRe.MatchString(o.BuyerRef)) {
		return "rejected", nil
	}
	var uid int64
	if marketBuyerRe.MatchString(o.BuyerRef) {
		// Main-site buyer (market.go): the seat's own local user.
		var err error
		if uid, err = a.marketBuyerUID(ctx, o); err != nil {
			return "", err
		}
		if uid < 1 {
			return "rejected", nil
		}
	} else {
		var err error
		uid, err = strconv.ParseInt(o.BuyerRef, 10, 64)
		if err != nil || uid < 1 || strconv.FormatInt(uid, 10) != o.BuyerRef || o.Market != nil {
			return "rejected", nil
		}
	}
	switch o.Kind {
	case "grant":
		if o.PriceMinor == 0 && o.Market != nil && o.Market.Manual {
			// Manually assigned seat: provisioned like a paid seat, never
			// renews, ends at period_end.
			return a.applyPlatformGrant(ctx, o, uid, cur)
		}
		if o.PriceMinor == 0 {
			// Grace period after a failed renewal payment (seat_expiry.go).
			return a.applyPlatformGrace(ctx, o, uid)
		}
		return a.applyPlatformGrant(ctx, o, uid, cur)
	case "revoke", "cancel_renewal":
		return a.applyPlatformSeatChange(ctx, o, uid)
	}
	return "rejected", nil
}

func (a *App) applyPlatformGrant(ctx context.Context, o PlatformOrder, uid int64, cur string) (string, error) {
	row, err := a.Store.Row(ctx, "SELECT * FROM payment_orders WHERE id=?", o.OrderRef)
	if err != nil {
		return "", err
	}
	if row == nil {
		state := ""
		err := a.Store.withTx(ctx, func(conn *sql.Conn) error {
			user, err := connRow(ctx, conn, "SELECT id FROM users WHERE id=?", uid)
			if err != nil {
				return err
			}
			if user == nil {
				state = "rejected"
				return nil
			}
			planID, name, days := o.PlanID, "", int64(0)
			offer, err := connRow(ctx, conn, "SELECT o.plan_id,p.name,p.duration_days FROM payment_offers o JOIN plans p ON p.id=o.plan_id WHERE o.id=?", o.OfferID)
			if err != nil {
				return err
			}
			var plan map[string]any
			if offer != nil {
				planID, _ = toInt64(offer["plan_id"])
				plan = offer
			} else if plan, err = connRow(ctx, conn, "SELECT name,duration_days FROM plans WHERE id=?", o.PlanID); err != nil {
				return err
			}
			if plan == nil {
				state = "rejected"
				return nil
			}
			name = pyStr(plan["name"])
			days, _ = toInt64(plan["duration_days"])
			if days < 1 || days > 3650 {
				state = "rejected"
				return nil
			}
			seatState, err := a.platformSeat(ctx, conn, o.SeatRef, uid, o.OrderRef)
			if err != nil {
				if isPaymentError(err) {
					state = "rejected"
					return nil
				}
				return err
			}
			if seatState == "revoked" {
				state = "rejected" // a refunded seat is never granted again
				return nil
			}
			if o.Market != nil && o.Market.Manual {
				// No renewal: access ends at the assigned end (no renewal wait).
				if _, err := conn.ExecContext(ctx, "UPDATE payment_subscriptions SET cancel_at_period_end=1 WHERE id=? AND customer_id='platform'", o.SeatRef); err != nil {
					return err
				}
			}
			now := a.nowUnix()
			// centre 93: a paid seat changed plan on the main
			// site (upgrade now / downgrade at the renewal). The same seat's
			// grant carries the new plan: the seat's user moves to it (its
			// allowances follow the plan), then the grant settles as usual.
			if o.Market != nil && !o.Market.Manual && o.PriceMinor > 0 {
				prev, err := connRow(ctx, conn, "SELECT o.user_id FROM payment_orders o JOIN users u ON u.id=o.user_id WHERE o.provider='platform' AND o.provider_ref=? AND o.state='applied' AND o.user_id=? AND u.plan_id<>? AND u.status='active' LIMIT 1", o.SeatRef, uid, planID)
				if err != nil {
					return err
				}
				if prev != nil {
					if _, err := conn.ExecContext(ctx, "UPDATE users SET plan_id=? WHERE id=?", planID, uid); err != nil {
						return err
					}
					if err := a.audit(ctx, conn, "platform-checkout", "payment.platform_plan_changed", o.SeatRef, "seat plan changed on the main site"); err != nil {
						return err
					}
				}
			}
			_, err = conn.ExecContext(ctx, "INSERT INTO payment_orders(id,user_id,offer_id,plan_id,plan_name,days,amount,currency,kind,interval,provider,provider_ref,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,'subscription',?,'platform',?,'checkout',?,?)",
				o.OrderRef, uid, o.OfferID, planID, name, days, o.PriceMinor, cur, o.Period, o.SeatRef, now, now)
			return err
		})
		if err != nil {
			return "", err
		}
		if state != "" {
			_ = a.audit(ctx, nil, "platform-checkout", "payment.platform_rejected", o.OrderRef, "centre delivery could not be applied (buyer, plan or seat)")
			return state, nil
		}
		if row, err = a.Store.Row(ctx, "SELECT * FROM payment_orders WHERE id=?", o.OrderRef); err != nil || row == nil {
			if err == nil {
				err = errors.New("platform order row missing after insert")
			}
			return "", err
		}
	}
	if pyStr(row["provider"]) != "platform" {
		return "rejected", nil
	}
	// Renewal within the 30-day retention: the expired user comes back
	// first (same key, same files; seat_expiry.go).
	if err := a.reviveForGrant(ctx, o, row); err != nil {
		return "", err
	}
	// The paid period end bounds the extension (settle: expiry =
	// max(current, period_end) for an active user on that plan), plus
	// the renewal wait while the seat renews (seat_expiry.go).
	args := []any{o.OrderRef, row["amount"], row["currency"]}
	if now, end := a.nowUnix(), a.grantEnd(ctx, o); end > now && end < now+400*86400 {
		args = append(args, end)
	}
	state, err := a.acctSettle(ctx, paymentprotocol.Object(row), args, paymentprotocol.Object{"auto": true})
	if err != nil {
		if isPaymentError(err) {
			return "rejected", nil
		}
		return "", err
	}
	if pyStr(state) == "applied" {
		a.clearGrace(ctx, o.SeatRef)
	}
	return pyStr(state), nil
}

// applyPlatformSeatChange applies revoke (end the seat now: the user's
// access granted by this seat stops, the seat cannot be granted again)
// and cancel_renewal (the seat shows "auto-renew cancelled").
func (a *App) applyPlatformSeatChange(ctx context.Context, o PlatformOrder, uid int64) (string, error) {
	state := ""
	var cutUID int64
	err := a.Store.withTx(ctx, func(conn *sql.Conn) error {
		user, err := connRow(ctx, conn, "SELECT id FROM users WHERE id=?", uid)
		if err != nil {
			return err
		}
		if user == nil {
			state = "rejected"
			return nil
		}
		seatState, err := a.platformSeat(ctx, conn, o.SeatRef, uid, o.OrderRef)
		if err != nil {
			if isPaymentError(err) {
				state = "rejected"
				return nil
			}
			return err
		}
		now := a.nowUnix()
		if o.Kind == "cancel_renewal" {
			state = "applied"
			if _, err := conn.ExecContext(ctx, "UPDATE payment_subscriptions SET cancel_at_period_end=1,updated_at=? WHERE id=?", now, o.SeatRef); err != nil {
				return err
			}
			// No renewal wait for a seat that stopped renewing.
			return clampOnCancel(ctx, conn, o, uid, now)
		}
		state = "revoked"
		if seatState == "revoked" {
			return nil
		}
		applied, err := connRow(ctx, conn, "SELECT user_id FROM payment_orders WHERE provider='platform' AND provider_ref=? AND state='applied' LIMIT 1", o.SeatRef)
		if err != nil {
			return err
		}
		if applied != nil {
			if _, err := conn.ExecContext(ctx, "UPDATE users SET expires_at=? WHERE id=? AND expires_at>?", now, applied["user_id"], now); err != nil {
				return err
			}
			cutUID, _ = toInt64(applied["user_id"])
		}
		if _, err := conn.ExecContext(ctx, "UPDATE payment_orders SET state='revoked',updated_at=? WHERE provider='platform' AND provider_ref=?", now, o.SeatRef); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "UPDATE payment_subscriptions SET state='revoked',cancel_at_period_end=1,updated_at=? WHERE id=?", now, o.SeatRef); err != nil {
			return err
		}
		return a.audit(ctx, conn, "platform-checkout", "payment.platform_revoked", o.SeatRef, revokeAuditNote(o.Refunded))
	})
	if err != nil {
		return "", err
	}
	if cutUID > 0 {
		// Owner 2026-11-12: API, chat, SSH and the IDE stop at once (not
		// at the next cutoff pass); the files stay 30 days.
		if u, err := a.Store.Row(ctx, "SELECT status FROM users WHERE id=?", cutUID); err == nil && u != nil && pyStr(u["status"]) == "active" {
			if err := a.usrDisconnect(ctx, cutUID, "expired", revokeReason(o.Refunded), "platform-checkout"); err != nil {
				a.logf("instance: revoke of %s: disconnect: %v (the cutoff pass retries)", o.SeatRef, err)
			}
		}
	}
	return state, nil
}

// platformCancelRenewal records a buyer's "cancel auto-renew" for a
// platform seat and hands it to the agent (<seat>.cancel.json), which
// sends it to the centre (Stripe cancel_at_period_end there).
func (a *App) platformCancelRenewal(ctx context.Context, uid int64, seat string) error {
	if !platformRefRe.MatchString(seat) || a.PlatformOrdersDir == "" {
		return acctPayErr("Subscription not found")
	}
	row, err := a.Store.Row(ctx, "SELECT state,customer_id FROM payment_subscriptions WHERE id=? AND user_id=?", seat, uid)
	if err != nil {
		return err
	}
	if row == nil || pyStr(row["customer_id"]) != "platform" || pyStr(row["state"]) == "revoked" || pyStr(row["state"]) == "canceled" {
		return acctPayErr("Subscription not found")
	}
	if err := writePrivateJSON(filepath.Join(a.PlatformOrdersDir, seat+platformCancelSuffix), platformCancel{
		SchemaVersion: 1, SeatRef: seat, BuyerRef: strconv.FormatInt(uid, 10), RequestedAt: a.nowUnix()}); err != nil {
		return err
	}
	_, err = a.Store.DB.ExecContext(ctx, "UPDATE payment_subscriptions SET cancel_at_period_end=1,updated_at=? WHERE id=?", a.nowUnix(), seat)
	return err
}

type platformCancel struct {
	SchemaVersion int    `json:"schema_version"`
	SeatRef       string `json:"seat_ref"`
	BuyerRef      string `json:"buyer_ref"`
	RequestedAt   int64  `json:"requested_at"`
}

// ApplyPlatformOrders applies every pending order file in the hand-off
// directory and writes its .applied.json result. It returns how many
// orders it processed.
func (a *App) ApplyPlatformOrders(ctx context.Context) (int, error) {
	dir := a.PlatformOrdersDir
	if dir == "" {
		return 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	n := 0
	for _, e := range entries {
		name := e.Name()
		ref, ok := strings.CutSuffix(name, platformOrderSuffix)
		if !ok || !platformRefRe.MatchString(ref) || !e.Type().IsRegular() {
			continue
		}
		done := filepath.Join(dir, ref+platformDoneSuffix)
		if _, err := os.Stat(done); err == nil {
			continue
		}
		var o PlatformOrder
		state := ""
		if err := readSmallStrict(filepath.Join(dir, name), &o); err != nil || o.OrderRef != ref {
			state = "rejected"
		} else if state, err = a.ApplyPlatformOrder(ctx, o); err != nil {
			a.logf("instance: platform order %s: %v", ref, err)
			continue // retried on the next pass
		}
		if state == "rejected" {
			a.logf("instance: platform order %s could not be applied", ref)
		}
		if err := writePrivateJSON(done, platformDone{SchemaVersion: 1, OrderRef: ref, State: state, AppliedAt: a.nowUnix()}); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// writePrivateJSON writes v to path atomically, mode 0600.
func writePrivateJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".platform-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// RunPlatformOrders creates the hand-off directory (0700) and applies
// orders now and every interval until ctx ends.
func RunPlatformOrders(ctx context.Context, a *App, interval time.Duration) {
	if err := os.MkdirAll(a.PlatformOrdersDir, 0o700); err != nil {
		a.logf("instance: platform orders dir: %v", err)
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := a.writeMarketAnnouncement(); err != nil {
			a.logf("instance: market announcement: %v", err)
		}
		if err := a.writeSeatRenewURL(ctx); err != nil {
			a.logf("instance: seat renew url: %v", err)
		}
		if _, err := a.ApplyPlatformOrders(ctx); err != nil {
			a.logf("instance: platform orders: %v", err)
		}
		// Marketplace phase 2: plans, rates and admin sign-in from the
		// main site (node_config.go).
		if _, err := a.ApplyNodeConfig(ctx); err != nil {
			a.logf("instance: node config: %v", err)
		}
		// OpenWises Desktop: main-site seats' workspace connection data
		// (market_workspace.go).
		if err := a.WriteSeatWorkspaces(ctx); err != nil {
			a.logf("instance: seat workspaces: %v", err)
		}
		// A failed automatic IDE provision is retried (ide_provision_retry.go).
		a.RetryIDEProvisions(ctx)
		// Cloud IDE public names (ide_hosts.go).
		if err := a.WriteIDEHosts(ctx); err != nil {
			a.logf("instance: ide hosts: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// revokeReason is users.reason after a revoke: refunded (money went back to
// the buyer) or revoked (ended without a refund). Both end the seat for good
// (seatEndedForGood).
func revokeReason(refunded bool) string {
	if refunded {
		return "refunded"
	}
	return "revoked"
}

func revokeAuditNote(refunded bool) string {
	if refunded {
		return "seat refunded or dispute lost; access ended"
	}
	return "seat ended without a refund; access ended"
}

// seatEndedForGood reports a users.reason set by a revoke: such a seat is
// never revived or relinked, and is offered no renewal.
func seatEndedForGood(reason string) bool { return reason == "refunded" || reason == "revoked" }
