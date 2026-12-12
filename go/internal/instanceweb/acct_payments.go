package instanceweb

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"openwises/platform/internal/nodepaymentprotocol"
)

// Port of payments.checkout / cancel_subscription / webhook (with _order,
// settle, _save_subscription) and their web.py routes. Provider calls go
// through payAPI (paymentprotocol.APIRequest over App.PayTransport).

func acctPayErr(msg string) *I18nError { return kindErr("PaymentError", msg) }

func (a *App) acctPayPort(c context.Context) paymentprotocol.API {
	return func(provider, method, path string, data paymentprotocol.Object, idempotency string) (paymentprotocol.Object, error) {
		return a.payAPI(c, provider, method, path, data, idempotency)
	}
}

// acctPyRepr mirrors repr(str) for ValueError texts.
func acctPyRepr(s string) string {
	q := "'"
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		q = `"`
	}
	var b strings.Builder
	b.WriteString(q)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case string(r) == q:
			b.WriteString(`\` + q)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	b.WriteString(q)
	return b.String()
}

// POST /portal/billing/checkout
// acctCheckoutMoved answers the retired node checkout (GET or POST
// /portal/billing/checkout): plans are sold only on openwises.com, so it
// sends the browser to this node's page there; nothing is sold or stored.
func (a *App) acctCheckoutMoved(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	target := a.accountCenterURL(r.Context(), "/network/node/"+url.PathEscape(requestHost(r))+"?lang="+url.QueryEscape(a.lang(r)))
	resp := redirectResponse(target, 303)
	resp.header.Set("Cache-Control", "no-store")
	return resp, nil
}

func (a *App) acctCheckout(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, sess, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	form, err := a.form(r, sess)
	if err != nil {
		return nil, err
	}
	if v, _ := formGet(form, "confirm"); v != "yes" {
		return a.redirect("/portal/billing", sess, "", a.tr(r, "请确认价格、续费和套餐处理规则")), nil
	}
	raw, _ := formGet(form, "offer_id")
	offerID := int64(0)
	if raw != "" {
		n, ok := pyInt(acctPyStrip(raw))
		if !ok {
			msg := "invalid literal for int() with base 10: " + acctPyRepr(raw)
			return a.redirect("/portal/billing", sess, "", a.tr(r, msg)), nil
		}
		offerID = n
	}
	// Issue #39 phase B: a public plan is sold through the platform
	// checkout when the agent reports it available (platform_checkout.go).
	if target, ok := a.platformCheckoutTarget(r, u, offerID); ok {
		return redirectResponse(target, 303), nil
	}
	provider, _ := formGet(form, "provider")
	_, target, err := a.acctCheckoutOrder(r.Context(), acctUID(u), offerID, provider)
	if err != nil {
		if isPaymentError(err) {
			return a.redirect("/portal/billing", sess, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	return redirectResponse(target, 303), nil
}

// acctCheckoutOrder mirrors payments.checkout.
func (a *App) acctCheckoutOrder(c context.Context, uid, offerID int64, provider string) (string, string, error) {
	cfg, err := a.payConfig(c, provider)
	if err != nil {
		return "", "", err
	}
	if !truthy(cfg["enabled"]) {
		return "", "", acctPayErr("Payment provider is disabled")
	}
	var ident, reuse string
	var offer map[string]any
	err = a.Store.withTx(c, func(conn *sql.Conn) error {
		now := a.nowUnix()
		user, err := connRow(c, conn, "SELECT * FROM users WHERE id=?", uid)
		if err != nil {
			return err
		}
		offer, err = connRow(c, conn, "SELECT o.*,p.name,p.duration_days FROM payment_offers o JOIN plans p ON p.id=o.plan_id WHERE o.id=? AND o.enabled=1", offerID)
		if err != nil {
			return err
		}
		if user == nil || (pyStr(user["status"]) != "active" && pyStr(user["status"]) != "expired") || offer == nil {
			return acctPayErr("User or offer is unavailable")
		}
		sub := pyStr(offer["kind"]) == "subscription"
		// 6-month subscriptions exist for the platform checkout only
		// (#39 follow-up); the merchant protocol knows month/year.
		if sub && pyStr(offer["interval"]) == "half_year" {
			return acctPayErr("6-month subscriptions are sold through the platform checkout only")
		}
		if sub && provider != "stripe" {
			return acctPayErr("Automatic subscriptions currently use Stripe; NOWPayments recurring invoices are not automatic debits")
		}
		if sub {
			if row, err := connRow(c, conn, "SELECT id FROM payment_subscriptions WHERE user_id=? AND state NOT IN ('canceled','incomplete_expired')", uid); err != nil || row != nil {
				if err != nil {
					return err
				}
				return acctPayErr("Manage the existing subscription before starting another")
			}
			if row, err := connRow(c, conn, "SELECT id FROM payment_orders WHERE user_id=? AND kind='subscription' AND offer_id<>? AND state IN ('creating','checkout','uncertain') AND created_at>?",
				uid, offerID, now-1800); err != nil || row != nil {
				if err != nil {
					return err
				}
				return acctPayErr("Another subscription checkout is pending")
			}
		}
		n, err := acctCount(c, conn, "SELECT COUNT(*) FROM payment_orders WHERE user_id=? AND created_at>?", uid, now-600)
		if err != nil {
			return err
		}
		if n >= 5 {
			return acctPayErr("Too many checkout attempts; try later")
		}
		if d, _ := toInt64(offer["duration_days"]); d < 1 || d > 3650 {
			return acctPayErr("Unsupported plan duration")
		}
		existing, err := connRow(c, conn, "SELECT * FROM payment_orders WHERE user_id=? AND offer_id=? AND provider=? AND state IN ('creating','checkout','uncertain') AND created_at>? ORDER BY created_at DESC LIMIT 1",
			uid, offerID, provider, now-1800)
		if err != nil {
			return err
		}
		if existing != nil {
			if !pyEq(existing["amount"], offer["amount"]) || !pyEq(existing["currency"], offer["currency"]) || !pyEq(existing["days"], offer["duration_days"]) {
				return acctPayErr("An earlier checkout has different terms; contact the administrator")
			}
			if truthy(existing["checkout_url"]) {
				ident, reuse = pyStr(existing["id"]), pyStr(existing["checkout_url"])
				return nil
			}
			return acctPayErr("An earlier payment request is pending; contact the administrator before retrying")
		}
		ident = a.Token(24)
		_, err = conn.ExecContext(c, "INSERT INTO payment_orders(id,user_id,offer_id,plan_id,plan_name,days,amount,currency,kind,interval,provider,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
			ident, uid, offerID, offer["plan_id"], offer["name"], offer["duration_days"], offer["amount"], offer["currency"], offer["kind"], offer["interval"], provider, now, now)
		return err
	})
	if err != nil {
		return "", "", err
	}
	if reuse != "" {
		return ident, reuse, nil
	}
	base := strings.TrimRight(a.Settings.BaseURL, "/")
	order := paymentprotocol.Object{"id": ident, "kind": offer["kind"], "interval": offer["interval"], "amount": offer["amount"],
		"currency": offer["currency"], "plan_name": offer["name"]}
	ref, target, err := paymentprotocol.CreateCheckout(provider, order, base, a.acctPayPort(c), paymentprotocol.CheckoutOptions{})
	if err == nil {
		_, err = a.Store.DB.ExecContext(c, "UPDATE payment_orders SET provider_ref=?,checkout_url=?,state='checkout',updated_at=? WHERE id=?", ref, target, a.nowUnix(), ident)
		if err == nil {
			return ident, target, nil
		}
	}
	if _, uerr := a.Store.DB.ExecContext(c, "UPDATE payment_orders SET state='uncertain',updated_at=? WHERE id=?", a.nowUnix(), ident); uerr != nil {
		return "", "", uerr
	}
	return "", "", acctPayErr("Checkout not confirmed. Order saved for review; no entitlement was granted.")
}

// POST /portal/billing/cancel
func (a *App) acctCancel(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, sess, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	form, err := a.form(r, sess)
	if err != nil {
		return nil, err
	}
	subid, _ := formGet(form, "subscription_id")
	// Issue #39 phase C: a platform seat (sco_ ref) is cancelled through
	// the centre (platform_checkout.go), never the merchant account.
	if strings.HasPrefix(subid, "sco_") {
		if err := a.platformCancelRenewal(r.Context(), acctUID(u), subid); err != nil {
			if isPaymentError(err) {
				return a.redirect("/portal/billing", sess, "", a.emsgAny(r, err)), nil
			}
			return nil, err
		}
		msg := "已提交取消自动续费：当前周期到期后不再扣款，已付期限保留。"
		if a.lang(r) == "en" {
			msg = "Auto-renew cancellation sent: you will not be charged again; access stays until the end of the paid period."
		}
		return a.redirect("/portal/billing", sess, msg, ""), nil
	}
	if err := a.acctCancelSubscription(r.Context(), acctUID(u), subid); err != nil {
		if isPaymentError(err) {
			return a.redirect("/portal/billing", sess, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	return a.redirect("/portal/billing", sess, a.tr(r, "已确认到期停止续扣，保留已支付的有效期"), ""), nil
}

// acctCancelSubscription mirrors payments.cancel_subscription.
func (a *App) acctCancelSubscription(c context.Context, uid int64, subid string) error {
	row, err := a.Store.Row(c, "SELECT id FROM payment_subscriptions WHERE id=? AND user_id=?", subid, uid)
	if err != nil {
		return err
	}
	if row == nil {
		return acctPayErr("Subscription not found")
	}
	ref, err := paymentprotocol.SafeRef(subid)
	if err != nil {
		return err
	}
	result, err := a.payAPI(c, "stripe", "POST", "subscriptions/"+ref, paymentprotocol.Object{"cancel_at_period_end": "true"}, "")
	if err != nil {
		return err
	}
	if id, ok := result["id"].(string); !ok || id != subid || !acctJSONTruthy(result["cancel_at_period_end"]) {
		return acctPayErr("Cancellation not confirmed")
	}
	_, err = a.Store.DB.ExecContext(c, "UPDATE payment_subscriptions SET cancel_at_period_end=1,updated_at=? WHERE id=? AND user_id=?", a.nowUnix(), subid, uid)
	return err
}

// acctJSONTruthy is Python truthiness for decoded provider JSON.
func acctJSONTruthy(v any) bool {
	if n, ok := v.(json.Number); ok {
		f, err := n.Float64()
		return err != nil || f != 0
	}
	return truthy(v)
}

// POST /payments/webhook/{provider}
func (a *App) acctWebhook(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	provider := p["provider"]
	if provider != "stripe" && provider != "nowpayments" {
		return acctEmpty(404), nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 65537))
	if err != nil {
		return nil, err
	}
	if len(body) > 65536 {
		return acctEmpty(413), nil
	}
	sigHeader := "X-Nowpayments-Sig"
	if provider == "stripe" {
		sigHeader = "Stripe-Signature"
	}
	state, err := a.acctVerifyWebhook(r.Context(), provider, body, r.Header.Get(sigHeader))
	if err != nil {
		if isPaymentError(err) {
			return acctJSON(400, "error", "Payment notification not verified"), nil
		}
		a.logf("instanceweb: payment webhook %s: %v", provider, err)
		return acctJSON(503, "error", "Payment processing unavailable; retry later"), nil
	}
	resp := acctJSON(200, "ok", true, "state", state)
	resp.header.Set("Cache-Control", "no-store")
	return resp, nil
}

// acctVerifyWebhook mirrors payments.webhook.
func (a *App) acctVerifyWebhook(c context.Context, provider string, body []byte, signature string) (any, error) {
	cfg, err := a.payConfig(c, provider)
	if err != nil {
		return nil, err
	}
	ports := paymentprotocol.Ports{
		API:    a.acctPayPort(c),
		Lookup: func(id, prov string) (paymentprotocol.Object, error) { return a.acctOrder(c, id, prov) },
		Settle: func(order paymentprotocol.Object, args []any, kwargs paymentprotocol.Object) (any, error) {
			return a.acctSettle(c, order, args, kwargs)
		},
		SubscriptionUpdate: func(id string, order, sub paymentprotocol.Object) error {
			return a.acctSaveSubscription(c, id, order, sub)
		},
	}
	clock := float64(a.Now().UnixNano()) / 1e9
	return paymentprotocol.VerifyWebhook(provider, body, signature, paymentprotocol.NewConfig(cfg), ports, clock)
}

// acctOrder mirrors payments._order.
func (a *App) acctOrder(c context.Context, ident, provider string) (paymentprotocol.Object, error) {
	row, err := a.Store.Row(c, "SELECT * FROM payment_orders WHERE id=? AND provider=?", ident, provider)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, acctPayErr("Unknown payment order")
	}
	return paymentprotocol.Object(row), nil
}

// acctNum converts a Python int/float/bool value (decoded JSON or SQLite).
func acctNum(v any) (*big.Rat, bool) {
	switch x := v.(type) {
	case bool:
		if x {
			return big.NewRat(1, 1), true
		}
		return big.NewRat(0, 1), true
	case int64:
		return big.NewRat(x, 1), true
	case int:
		return big.NewRat(int64(x), 1), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, false
		}
		return new(big.Rat).SetFloat64(x), true
	case json.Number:
		r, ok := new(big.Rat).SetString(string(x))
		return r, ok
	case *big.Int:
		return new(big.Rat).SetInt(x), true
	}
	return nil, false
}

// acctPyEqual is Python == for the scalar values settle compares.
func acctPyEqual(a, b any) bool {
	if x, ok := acctNum(a); ok {
		if y, ok := acctNum(b); ok {
			return x.Cmp(y) == 0
		}
		return false
	}
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	x, xok := a.(string)
	y, yok := b.(string)
	return xok && yok && x == y
}

// acctDBValue stores a decoded number the way sqlite3 binds a Python value.
func acctDBValue(v any) any {
	switch x := v.(type) {
	case json.Number:
		if n, ok := new(big.Int).SetString(string(x), 10); ok && n.IsInt64() {
			return n.Int64()
		}
		f, _ := x.Float64()
		return f
	case *big.Int:
		return x.Int64()
	}
	return v
}

// acctPyStrValue is Python str() of a decoded JSON value.
func acctPyStrValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case json.Number:
		if !strings.ContainsAny(string(x), ".eE") {
			return string(x)
		}
		f, _ := x.Float64()
		return pyFloatRepr(f)
	}
	return pyStr(v)
}

// acctSettle mirrors payments.settle(order, receipt_id, amount, currency, period_end=0, auto=True).
func (a *App) acctSettle(c context.Context, order paymentprotocol.Object, args []any, kwargs paymentprotocol.Object) (any, error) {
	receipt := pyStr(args[0])
	amount, currency := args[1], args[2]
	periodEnd := int64(0)
	if len(args) > 3 {
		if r, ok := acctNum(args[3]); ok && r.IsInt() {
			periodEnd = r.Num().Int64()
		}
	}
	auto := true
	if v, ok := kwargs["auto"]; ok {
		auto = truthy(v)
	}
	if !acctPyEqual(amount, order["amount"]) || !acctPyEqual(currency, order["currency"]) {
		return nil, acctPayErr("Payment amount/currency mismatch")
	}
	var state string
	err := a.Store.withTx(c, func(conn *sql.Conn) error {
		now := a.nowUnix()
		existing, err := connRow(c, conn, "SELECT order_id FROM payment_receipts WHERE provider=? AND receipt_id=?", order["provider"], receipt)
		if err != nil {
			return err
		}
		if existing != nil {
			if !pyEq(existing["order_id"], order["id"]) {
				return acctPayErr("Receipt is already bound to another order")
			}
			state = "duplicate"
			return nil
		}
		if pyStr(order["kind"]) == "once" {
			if row, err := connRow(c, conn, "SELECT 1 FROM payment_receipts WHERE order_id=?", order["id"]); err != nil || row != nil {
				if err == nil {
					state = "duplicate"
				}
				return err
			}
		}
		user, err := connRow(c, conn, "SELECT * FROM users WHERE id=?", order["user_id"])
		if err != nil {
			return err
		}
		state = "paid_review"
		exp, _ := toInt64(user["expires_at"])
		if auto && user != nil && pyEq(user["plan_id"], order["plan_id"]) && pyStr(user["status"]) == "active" && exp > now {
			var expiry int64
			if periodEnd != 0 {
				if !(now < periodEnd && periodEnd < now+400*86400) {
					return acctPayErr("Invalid subscription period")
				}
				expiry = max(exp, periodEnd)
			} else {
				days, _ := toInt64(order["days"])
				expiry = max(now, exp) + days*86400
			}
			if _, err := conn.ExecContext(c, "UPDATE users SET expires_at=?,notified_expiring_at=NULL WHERE id=?", expiry, user["id"]); err != nil {
				return err
			}
			state = "applied"
		}
		if _, err := conn.ExecContext(c, "INSERT INTO payment_receipts(provider,receipt_id,order_id,amount,currency,period_end,state,created_at) VALUES(?,?,?,?,?,?,?,?)",
			order["provider"], receipt, order["id"], acctDBValue(amount), acctDBValue(currency), periodEnd, state, now); err != nil {
			return err
		}
		if _, err := conn.ExecContext(c, "UPDATE payment_orders SET state=?,updated_at=? WHERE id=?", state, now, order["id"]); err != nil {
			return err
		}
		return a.audit(c, conn, "payment-webhook", "payment."+state, pyStr(order["id"]), "verified receipt; no passwords or keys changed")
	})
	if err != nil {
		return nil, err
	}
	return state, nil
}

// acctSaveSubscription mirrors payments._save_subscription.
func (a *App) acctSaveSubscription(c context.Context, subid string, order, sub paymentprotocol.Object) error {
	existing, err := a.Store.Row(c, "SELECT order_id FROM payment_subscriptions WHERE id=?", subid)
	if err != nil {
		return err
	}
	if existing != nil && !pyEq(existing["order_id"], order["id"]) {
		return acctPayErr("Subscription binding mismatch")
	}
	customer, status := "", ""
	if v, ok := sub["customer"]; ok {
		customer = acctPyStrValue(v)
	}
	if v, ok := sub["status"]; ok {
		status = acctPyStrValue(v)
	}
	cancel := 0
	if acctJSONTruthy(sub["cancel_at_period_end"]) {
		cancel = 1
	}
	_, err = a.Store.DB.ExecContext(c, "INSERT INTO payment_subscriptions(id,order_id,user_id,customer_id,state,cancel_at_period_end,updated_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET state=excluded.state,cancel_at_period_end=excluded.cancel_at_period_end,updated_at=excluded.updated_at",
		subid, order["id"], order["user_id"], customer, status, cancel, a.nowUnix())
	return err
}
