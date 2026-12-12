package instanceweb

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"time"

	"openwises/platform/internal/nodepaymentprotocol"
)

// Renewal side of platform/app/payments.py (sha256 6173d252...):
// _set_renewal, stop_renewals(on_stopped), pause_renewals,
// resume_renewals, has_orders. Provider calls go through payAPI (and
// App.PayTransport). Persistence is per item: pause records each
// subscription id in kv pay_paused_<uid> right after its stop is
// confirmed; resume removes each id as soon as it is handled, so a
// provider failure partway never loses progress.

var usrLiveSub = []any{"active", "trialing", "past_due", "unpaid", "incomplete"}

// usrRenewals implements RenewalControl for an App.
type usrRenewals struct{ a *App }

var _ RenewalControl = usrRenewals{}

// UsrRenewals returns the payments renewal control of a.
func UsrRenewals(a *App) RenewalControl { return usrRenewals{a} }

func (p usrRenewals) setRenewal(ctx context.Context, uid int64, subID string, stop bool) error {
	ref, err := paymentprotocol.SafeRef(subID)
	if err != nil {
		return err
	}
	val := "false"
	if stop {
		val = "true"
	}
	res, err := p.a.payAPI(ctx, "stripe", "POST", "subscriptions/"+ref, paymentprotocol.Object{"cancel_at_period_end": val}, "")
	if err != nil {
		return err
	}
	if !pyEq(res["id"], subID) || truthy(res["cancel_at_period_end"]) != stop {
		return kindErr("PaymentError", "Renewal change not confirmed")
	}
	flag := int64(0)
	if stop {
		flag = 1
	}
	_, err = p.a.Store.DB.ExecContext(ctx, "UPDATE payment_subscriptions SET cancel_at_period_end=?,updated_at=? WHERE id=? AND user_id=?",
		flag, p.a.nowUnix(), subID, uid)
	return err
}

// StopRenewals mirrors payments.stop_renewals.
func (p usrRenewals) StopRenewals(ctx context.Context, uid int64, actor, why string, onStopped func(subID string) error) ([]string, error) {
	rows, err := usrRows(ctx, p.a.Store.DB, "SELECT id,customer_id FROM payment_subscriptions WHERE user_id=? AND cancel_at_period_end=0 AND state IN ("+
		sqlInList(len(usrLiveSub))+")", append([]any{uid}, usrLiveSub...)...)
	if err != nil {
		return nil, err
	}
	done := []string{}
	for _, r := range rows {
		id := pyStr(r["id"])
		reason := why
		if pyStr(r["customer_id"]) == "platform" {
			// A main-site seat renews at the centre: the buyer's own cancel
			// hand-off, never the node's Stripe channel (pilot node 2026-11-21).
			if err := p.a.platformCancelRenewal(ctx, uid, id); err != nil {
				return done, err
			}
		} else if err := p.setRenewal(ctx, uid, id, true); err != nil {
			gone := p.a.stripeSubscriptionGone(ctx, id)
			if gone == "" {
				return done, err
			}
			// Stripe has nothing left to stop: record it here.
			if _, e := p.a.Store.DB.ExecContext(ctx, "UPDATE payment_subscriptions SET cancel_at_period_end=1,updated_at=? WHERE id=? AND user_id=?",
				p.a.nowUnix(), id, uid); e != nil {
				return done, e
			}
			reason = why + "; local only: " + gone
		}
		done = append(done, id)
		if onStopped != nil {
			if err := onStopped(id); err != nil {
				return done, err
			}
		}
		if err := p.a.audit(ctx, nil, actor, "payment.subscription.renewal_stopped", id, reason); err != nil {
			return done, err
		}
	}
	return done, nil
}

func usrPausedKey(uid int64) string { return fmt.Sprintf("%s%d", usrPausedKVPrefix, uid) }

// usrPausedIDs is json.loads(kv_get(key) or '[]').
func (p usrRenewals) pausedIDs(ctx context.Context, key string) ([]string, error) {
	raw, ok, err := p.a.Store.KVGet(ctx, key)
	if err != nil {
		return nil, err
	}
	if !ok || raw == "" {
		raw = "[]"
	}
	v, err := parsePyJSON([]byte(raw))
	if err != nil {
		return nil, err
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("payments: %s is not a list", key)
	}
	out := make([]string, 0, len(list))
	for _, x := range list {
		out = append(out, pyStr(x))
	}
	return out, nil
}

func usrJSONList(ids []string) string {
	l := make([]any, len(ids))
	for i, s := range ids {
		l[i] = s
	}
	b, _ := pyJSON(l, true) // json.dumps default: ensure_ascii, ", " separators
	return string(b)
}

// PauseRenewals mirrors payments.pause_renewals.
func (p usrRenewals) PauseRenewals(ctx context.Context, uid int64, actor string) ([]string, error) {
	key := usrPausedKey(uid)
	remember := func(subID string) error {
		ids, err := p.pausedIDs(ctx, key)
		if err != nil {
			return err
		}
		set := map[string]bool{subID: true}
		for _, s := range ids {
			set[s] = true
		}
		all := make([]string, 0, len(set))
		for s := range set {
			all = append(all, s)
		}
		sort.Strings(all)
		return p.a.Store.KVSet(ctx, key, usrJSONList(all), p.a.nowUnix())
	}
	return p.StopRenewals(ctx, uid, actor, "user suspended", remember)
}

// ResumeRenewals mirrors payments.resume_renewals.
func (p usrRenewals) ResumeRenewals(ctx context.Context, uid int64, actor string) ([]string, error) {
	key := usrPausedKey(uid)
	ids, err := p.pausedIDs(ctx, key)
	if err != nil {
		return nil, err
	}
	done := []string{}
	if len(ids) == 0 {
		return done, nil
	}
	left := append([]string(nil), ids...)
	for _, subID := range ids {
		row, err := usrRow(ctx, p.a.Store.DB, "SELECT id FROM payment_subscriptions WHERE id=? AND user_id=? AND cancel_at_period_end=1 AND state IN ("+
			sqlInList(len(usrLiveSub))+")", append([]any{subID, uid}, usrLiveSub...)...)
		if err != nil {
			return done, err
		}
		if row != nil {
			if err := p.setRenewal(ctx, uid, subID, false); err != nil {
				return done, err
			}
			done = append(done, subID)
			if err := p.a.audit(ctx, nil, actor, "payment.subscription.renewal_resumed", subID, "user restored"); err != nil {
				return done, err
			}
		}
		for i, s := range left {
			if s == subID {
				left = append(left[:i:i], left[i+1:]...)
				break
			}
		}
		if err := p.a.Store.KVSet(ctx, key, usrJSONList(left), p.a.nowUnix()); err != nil {
			return done, err
		}
	}
	return done, nil
}

// HasOrders mirrors payments.has_orders.
func (p usrRenewals) HasOrders(ctx context.Context, uid int64) (bool, error) {
	row, err := usrRow(ctx, p.a.Store.DB, "SELECT 1 FROM payment_orders WHERE user_id=? LIMIT 1", uid)
	if err != nil {
		return false, err
	}
	return row != nil, nil
}

// stripeGoneCheck is off only in the Python-oracle replays (their
// recorded side calls end with the failed POST).
var stripeGoneCheck = true

// stripeSubscriptionGone asks Stripe (the node's own key) whether a
// subscription has nothing left to stop: missing (resource_missing),
// already canceled/expired or set to end, or - in test mode - a key Stripe
// no longer accepts. Returns the reason, "" when Stripe still has a live
// subscription or could not be asked (network): then the caller fails as
// before. The key is never logged.
func (a *App) stripeSubscriptionGone(ctx context.Context, subID string) string {
	if !stripeGoneCheck {
		return ""
	}
	cfg, err := a.payConfig(ctx, "stripe")
	if err != nil {
		return ""
	}
	key, _ := cfg["api_key"].(string)
	test, _ := cfg["test"].(bool)
	if key == "" {
		return "the node has no Stripe key"
	}
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(c, "GET", "https://api.stripe.com/v1/subscriptions/"+url.PathEscape(subID), nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Authorization", "Bearer "+key)
	client := &http.Client{Transport: a.PayTransport}
	resp, err := client.Do(req)
	if err != nil || resp == nil || resp.Body == nil {
		return ""
	}
	defer resp.Body.Close()
	var body struct {
		Error *struct {
			Type string `json:"type"`
			Code string `json:"code"`
		} `json:"error"`
		Status            string `json:"status"`
		CancelAtPeriodEnd bool   `json:"cancel_at_period_end"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body)
	switch {
	case body.Error != nil && body.Error.Code == "resource_missing":
		return "Stripe: resource_missing"
	case body.Error != nil && test && (body.Error.Type == "authentication_error" || resp.StatusCode == 401):
		return "Stripe test mode: key not accepted (" + body.Error.Code + ")"
	case body.Error == nil && (body.Status == "canceled" || body.Status == "incomplete_expired"):
		return "Stripe: subscription " + body.Status
	case body.Error == nil && body.CancelAtPeriodEnd:
		return "Stripe: renewal already stopped"
	}
	return ""
}
