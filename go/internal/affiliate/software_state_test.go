package affiliate_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"openwises/platform/internal/affiliate"
	"openwises/platform/internal/hub"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/paymentprotocol"
	"openwises/platform/internal/paymentsvc"
	"openwises/platform/internal/portal"
)

// The live environment is entirely synthetic. Both transports below are local
// fakes; no merchant account, provider credential or outbound HTTP is used.
type commissionProvider struct {
	mu      sync.Mutex
	objects map[string]map[string]any
}

func (p *commissionProvider) call(provider, method, path string, data map[string]any, key string) (map[string]any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if provider == "nowpayments" {
		if method == "POST" && path == "invoice" {
			id := fmt.Sprint(data["order_id"])
			p.objects["payment/pay_"+id] = map[string]any{"payment_id": "pay_" + id, "invoice_id": "inv_" + id, "order_id": id, "price_amount": fmt.Sprint(data["price_amount"]), "price_currency": data["price_currency"], "payment_status": "finished"}
			return map[string]any{"id": "inv_" + id, "invoice_url": "https://invoice.nowpayments.io/synthetic_" + id}, nil
		}
		if method == "GET" {
			if m := p.objects[path]; m != nil {
				return m, nil
			}
		}
		return nil, errors.New("unexpected synthetic NOW request")
	}
	if provider != "stripe" {
		return nil, errors.New("unexpected provider")
	}
	if method == "POST" && path == "checkout/sessions" {
		id := fmt.Sprint(data["client_reference_id"])
		amount, _ := strconv.ParseInt(fmt.Sprint(data["line_items[0][price_data][unit_amount]"]), 10, 64)
		cur := data["line_items[0][price_data][currency]"]
		p.objects["checkout/sessions/cs_"+id] = map[string]any{"id": "cs_" + id, "client_reference_id": id, "amount_total": amount, "currency": cur, "mode": "payment", "payment_status": "paid", "status": "complete", "livemode": true, "payment_intent": "pi_" + id, "customer": "cus_synthetic"}
		p.objects["payment_intents/pi_"+id] = map[string]any{"id": "pi_" + id, "amount": amount, "amount_received": amount, "currency": cur, "status": "succeeded", "livemode": true, "latest_charge": "ch_" + id, "customer": "cus_synthetic"}
		p.objects["charges/ch_"+id] = map[string]any{"id": "ch_" + id, "payment_intent": "pi_" + id, "amount": amount, "amount_captured": amount, "currency": cur, "amount_refunded": int64(0), "paid": true, "disputed": false, "refunded": false, "livemode": true, "customer": "cus_synthetic"}
		if data["mode"] == "subscription" {
			p.objects["checkout/sessions/cs_"+id]["mode"] = "subscription"
			p.objects["checkout/sessions/cs_"+id]["subscription"] = "sub_" + id
			p.objects["subscriptions/sub_"+id] = map[string]any{"id": "sub_" + id, "metadata": map[string]any{"local_order": id}, "customer": "cus_synthetic", "status": "active", "cancel_at_period_end": false, "latest_invoice": "in_" + id, "items": map[string]any{"data": []any{map[string]any{"id": "si_" + id, "quantity": int64(1), "price": map[string]any{"id": "price_" + id, "unit_amount": amount, "currency": cur, "recurring": map[string]any{"interval": "month", "interval_count": int64(1)}}}}}}
			p.addInvoice(id, "in_"+id, 1800000000, 1800000000+30*86400, "subscription_create")
		}
		return map[string]any{"id": "cs_" + id, "url": "https://checkout.stripe.com/c/synthetic_" + id}, nil
	}
	if method == "POST" && path == "refunds" {
		id := fmt.Sprint(data["metadata[local_order]"])
		rid := "re_" + fmt.Sprint(data["metadata[software_refund]"])
		m := map[string]any{"id": rid, "amount": commissionNumber(data["amount"]), "currency": "usd", "payment_intent": data["payment_intent"], "status": "succeeded", "metadata": map[string]any{"local_order": id, "software_refund": data["metadata[software_refund]"]}}
		p.objects["refunds/"+rid] = m
		p.objects["charges/ch_"+id]["amount_refunded"] = commissionNumber(data["amount"])
		p.objects["charges/ch_"+id]["refunded"] = true
		return m, nil
	}
	if method == "GET" && strings.HasPrefix(path, "invoice_payments?") {
		q, _ := url.ParseQuery(strings.TrimPrefix(path, "invoice_payments?"))
		iid := q.Get("invoice")
		inv := p.objects["invoices/"+iid]
		if inv == nil {
			return nil, errors.New("unknown invoice")
		}
		order := fmt.Sprint(inv["local_order"])
		return map[string]any{"has_more": false, "data": []any{map[string]any{"id": "inpay_" + iid, "invoice": iid, "status": "paid", "amount_paid": inv["amount_paid"], "currency": inv["currency"], "livemode": true, "payment": map[string]any{"type": "payment_intent", "payment_intent": "pi_" + order}}}}, nil
	}
	if method == "GET" && strings.HasPrefix(path, "refunds?payment_intent=") {
		list := []any{}
		for path, m := range p.objects {
			if strings.HasPrefix(path, "refunds/") {
				list = append(list, m)
			}
		}
		return map[string]any{"data": list, "has_more": false}, nil
	}
	if method == "GET" {
		if m := p.objects[path]; m != nil {
			return m, nil
		}
	}
	return nil, fmt.Errorf("unexpected synthetic %s %s", method, path)
}

type commissionAccrual struct{ s *affiliate.Service }

func (a commissionAccrual) Accrue(o paymentsvc.Order) error {
	_, e := a.s.Accrue(context.Background(), affiliate.OrderFact{OwnerID: o.OwnerID, ID: o.ID, Amount: o.Amount, Currency: o.Currency})
	return e
}

type commissionFixture struct {
	a               *portal.Accounts
	s               *affiliate.Service
	pay, admin      *paymentsvc.PersistentService
	now             atomic.Int64
	provider        *commissionProvider
	offer, revision string
	refundHook      func(*sql.Tx, string, string) error
}

func newCommissionFixture(t *testing.T, http affiliate.PayoutHTTP) *commissionFixture {
	t.Helper()
	f := &commissionFixture{provider: &commissionProvider{objects: map[string]map[string]any{}}}
	f.now.Store(1800000000)
	dir := filepath.Join(t.TempDir(), "customer")
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	a, e := portal.Open(dir, portal.PlaneCustomer, portal.CustomerOrigin)
	if e != nil {
		t.Fatal(e)
	}
	f.a = a
	a.Clock = f.now.Load
	t.Cleanup(func() { a.Close() })
	for _, id := range []string{"referrer", "buyer"} {
		if e = a.InsertAccount(id, id+"@example.invalid", "", "buyer", true); e != nil {
			t.Fatal(e)
		}
	}
	f.s, e = affiliate.NewService(portalPort{a}, http)
	if e != nil {
		t.Fatal(e)
	}
	ref, e := f.s.ForUser(context.Background(), "referrer")
	if e != nil {
		t.Fatal(e)
	}
	if ok, e := f.s.Attribute(context.Background(), "buyer@example.invalid", ref.ReferralCode, ""); e != nil || !ok {
		t.Fatalf("attribute %v %v", ok, e)
	}
	orders := hub.NewOrderLicenses(a)
	if e = orders.Initialize(); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{licensing.AuthoritySchema, licensing.EnrollmentSchema} {
		if _, e = a.DB().Exec(q); e != nil {
			t.Fatal(e)
		}
	}
	f.refundHook = f.s.ReverseSoftwareOrderInTx
	f.pay, e = paymentsvc.New(a, paymentsvc.Options{BaseURL: portal.CustomerOrigin, CollectionEnabled: true, Transport: f.provider.call, Projector: hub.NewPaymentProjector(orders), Accrual: commissionAccrual{f.s}, OnTerminal: func(tx *sql.Tx, id, reason string) error { return f.refundHook(tx, id, reason) }, AuthorizeAdmin: func(ctx context.Context, actor string) error {
		if actor != "synthetic_admin" {
			return errors.New("denied")
		}
		return nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	if e = f.pay.Initialize(); e != nil {
		t.Fatal(e)
	}
	f.admin = f.pay.WithAdminContext(context.Background())
	if e = f.admin.SaveProvider("synthetic_admin", "stripe", map[string]string{"enabled": "1", "confirm_live": "1", "environment": "live", "api_key": "sk_live_synthetic", "webhook_secret": "whsec_synthetic", "stripe_mode": "direct"}); e != nil {
		t.Fatal(e)
	}
	f.offer, e = f.admin.SaveOffer("synthetic_admin", map[string]string{"product_ref": "software-independent", "name": "Independent software", "price": "500.00", "days": "30", "max_instances": "2", "kind": "once", "currency": "usd", "enabled": "1"})
	if e != nil {
		t.Fatal(e)
	}
	list, e := f.pay.Offers()
	if e != nil || len(list) != 1 {
		t.Fatal(e)
	}
	f.revision, e = paymentsvc.OfferRevision(list[0])
	if e != nil {
		t.Fatal(e)
	}
	return f
}
func (f *commissionFixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, e := f.a.DB().Exec(q, args...); e != nil {
		t.Fatal(e)
	}
}
func (f *commissionFixture) scalar(t *testing.T, q string, args ...any) string {
	t.Helper()
	var s string
	if e := f.a.DB().QueryRow(q, args...).Scan(&s); e != nil {
		t.Fatal(e)
	}
	return s
}
func (f *commissionFixture) collect(t *testing.T) string { return f.collectFor(t, "buyer") }
func (f *commissionFixture) collectFor(t *testing.T, owner string) string {
	t.Helper()
	id, _, e := f.pay.CheckoutConfirmed(owner, f.offer, "stripe", f.revision)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := json.Marshal(map[string]any{"type": "checkout.session.completed", "livemode": true, "data": map[string]any{"object": map[string]any{"id": "cs_" + id}}})
	stamp := strconv.FormatInt(f.now.Load(), 10)
	m := hmac.New(sha256.New, []byte("whsec_synthetic"))
	m.Write([]byte(stamp + "."))
	m.Write(body)
	status, e := f.pay.Webhook("stripe", body, "t="+stamp+",v1="+hex.EncodeToString(m.Sum(nil)))
	if e == nil && status == "awaiting_invoice" {
		status, e = f.stripeEvent(t, "invoice.paid", "in_"+id)
	}
	if e != nil || status != "verified" {
		t.Fatalf("verified %s %v", status, e)
	}
	return id
}
func (f *commissionFixture) refund(t *testing.T, id string) error {
	t.Helper()
	_, e := f.admin.RequestRefund("synthetic_admin", id, "checkout:cs_"+id, 50000, "usd", true)
	return e
}
func (f *commissionFixture) fund(t *testing.T) int64 {
	t.Helper()
	ctx := context.Background()
	rows, e := f.s.Commissions(ctx, "referrer", 10)
	if e != nil || len(rows) != 1 {
		t.Fatalf("commission %#v %v", rows, e)
	}
	if e = f.s.ReviewCommission(ctx, rows[0].ID, "approve", ""); e != nil {
		t.Fatal(e)
	}
	f.now.Add(31 * 86400)
	if e = f.s.SaveWallet(ctx, "referrer", "paypal", "referrer@example.invalid"); e != nil {
		t.Fatal(e)
	}
	if e = f.s.LockWallet(ctx, "referrer"); e != nil {
		t.Fatal(e)
	}
	if e = f.s.SetPIN(ctx, "referrer", "123456", ""); e != nil {
		t.Fatal(e)
	}
	id, e := f.s.RequestPayout(ctx, "referrer", "123456")
	if e != nil {
		t.Fatal(e)
	}
	return id
}
func commissionPayPalEnv(t *testing.T) {
	t.Setenv("AFFILIATE_PAYPAL_CLIENT_ID", "synthetic-client")
	t.Setenv("AFFILIATE_PAYPAL_CLIENT_SECRET", "synthetic-secret")
	t.Setenv("AFFILIATE_PAYPAL_MODE", "sandbox")
}
func commissionPayoutDetail(id int64, status string) map[string]any {
	return map[string]any{"batch_header": map[string]any{"payout_batch_id": "B_SYNTHETIC", "sender_batch_header": map[string]any{"sender_batch_id": fmt.Sprintf("affiliate-payout-%d", id)}}, "items": []any{map[string]any{"payout_batch_id": "B_SYNTHETIC", "payout_item_id": "I_SYNTHETIC", "transaction_status": status, "payout_item": map[string]any{"sender_item_id": fmt.Sprintf("payout-%d", id), "receiver": "referrer@example.invalid", "amount": map[string]any{"value": "15.00", "currency": "USD"}}, "payout_item_fee": map[string]any{"value": "0.25", "currency": "USD"}}}}
}

func TestSoftwareCommissionActualRefundHookAtomicAndNoResurrection(t *testing.T) {
	f := newCommissionFixture(t, nil)
	id := f.collect(t)
	if got := f.scalar(t, `SELECT status FROM affiliate_commissions WHERE order_id=?`, id); got != "pending" {
		t.Fatal(got)
	}
	// The real ledger callback fails after writing its own reversal. All of its
	// changes and the license revocation roll back with the payment transaction.
	f.refundHook = func(tx *sql.Tx, id, reason string) error {
		if e := f.s.ReverseSoftwareOrderInTx(tx, id, reason); e != nil {
			return e
		}
		return errors.New("synthetic audit boundary failure")
	}
	if e := f.refund(t, id); e == nil {
		t.Fatal("expected callback rollback")
	}
	if got := f.scalar(t, `SELECT status FROM affiliate_commissions WHERE order_id=?`, id); got != "pending" {
		t.Fatal("partial commission reversal", got)
	}
	if got := f.scalar(t, `SELECT state FROM central_payment_orders WHERE id=?`, id); got != "refund_pending" {
		t.Fatal("terminal escaped failed tx", got)
	}
	f.refundHook = f.s.ReverseSoftwareOrderInTx
	// The external refund already happened once; reconciliation is GET-only.
	attempt := f.scalar(t, `SELECT id FROM central_payment_refund_attempts WHERE order_id=?`, id)
	if _, e := f.admin.ReconcileRefund("synthetic_admin", attempt); e != nil {
		t.Fatal(e)
	}
	if got := f.scalar(t, `SELECT status FROM affiliate_commissions WHERE order_id=?`, id); got != "reversed" {
		t.Fatal(got)
	}
	if got := f.scalar(t, `SELECT outcome FROM affiliate_first_payments WHERE referred_user='buyer'`); got != "payment_reversed" {
		t.Fatal(got)
	}
	if _, e := f.s.Reconcile(context.Background(), 100); e != nil {
		t.Fatal(e)
	}
	f.collect(t)
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_commissions`); got != "1" {
		t.Fatal("first slot resurrected", got)
	}
}

func TestSoftwareCommissionRefundBeforeSubmissionMakesNoMoneyPost(t *testing.T) {
	commissionPayPalEnv(t)
	var f *commissionFixture
	var order string
	money := 0
	http := func(method, path string, _ map[string]string, _ []byte) (any, error) {
		if strings.Contains(path, "oauth2/token") {
			if e := f.refund(t, order); e != nil {
				t.Fatal(e)
			}
			return map[string]any{"access_token": "synthetic"}, nil
		}
		money++
		return nil, errors.New("must not submit")
	}
	f = newCommissionFixture(t, http)
	order = f.collect(t)
	rid := f.fund(t)
	if e := f.s.ResolvePayout(context.Background(), rid, "paid", "admin", ""); e == nil {
		t.Fatal("source changed while obtaining token")
	}
	if money != 0 {
		t.Fatal("refund before reservation still submitted", money)
	}
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_payout_submissions`); got != "0" {
		t.Fatal(got)
	}
	if e := f.s.ResolvePayout(context.Background(), rid, "reject", "admin", ""); e != nil {
		t.Fatal(e)
	}
	if got := f.scalar(t, `SELECT status FROM affiliate_commissions WHERE order_id=?`, order); got != "reversed" {
		t.Fatal("reject revived refunded commission", got)
	}
}

func TestSoftwareCommissionSubmissionBeforeRefundPreservesMoneyAndGETOnly(t *testing.T) {
	for _, final := range []string{"SUCCESS", "FAILED"} {
		t.Run(final, func(t *testing.T) {
			commissionPayPalEnv(t)
			var f *commissionFixture
			var order string
			var rid int64
			money := 0
			reconcile := false
			http := func(method, path string, _ map[string]string, body []byte) (any, error) {
				if strings.Contains(path, "oauth2/token") {
					return map[string]any{"access_token": "synthetic"}, nil
				}
				if method == "POST" {
					money++
					if !strings.Contains(string(body), `"currency":"USD"`) {
						t.Fatal("provider currency not ISO uppercase")
					}
					if e := f.refund(t, order); e != nil {
						t.Fatal(e)
					}
					return nil, errors.New("synthetic lost response")
				}
				if !reconcile {
					t.Fatal("unexpected pre-reconcile GET")
				}
				return commissionPayoutDetail(rid, final), nil
			}
			f = newCommissionFixture(t, http)
			order = f.collect(t)
			rid = f.fund(t)
			var uncertain *affiliate.PayoutUncertain
			if e := f.s.ResolvePayout(context.Background(), rid, "paid", "admin", ""); !errors.As(e, &uncertain) {
				t.Fatalf("want uncertain %v", e)
			}
			if got := f.scalar(t, `SELECT status FROM affiliate_commissions WHERE order_id=?`, order); got != "paid" {
				t.Fatal("in flight money was rewritten", got)
			}
			if e := f.s.ResolvePayout(context.Background(), rid, "paid", "admin", ""); e != nil {
				t.Fatal(e)
			}
			reconcile = true
			if _, e := f.s.ReconcilePayout(context.Background(), rid, "admin", "B_SYNTHETIC"); e != nil {
				t.Fatal(e)
			}
			if money != 1 {
				t.Fatal("money POST repeated", money)
			}
			want := "paid"
			if final == "FAILED" {
				want = "reversed"
			}
			if got := f.scalar(t, `SELECT status FROM affiliate_commissions WHERE order_id=?`, order); got != want {
				t.Fatal("canonical outcome or invalid release", got, want)
			}
			if got := f.scalar(t, `SELECT outcome FROM affiliate_first_payments WHERE referred_user='buyer'`); got != "payment_reversed" {
				t.Fatal(got)
			}
			if _, e := f.s.RequestPayout(context.Background(), "referrer", "123456"); e == nil {
				t.Fatal("refunded source became withdrawable")
			}
		})
	}
}

func TestSoftwareCommissionStrictSourceAndTierIsolation(t *testing.T) {
	f := newCommissionFixture(t, nil)
	id := f.collect(t)
	ctx := context.Background()
	f.exec(t, `UPDATE central_payment_orders SET state='paid_review' WHERE id=?`, id)
	rows, e := f.s.Commissions(ctx, "referrer", 10)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.s.ReviewCommission(ctx, rows[0].ID, "approve", ""); e == nil {
		t.Fatal("review accepted manual source")
	}
	if e = f.s.ReviewCommissionAs(ctx, rows[0].ID, "approve", "", "admin"); e == nil {
		t.Fatal("managed review accepted manual source")
	}
	if n, e := f.s.BulkApprove(ctx); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	f.exec(t, `UPDATE central_payment_orders SET state='verified' WHERE id=?`, id)
	if e = f.s.ReviewCommission(ctx, rows[0].ID, "approve", ""); e != nil {
		t.Fatal(e)
	}
	// A generic callback cannot revoke the platform's canonical tier decision.
	tier := licensing.TierOrderID("buyer")
	f.exec(t, `UPDATE affiliate_commissions SET order_id=? WHERE order_id=?`, tier, id)
	f.exec(t, `UPDATE central_payment_orders SET id=?,product_ref='openwises-tier',state='refunded' WHERE id=?`, tier, id)
	tx, e := f.a.DB().Begin()
	if e != nil {
		t.Fatal(e)
	}
	if e = f.s.ReverseSoftwareOrderInTx(tx, tier, "refunded"); e != nil {
		tx.Rollback()
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if got := f.scalar(t, `SELECT status FROM affiliate_commissions WHERE order_id=?`, tier); got != "approved" {
		t.Fatal("generic callback changed canonical tier commission", got)
	}
}

func commissionNumber(v any) int64 { n, _ := strconv.ParseInt(fmt.Sprint(v), 10, 64); return n }

func (f *commissionFixture) referAdditional(t *testing.T, owner string) {
	t.Helper()
	if e := f.a.InsertAccount(owner, owner+"@example.invalid", "", "buyer", true); e != nil {
		t.Fatal(e)
	}
	ref, e := f.s.ForUser(context.Background(), "referrer")
	if e != nil {
		t.Fatal(e)
	}
	if ok, e := f.s.Attribute(context.Background(), owner+"@example.invalid", ref.ReferralCode, ""); e != nil || !ok {
		t.Fatal(ok, e)
	}
}
func TestSoftwareCommissionMissedAccrualThenRefundConsumesFirstSlot(t *testing.T) {
	f := newCommissionFixture(t, nil)
	id := f.collect(t)
	f.exec(t, `DELETE FROM affiliate_commissions`)
	f.exec(t, `DELETE FROM affiliate_first_payments`)
	// The durable payment receipt alone remains sufficient to retain a refunded
	// first decision even if fact/outbox writing was absent in an older release.
	f.exec(t, `DELETE FROM central_payment_facts WHERE order_id=?`, id)
	if e := f.refund(t, id); e != nil {
		t.Fatal(e)
	}
	if got := f.scalar(t, `SELECT outcome FROM affiliate_first_payments WHERE referred_user='buyer'`); got != "payment_reversed" {
		t.Fatal(got)
	}
	f.now.Add(1)
	f.collect(t)
	if n := f.scalar(t, `SELECT count(*) FROM affiliate_commissions`); n != "0" {
		t.Fatal("late accrual revived first bonus", n)
	}
}
func TestSoftwareCommissionReconcileOrphanDoesNotStarveValidOwner(t *testing.T) {
	f := newCommissionFixture(t, nil)
	orphan := f.collect(t)
	f.now.Add(1)
	f.referAdditional(t, "buyer_two")
	valid := f.collectFor(t, "buyer_two")
	f.exec(t, `DELETE FROM affiliate_commissions`)
	f.exec(t, `DELETE FROM affiliate_first_payments`)
	f.exec(t, `DELETE FROM central_payment_orders WHERE id=?`, orphan)
	for i := 0; i < 2; i++ {
		if _, e := f.s.Reconcile(context.Background(), 1); e != nil {
			t.Fatal(e)
		}
	}
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_commissions WHERE order_id=?`, valid); got != "1" {
		t.Fatal("old orphan starved valid fact", got)
	}
	if got := f.scalar(t, `SELECT outcome FROM affiliate_first_payments WHERE referred_user='buyer'`); got != "source_review" {
		t.Fatal(got)
	}
	// Even a direct stale callback cannot turn orphan caller data into money.
	if ok, e := f.s.Accrue(context.Background(), affiliate.OrderFact{OwnerID: "buyer", ID: orphan, Amount: 50000, Currency: "usd"}); e != nil || ok {
		t.Fatal(ok, e)
	}
}
func TestSoftwareCommissionMixedCurrencyRefusedWithoutAllocation(t *testing.T) {
	f := newCommissionFixture(t, nil)
	f.collect(t)
	f.referAdditional(t, "buyer_two")
	id, e := f.admin.SaveOffer("synthetic_admin", map[string]string{"product_ref": "software-independent-eur", "name": "Separate EUR software", "price": "500.00", "days": "30", "max_instances": "2", "kind": "once", "currency": "eur", "enabled": "1"})
	if e != nil {
		t.Fatal(e)
	}
	offers, e := f.pay.Offers()
	if e != nil {
		t.Fatal(e)
	}
	f.offer = id
	for _, o := range offers {
		if o.ID == id {
			f.revision, e = paymentsvc.OfferRevision(o)
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	f.collectFor(t, "buyer_two")
	// Fund's approval is deliberately per commission, preserving both immutable
	// currencies rather than changing ledger rows to manufacture a mixed test.
	list, e := f.s.Commissions(context.Background(), "referrer", 10)
	if e != nil {
		t.Fatal(e)
	}
	for _, m := range list {
		if e = f.s.ReviewCommission(context.Background(), m.ID, "approve", ""); e != nil {
			t.Fatal(e)
		}
	}
	f.now.Add(31 * 86400)
	if e = f.s.SaveWallet(context.Background(), "referrer", "paypal", "referrer@example.invalid"); e != nil {
		t.Fatal(e)
	}
	if e = f.s.LockWallet(context.Background(), "referrer"); e != nil {
		t.Fatal(e)
	}
	if e = f.s.SetPIN(context.Background(), "referrer", "123456", ""); e != nil {
		t.Fatal(e)
	}
	if _, e = f.s.RequestPayout(context.Background(), "referrer", "123456"); e == nil || !strings.Contains(e.Error(), "Mixed currencies") {
		t.Fatal("mixed money accepted", e)
	}
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_payout_requests`); got != "0" {
		t.Fatal(got)
	}
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_commissions WHERE payout_request_id IS NOT NULL`); got != "0" {
		t.Fatal(got)
	}
}
func TestSoftwareCommissionConcurrentApprovalsReserveOnce(t *testing.T) {
	commissionPayPalEnv(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var tokenOnce sync.Once
	var posts atomic.Int64
	http := func(method, path string, _ map[string]string, _ []byte) (any, error) {
		if strings.Contains(path, "oauth2/token") {
			tokenOnce.Do(func() { close(entered) })
			<-release
			return map[string]any{"access_token": "synthetic"}, nil
		}
		posts.Add(1)
		return nil, errors.New("synthetic lost payout")
	}
	f := newCommissionFixture(t, http)
	f.collect(t)
	rid := f.fund(t)
	done := make(chan error, 1)
	go func() { done <- f.s.ResolvePayout(context.Background(), rid, "paid", "admin_one", "") }()
	select {
	case <-entered:
	case e := <-done:
		t.Fatalf("submission failed before token: %v", e)
	case <-time.After(5 * time.Second):
		t.Fatal("submission did not reach token boundary")
	}
	if e := f.s.ResolvePayout(context.Background(), rid, "paid", "admin_two", ""); e != nil {
		t.Fatal(e)
	}
	close(release)
	var unknown *affiliate.PayoutUncertain
	if e := <-done; !errors.As(e, &unknown) {
		t.Fatal(e)
	}
	if posts.Load() != 1 {
		t.Fatal("duplicate money mutation", posts.Load())
	}
	if n := f.scalar(t, `SELECT count(*) FROM affiliate_payout_submissions`); n != "1" {
		t.Fatal(n)
	}
}

// addInvoice is called under the synthetic provider lock (or before any call).
func (p *commissionProvider) addInvoice(order, iid string, start, end int64, reason string) {
	pi := p.objects["payment_intents/pi_"+order]
	amount, cur := pi["amount"], pi["currency"]
	p.objects["invoices/"+iid] = map[string]any{"id": iid, "local_order": order, "parent": map[string]any{"type": "subscription_details", "subscription_details": map[string]any{"subscription": "sub_" + order}}, "livemode": true, "customer": "cus_synthetic", "amount_paid": amount, "amount_due": amount, "amount_remaining": int64(0), "currency": cur, "status": "paid", "period_end": end, "billing_reason": reason, "collection_method": "charge_automatically", "lines": map[string]any{"has_more": false, "data": []any{map[string]any{"id": "il_" + iid, "amount": amount, "currency": cur, "quantity": int64(1), "quantity_decimal": "1", "period": map[string]any{"start": start, "end": end}, "parent": map[string]any{"type": "subscription_item_details", "subscription_item_details": map[string]any{"subscription": "sub_" + order, "subscription_item": "si_" + order, "proration": false}}, "pricing": map[string]any{"type": "price_details", "price_details": map[string]any{"price": "price_" + order}}}}}}
}
func (f *commissionFixture) stripeEvent(t *testing.T, kind, id string) (string, error) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"type": kind, "livemode": true, "data": map[string]any{"object": map[string]any{"id": id}}})
	stamp := strconv.FormatInt(f.now.Load(), 10)
	m := hmac.New(sha256.New, []byte("whsec_synthetic"))
	m.Write([]byte(stamp + "."))
	m.Write(body)
	return f.pay.Webhook("stripe", body, "t="+stamp+",v1="+hex.EncodeToString(m.Sum(nil)))
}
func (f *commissionFixture) revoke(t *testing.T, order string) {
	t.Helper()
	d, e := f.admin.ManagementOrder("synthetic_admin", order)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.admin.ReviewOrder("synthetic_admin", paymentsvc.ReviewInput{OrderID: order, ExpectedState: d.Order.State, ExpectedReason: d.Order.ReviewReason, ExpectedToken: d.ReviewToken, ExpectedUpdated: d.Order.Updated, Decision: "revoke", Confirmed: true}); e != nil {
		t.Fatal(e)
	}
}
func TestSoftwareCommissionSubscriptionReceiptsRenewalAndTerminal(t *testing.T) {
	f := newCommissionFixture(t, nil)
	offer, e := f.admin.SaveOffer("synthetic_admin", map[string]string{"product_ref": "software-recurring", "name": "Recurring software", "price": "500.00", "days": "30", "max_instances": "2", "kind": "subscription", "interval": "month", "currency": "usd", "enabled": "1"})
	if e != nil {
		t.Fatal(e)
	}
	offers, e := f.pay.Offers()
	if e != nil {
		t.Fatal(e)
	}
	f.offer = offer
	for _, o := range offers {
		if o.ID == offer {
			f.revision, e = paymentsvc.OfferRevision(o)
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	order := f.collect(t)
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_commissions WHERE order_id=?`, order); got != "1" {
		t.Fatal("subscription failed accrual", got)
	}
	if got := f.scalar(t, `SELECT id FROM central_payment_subscriptions WHERE order_id=?`, order); got != "sub_"+order {
		t.Fatal(got)
	}
	// The first verified receipt remains the commission source across renewals.
	f.now.Add(30 * 86400)
	f.provider.mu.Lock()
	f.provider.addInvoice(order, "in_renewal", f.now.Load(), f.now.Load()+30*86400, "subscription_cycle")
	f.provider.objects["subscriptions/sub_"+order]["latest_invoice"] = "in_renewal"
	f.provider.mu.Unlock()
	if status, e := f.stripeEvent(t, "invoice.paid", "in_renewal"); e != nil || status != "verified" {
		t.Fatal(status, e)
	}
	list, e := f.s.Commissions(context.Background(), "referrer", 10)
	if e != nil || len(list) != 1 {
		t.Fatal(len(list), e)
	}
	if e = f.s.ReviewCommission(context.Background(), list[0].ID, "approve", ""); e != nil {
		t.Fatal("real sub binding rejected", e)
	}
	f.revoke(t, order)
	f.provider.mu.Lock()
	f.provider.addInvoice(order, "in_after_terminal", f.now.Load(), f.now.Load()+30*86400, "subscription_cycle")
	f.provider.objects["subscriptions/sub_"+order]["latest_invoice"] = "in_after_terminal"
	f.provider.mu.Unlock()
	if status, e := f.stripeEvent(t, "invoice.paid", "in_after_terminal"); e != nil || status != "paid_review" {
		t.Fatal(status, e)
	}
	if _, e = f.s.Reconcile(context.Background(), 100); e != nil {
		t.Fatal(e)
	}
	if got := f.scalar(t, `SELECT status FROM affiliate_commissions WHERE order_id=?`, order); got != "reversed" {
		t.Fatal("terminal renewed commission", got)
	}
	if got := f.scalar(t, `SELECT count(*) FROM central_payment_receipts WHERE order_id=?`, order); got != "3" {
		t.Fatal("new terminal money lost", got)
	}
}
func TestSoftwareCommissionNOWDistinctInvoicePaymentAndMissingFactTerminal(t *testing.T) {
	f := newCommissionFixture(t, nil)
	if e := f.admin.SaveProvider("synthetic_admin", "nowpayments", map[string]string{"enabled": "1", "environment": "live", "confirm_live": "1", "api_key": "synthetic_NOW_key", "webhook_secret": "synthetic_NOW_ipn"}); e != nil {
		t.Fatal(e)
	}
	order, _, e := f.pay.CheckoutConfirmed("buyer", f.offer, "nowpayments", f.revision)
	if e != nil {
		t.Fatal(e)
	}
	payload := map[string]any{"payment_id": "pay_" + order, "payment_status": "finished"}
	body, _ := json.Marshal(payload)
	canonical, e := paymentprotocol.CanonicalNOW(payload)
	if e != nil {
		t.Fatal(e)
	}
	m := hmac.New(sha512.New, []byte("synthetic_NOW_ipn"))
	m.Write([]byte(canonical))
	if status, e := f.pay.Webhook("nowpayments", body, hex.EncodeToString(m.Sum(nil))); e != nil || status != "verified" {
		t.Fatal(status, e)
	}
	if got := f.scalar(t, `SELECT provider_ref FROM central_payment_orders WHERE id=?`, order); got != "inv_"+order {
		t.Fatal(got)
	}
	if got := f.scalar(t, `SELECT receipt_id FROM central_payment_receipts WHERE order_id=?`, order); got != "payment:pay_"+order {
		t.Fatal(got)
	}
	list, e := f.s.Commissions(context.Background(), "referrer", 10)
	if e != nil || len(list) != 1 {
		t.Fatal("NOW real receipt did not accrue", len(list), e)
	}
	if e = f.s.ReviewCommission(context.Background(), list[0].ID, "approve", ""); e != nil {
		t.Fatal("NOW source cannot approve", e)
	}
	f.exec(t, `DELETE FROM affiliate_commissions`)
	f.exec(t, `DELETE FROM affiliate_first_payments`)
	f.exec(t, `DELETE FROM central_payment_facts WHERE order_id=?`, order)
	f.revoke(t, order)
	if got := f.scalar(t, `SELECT outcome FROM affiliate_first_payments WHERE referred_user='buyer'`); got != "payment_reversed" {
		t.Fatal("missing NOW fact released first slot", got)
	}
	f.now.Add(1)
	f.collect(t)
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_commissions`); got != "0" {
		t.Fatal("NOW terminal source revived bonus", got)
	}
}

func (f *commissionFixture) release(t *testing.T, id string) {
	t.Helper()
	d, e := f.admin.ManagementOrder("synthetic_admin", id)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.admin.ReviewOrder("synthetic_admin", paymentsvc.ReviewInput{OrderID: id, ExpectedState: d.Order.State, ExpectedReason: d.Order.ReviewReason, ExpectedToken: d.ReviewToken, ExpectedUpdated: d.Order.Updated, Decision: "release", Confirmed: true}); e != nil {
		t.Fatal(e)
	}
}
func TestSoftwareCommissionHeldSameOrderResumesAfterActualReviewRelease(t *testing.T) {
	f := newCommissionFixture(t, nil)
	id := f.collect(t)
	f.exec(t, `DELETE FROM affiliate_commissions`)
	f.exec(t, `DELETE FROM affiliate_first_payments`)
	f.exec(t, `UPDATE central_payment_orders SET state='paid_review' WHERE id=?`, id)
	f.exec(t, `UPDATE central_payment_receipts SET state='paid_review' WHERE order_id=?`, id)
	if ok, e := f.s.Accrue(context.Background(), affiliate.OrderFact{OwnerID: "buyer", ID: id, Amount: 50000, Currency: "usd"}); e != nil || ok {
		t.Fatal(ok, e)
	}
	if got := f.scalar(t, `SELECT outcome FROM affiliate_first_payments WHERE referred_user='buyer'`); got != "source_review" {
		t.Fatal(got)
	}
	f.release(t, id)
	if n, e := f.s.Reconcile(context.Background(), 1); e != nil || n != 1 {
		t.Fatal("same paid order never recovered", n, e)
	}
	if got := f.scalar(t, `SELECT outcome FROM affiliate_first_payments WHERE referred_user='buyer'`); got != "commission" {
		t.Fatal(got)
	}
	if e := f.refund(t, id); e != nil {
		t.Fatal(e)
	}
	if n, e := f.s.Reconcile(context.Background(), 1); e != nil || n != 0 {
		t.Fatal("permanent reversed outcome recovered", n, e)
	}
}
func TestSoftwareCommissionEarlierReceiptWithoutFactCannotStarveHealthyOwner(t *testing.T) {
	f := newCommissionFixture(t, nil)
	earlier := f.collect(t)
	f.exec(t, `DELETE FROM affiliate_commissions`)
	f.exec(t, `DELETE FROM affiliate_first_payments`)
	f.exec(t, `DELETE FROM central_payment_facts WHERE order_id=?`, earlier)
	f.exec(t, `UPDATE central_payment_orders SET state='paid_review' WHERE id=?`, earlier)
	f.exec(t, `UPDATE central_payment_receipts SET state='paid_review' WHERE order_id=?`, earlier)
	offer, e := f.admin.SaveOffer("synthetic_admin", map[string]string{"product_ref": "software-another", "name": "Another offer", "price": "500.00", "days": "30", "max_instances": "2", "kind": "once", "currency": "usd", "enabled": "1"})
	if e != nil {
		t.Fatal(e)
	}
	offers, e := f.pay.Offers()
	if e != nil {
		t.Fatal(e)
	}
	f.offer = offer
	for _, o := range offers {
		if o.ID == offer {
			f.revision, e = paymentsvc.OfferRevision(o)
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	f.now.Add(1)
	later := f.collect(t)
	f.referAdditional(t, "zz_healthy")
	f.now.Add(1)
	healthy := f.collectFor(t, "zz_healthy")
	f.exec(t, `DELETE FROM affiliate_commissions`)
	f.exec(t, `DELETE FROM affiliate_first_payments`)
	for i := 0; i < 2; i++ {
		if _, e = f.s.Reconcile(context.Background(), 1); e != nil {
			t.Fatal(e)
		}
	}
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_commissions WHERE order_id=?`, healthy); got != "1" {
		t.Fatal("held earlier receipt starved another owner", got)
	}
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_commissions WHERE order_id=?`, later); got != "0" {
		t.Fatal("later order stole first-payment slot", got)
	}
	f.release(t, earlier)
	for i := 0; i < 3; i++ {
		if _, e = f.s.Reconcile(context.Background(), 1); e != nil {
			t.Fatal(e)
		}
	}
	if got := f.scalar(t, `SELECT order_id FROM affiliate_commissions WHERE referred_user='buyer'`); got != earlier {
		t.Fatal("recovered wrong first payment", got)
	}
}
func TestSoftwareCommissionReservedProductPreservesLegacyTierLedger(t *testing.T) {
	f := newCommissionFixture(t, nil)
	id := f.collect(t)
	f.exec(t, `UPDATE central_payment_orders SET product_ref=?,state='refunded' WHERE id=?`, licensing.TierProductRef, id)
	tx, e := f.a.DB().Begin()
	if e != nil {
		t.Fatal(e)
	}
	if e = f.s.ReverseSoftwareOrderInTx(tx, id, "refunded"); e != nil {
		tx.Rollback()
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	list, e := f.s.Commissions(context.Background(), "referrer", 10)
	if e != nil || len(list) != 1 || list[0].Status != "pending" {
		t.Fatal("generic reversed reserved tier commission", list, e)
	}
	if e = f.s.ReviewCommission(context.Background(), list[0].ID, "approve", ""); e != nil {
		t.Fatal("legacy tier commission contract changed", e)
	}
	if ok, e := f.s.Accrue(context.Background(), affiliate.OrderFact{OwnerID: "buyer", ID: id, Amount: 50000, Currency: "usd"}); e != nil || ok {
		t.Fatal("generic accrued reserved tier product", ok, e)
	}
}

func TestSoftwareCommissionMissingStrongLedgerNeverDowngradesToLegacy(t *testing.T) {
	commissionPayPalEnv(t)
	var calls atomic.Int64
	http := func(string, string, map[string]string, []byte) (any, error) {
		calls.Add(1)
		return nil, errors.New("must not reach provider")
	}
	f := newCommissionFixture(t, http)
	f.collect(t)
	rid := f.fund(t)
	f.exec(t, `DROP TABLE central_payment_orders`)
	if e := f.s.ResolvePayout(context.Background(), rid, "paid", "admin", ""); e == nil {
		t.Fatal("missing strong ledger fell back to legacy")
	}
	if calls.Load() != 0 {
		t.Fatal("provider called with missing strong ledger", calls.Load())
	}
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_payout_submissions`); got != "0" {
		t.Fatal(got)
	}
	// A newly constructed production component must pin before it is exposed,
	// even if the table disappeared before process startup.
	restarted, e := affiliate.NewService(portalPort{f.a}, http)
	if e != nil {
		t.Fatal(e)
	}
	restarted.RequireSoftwareLedger()
	if e = restarted.ResolvePayout(context.Background(), rid, "paid", "admin", ""); e == nil {
		t.Fatal("production pin allowed restart downgrade")
	}
	if calls.Load() != 0 {
		t.Fatal("restarted service reached provider", calls.Load())
	}
}

func (f *commissionFixture) addOtherReferrer(t *testing.T) {
	t.Helper()
	if e := f.a.InsertAccount("other_referrer", "other_referrer@example.invalid", "", "buyer", true); e != nil {
		t.Fatal(e)
	}
	if _, e := f.s.ForUser(context.Background(), "other_referrer"); e != nil {
		t.Fatal(e)
	}
}
func TestSoftwareCommissionFrozenBeneficiaryBindsAllMoneyEntrances(t *testing.T) {
	commissionPayPalEnv(t)
	var calls atomic.Int64
	http := func(string, string, map[string]string, []byte) (any, error) {
		calls.Add(1)
		return nil, errors.New("must not call provider")
	}
	f := newCommissionFixture(t, http)
	id := f.collect(t)
	f.addOtherReferrer(t)
	list, e := f.s.Commissions(context.Background(), "referrer", 10)
	if e != nil {
		t.Fatal(e)
	}
	mid := list[0].ID
	f.exec(t, `UPDATE affiliate_commissions SET affiliate_user='other_referrer' WHERE id=?`, mid)
	if e = f.s.ReviewCommission(context.Background(), mid, "approve", ""); e == nil {
		t.Fatal("wrong beneficiary approved")
	}
	if e = f.s.ReviewCommissionAs(context.Background(), mid, "approve", "", "admin"); e == nil {
		t.Fatal("wrong beneficiary managed-approved")
	}
	if n, e := f.s.BulkApprove(context.Background()); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	// Begin from a legitimately approved A commission, then reproduce a corrupt
	// old beneficiary field. All amount/currency/order/receipt checks still pass.
	f.exec(t, `UPDATE affiliate_commissions SET affiliate_user='referrer' WHERE id=?`, mid)
	if e = f.s.ReviewCommission(context.Background(), mid, "approve", ""); e != nil {
		t.Fatal(e)
	}
	f.exec(t, `UPDATE affiliate_commissions SET affiliate_user='other_referrer' WHERE id=?`, mid)
	f.now.Add(31 * 86400)
	if e = f.s.SaveWallet(context.Background(), "other_referrer", "paypal", "other_referrer@example.invalid"); e != nil {
		t.Fatal(e)
	}
	if e = f.s.LockWallet(context.Background(), "other_referrer"); e != nil {
		t.Fatal(e)
	}
	if e = f.s.SetPIN(context.Background(), "other_referrer", "123456", ""); e != nil {
		t.Fatal(e)
	}
	if _, e = f.s.RequestPayout(context.Background(), "other_referrer", "123456"); e == nil {
		t.Fatal("wrong beneficiary allocated payout")
	}
	f.exec(t, `INSERT INTO affiliate_payout_requests(id,affiliate_user,amount,currency,method,address,status,created) VALUES(1,'other_referrer',1500,'usd','paypal','other_referrer@example.invalid','pending',?)`, f.now.Load())
	f.exec(t, `UPDATE affiliate_commissions SET status='paid',payout_request_id=1 WHERE order_id=?`, id)
	if e = f.s.ResolvePayout(context.Background(), 1, "paid", "admin", ""); e == nil {
		t.Fatal("old wrong-beneficiary request submitted")
	}
	if calls.Load() != 0 {
		t.Fatal("provider reached on invalid beneficiary", calls.Load())
	}
}
func TestSoftwareCommissionBeneficiaryChangesBeforeReservationNeverPOST(t *testing.T) {
	commissionPayPalEnv(t)
	var f *commissionFixture
	var money atomic.Int64
	http := func(method, path string, _ map[string]string, _ []byte) (any, error) {
		if strings.Contains(path, "oauth2/token") {
			f.exec(t, `UPDATE affiliate_first_payments SET affiliate_user='other_referrer' WHERE referred_user='buyer'`)
			return map[string]any{"access_token": "synthetic"}, nil
		}
		money.Add(1)
		return nil, errors.New("must not send payout")
	}
	f = newCommissionFixture(t, http)
	f.collect(t)
	f.addOtherReferrer(t)
	rid := f.fund(t)
	if e := f.s.ResolvePayout(context.Background(), rid, "paid", "admin", ""); e == nil {
		t.Fatal("changed beneficiary still reserved")
	}
	if money.Load() != 0 {
		t.Fatal("wrong beneficiary money POST", money.Load())
	}
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_payout_submissions`); got != "0" {
		t.Fatal(got)
	}
}
func TestSoftwareCommissionHeldBeneficiaryCannotFollowChangedReferral(t *testing.T) {
	f := newCommissionFixture(t, nil)
	id := f.collect(t)
	f.addOtherReferrer(t)
	f.exec(t, `DELETE FROM affiliate_commissions`)
	f.exec(t, `DELETE FROM affiliate_first_payments`)
	f.exec(t, `UPDATE central_payment_orders SET state='paid_review' WHERE id=?`, id)
	f.exec(t, `UPDATE central_payment_receipts SET state='paid_review' WHERE order_id=?`, id)
	if ok, e := f.s.Accrue(context.Background(), affiliate.OrderFact{OwnerID: "buyer", ID: id, Amount: 50000, Currency: "usd"}); e != nil || ok {
		t.Fatal(ok, e)
	}
	f.exec(t, `UPDATE affiliate_refs SET affiliate_user='other_referrer' WHERE referred_user='buyer'`)
	f.release(t, id)
	if n, e := f.s.Reconcile(context.Background(), 1); e != nil || n != 0 {
		t.Fatal("held first slot changed beneficiary", n, e)
	}
	if got := f.scalar(t, `SELECT affiliate_user FROM affiliate_first_payments WHERE referred_user='buyer'`); got != "referrer" {
		t.Fatal(got)
	}
	if got := f.scalar(t, `SELECT outcome FROM affiliate_first_payments WHERE referred_user='buyer'`); got != "source_review" {
		t.Fatal(got)
	}
	if got := f.scalar(t, `SELECT count(*) FROM affiliate_commissions`); got != "0" {
		t.Fatal(got)
	}
}
