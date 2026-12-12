package paymentsvc_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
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

	"openwises/platform/internal/hub"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/paymentsvc"
	"openwises/platform/internal/portal"
	"openwises/platform/internal/storage/storagetest"
)

type testAdminKey struct{}
type syntheticProvider struct {
	mu                                                           sync.Mutex
	sessions, sub, invoices, intents, charges, disputes, refunds map[string]map[string]any
	checkoutCalls, refundPosts, allCalls                         int
	invoicePI                                                    map[string]string
	invoiceProofMode                                             string
	loseCheckout, loseRefund                                     bool
	refundStatus                                                 string
}

func clone(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var c map[string]any
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.UseNumber()
	_ = d.Decode(&c)
	return c
}
func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
func num(v any) int64 { n, _ := strconv.ParseInt(str(v), 10, 64); return n }
func (p *syntheticProvider) call(provider, method, path string, data map[string]any, key string) (map[string]any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.allCalls++
	if method == "POST" && path == "checkout/sessions" {
		p.checkoutCalls++
		order := str(data["client_reference_id"])
		id := "cs_" + order
		pi := "pi_" + order
		charge := "ch_" + order
		amount := num(data["line_items[0][price_data][unit_amount]"])
		currency := str(data["line_items[0][price_data][currency]"])
		p.sessions[id] = map[string]any{"id": id, "client_reference_id": order, "amount_total": amount, "currency": currency, "mode": data["mode"], "payment_status": "unpaid", "status": "open", "livemode": false, "payment_intent": pi, "customer": "cus_synthetic"}
		p.intents[pi] = map[string]any{"id": pi, "amount": amount, "currency": currency, "status": "succeeded", "livemode": false, "latest_charge": charge, "amount_received": amount, "customer": "cus_synthetic"}
		p.charges[charge] = map[string]any{"id": charge, "payment_intent": pi, "amount": amount, "currency": currency, "amount_refunded": int64(0), "amount_captured": amount, "paid": true, "disputed": false, "refunded": false, "livemode": false, "customer": "cus_synthetic"}
		if data["mode"] == "subscription" {
			sid := "sub_" + order
			iid := "in_" + order
			p.sessions[id]["subscription"] = sid
			p.invoicePI[iid] = pi
			count := num(data["line_items[0][price_data][recurring][interval_count]"])
			if count == 0 {
				count = 1
			}
			p.sub[sid] = map[string]any{"id": sid, "metadata": map[string]any{"local_order": order}, "customer": "cus_synthetic", "status": "active", "cancel_at_period_end": false, "latest_invoice": iid, "items": map[string]any{"data": []any{map[string]any{"quantity": int64(1), "price": map[string]any{"unit_amount": amount, "currency": currency, "recurring": map[string]any{"interval": data["line_items[0][price_data][recurring][interval]"], "interval_count": count}}}}}}
			p.invoices[iid] = map[string]any{"id": iid, "parent": map[string]any{"type": "subscription_details", "subscription_details": map[string]any{"subscription": sid}}, "livemode": false, "customer": "cus_synthetic", "amount_paid": amount, "currency": currency, "status": "paid", "period_end": int64(1800000000 + 30*86400)}
		}
		if data["mode"] == "subscription" {
			sid := "sub_" + order
			iid := "in_" + order
			items := p.sub[sid]["items"].(map[string]any)["data"].([]any)
			item := items[0].(map[string]any)
			item["id"] = "si_" + order
			item["price"].(map[string]any)["id"] = "price_" + order
			inv := p.invoices[iid]
			inv["amount_due"] = amount
			inv["amount_remaining"] = int64(0)
			inv["billing_reason"] = "subscription_create"
			inv["collection_method"] = "charge_automatically"
			inv["lines"] = map[string]any{"has_more": false, "data": []any{map[string]any{"id": "il_" + order, "amount": amount, "currency": currency, "quantity": int64(1), "quantity_decimal": "1", "period": map[string]any{"start": int64(1800000000), "end": int64(1800000000 + 30*86400)}, "parent": map[string]any{"type": "subscription_item_details", "subscription_item_details": map[string]any{"subscription": sid, "subscription_item": "si_" + order, "proration": false}}, "pricing": map[string]any{"type": "price_details", "price_details": map[string]any{"price": "price_" + order}}}}}
		}
		if p.loseCheckout {
			return nil, errors.New("synthetic lost checkout response")
		}
		return map[string]any{"id": id, "url": "https://checkout.stripe.com/c/synthetic_" + order}, nil
	}
	if method == "POST" && path == "refunds" {
		p.refundPosts++
		id := "re_" + str(data["metadata[software_refund]"])
		pi := str(data["payment_intent"])
		status := p.refundStatus
		if status == "" {
			status = "succeeded"
		}
		m := map[string]any{"id": id, "amount": data["amount"], "currency": "usd", "payment_intent": pi, "status": status, "metadata": map[string]any{"software_refund": data["metadata[software_refund]"], "local_order": data["metadata[local_order]"]}}
		m["metadata"].(map[string]any)["local_order"] = data["metadata[local_order]"]
		p.refunds[id] = m
		if status == "succeeded" {
			c := p.charges[str(p.intents[pi]["latest_charge"])]
			c["amount_refunded"] = data["amount"]
			c["refunded"] = true
		}
		if p.loseRefund {
			return nil, errors.New("synthetic lost refund response")
		}
		return clone(m), nil
	}
	if method == "POST" && strings.HasPrefix(path, "subscriptions/") {
		m := p.sub[strings.TrimPrefix(path, "subscriptions/")]
		if m == nil {
			return nil, errors.New("synthetic missing sub")
		}
		m["cancel_at_period_end"] = true
		return clone(m), nil
	}
	if method != "GET" {
		return nil, errors.New("unexpected synthetic mutation")
	}
	if strings.HasPrefix(path, "invoice_payments?") {
		q, _ := url.ParseQuery(strings.TrimPrefix(path, "invoice_payments?"))
		data := []any{}
		for iid, pi := range p.invoicePI {
			if q.Get("invoice") != "" && q.Get("invoice") != iid {
				continue
			}
			if q.Get("payment[payment_intent]") != "" && q.Get("payment[payment_intent]") != pi {
				continue
			}
			inv := p.invoices[iid]
			m := map[string]any{"id": "inpay_" + iid, "invoice": iid, "status": "paid", "amount_paid": inv["amount_paid"], "currency": inv["currency"], "livemode": false, "payment": map[string]any{"type": "payment_intent", "payment_intent": pi}}
			switch p.invoiceProofMode {
			case "out_of_band":
				continue
			case "partial":
				m["amount_paid"] = int64(250)
			case "multiple":
				data = append(data, clone(m))
			case "foreign_invoice":
				m["invoice"] = "in_foreign"
			}
			data = append(data, m)
		}
		return map[string]any{"data": data, "has_more": false}, nil
	}
	if strings.HasPrefix(path, "checkout/sessions?payment_intent=") {
		pi := strings.TrimPrefix(path, "checkout/sessions?payment_intent=")
		a := []any{}
		for _, m := range p.sessions {
			if m["payment_intent"] == pi {
				a = append(a, clone(m))
			}
		}
		return map[string]any{"data": a}, nil
	}
	if strings.HasPrefix(path, "refunds?payment_intent=") {
		a := []any{}
		for _, m := range p.refunds {
			a = append(a, clone(m))
		}
		return map[string]any{"data": a, "has_more": false}, nil
	}
	for prefix, table := range map[string]map[string]map[string]any{"checkout/sessions/": p.sessions, "subscriptions/": p.sub, "invoices/": p.invoices, "payment_intents/": p.intents, "charges/": p.charges, "disputes/": p.disputes, "refunds/": p.refunds} {
		if strings.HasPrefix(path, prefix) {
			if m := table[strings.TrimPrefix(path, prefix)]; m != nil {
				return clone(m), nil
			}
		}
	}
	return nil, errors.New("synthetic provider object missing")
}

type flakyProjection struct {
	paymentsvc.TxProjector
	fail atomic.Bool
}

func (p *flakyProjection) ProjectInTx(tx *sql.Tx, id string) (paymentsvc.Projection, error) {
	v, e := p.TxProjector.ProjectInTx(tx, id)
	if e == nil && p.fail.Load() {
		return paymentsvc.Projection{}, errors.New("synthetic crash after projection writes")
	}
	return v, e
}

type fixture struct {
	a         *portal.Accounts
	s, admin  *paymentsvc.PersistentService
	p         *syntheticProvider
	projector *flakyProjection
	now       atomic.Int64
	opts      paymentsvc.Options
	offer     string
	revision  string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{p: &syntheticProvider{sessions: map[string]map[string]any{}, sub: map[string]map[string]any{}, invoices: map[string]map[string]any{}, intents: map[string]map[string]any{}, charges: map[string]map[string]any{}, disputes: map[string]map[string]any{}, refunds: map[string]map[string]any{}, invoicePI: map[string]string{}}}
	f.now.Store(1800000000)
	root := filepath.Join(t.TempDir(), "customer")
	if e := os.MkdirAll(root, 0700); e != nil {
		t.Fatal(e)
	}
	a, e := portal.Open(root, portal.PlaneCustomer, portal.CustomerOrigin)
	if e != nil {
		t.Fatal(e)
	}
	f.a = a
	a.Clock = f.now.Load
	t.Cleanup(func() { a.Close() })
	if e = a.InsertAccount("buyer_synthetic", "buyer@example.invalid", "", "buyer", true); e != nil {
		t.Fatal(e)
	}
	orders := hub.NewOrderLicenses(a)
	if e = orders.Initialize(); e != nil {
		t.Fatal(e)
	}
	if _, e = a.DB().Exec(licensing.AuthoritySchema); e != nil {
		t.Fatal(e)
	}
	if _, e = a.DB().Exec(licensing.EnrollmentSchema); e != nil {
		t.Fatal(e)
	}
	f.projector = &flakyProjection{TxProjector: hub.NewPaymentProjector(orders)}
	f.opts = paymentsvc.Options{BaseURL: "https://openwises.com", CollectionEnabled: true, Transport: f.p.call, Projector: f.projector, AllowTest: true, AuthorizeAdmin: func(ctx context.Context, actor string) error {
		if actor != "synthetic_administrator" || ctx.Value(testAdminKey{}) != actor {
			return errors.New("not trusted")
		}
		return nil
	}}
	f.s, e = paymentsvc.New(a, f.opts)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.s.Initialize(); e != nil {
		t.Fatal(e)
	}
	f.admin = f.s.WithAdminContext(context.WithValue(context.Background(), testAdminKey{}, "synthetic_administrator"))
	if e = f.admin.SaveProvider("synthetic_administrator", "stripe", map[string]string{"enabled": "1", "environment": "test", "api_key": "sk_test_synthetic", "webhook_secret": "whsec_synthetic", "stripe_mode": "direct"}); e != nil {
		t.Fatal(e)
	}
	f.offer, e = f.admin.SaveOffer("synthetic_administrator", offerForm("", "", "软件 😀"))
	if e != nil {
		t.Fatal(e)
	}
	oo, e := f.s.Offers()
	if e != nil || len(oo) != 1 {
		t.Fatal(e)
	}
	f.revision, e = paymentsvc.OfferRevision(oo[0])
	if e != nil {
		t.Fatal(e)
	}
	return f
}
func offerForm(id, rev, name string) map[string]string {
	return map[string]string{"id": id, "expected_revision": rev, "product_ref": "software", "name": name, "price": "5.00", "days": "30", "max_instances": "2", "kind": "once", "currency": "usd", "enabled": "1"}
}
func (f *fixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, e := f.a.DB().Exec(q, args...); e != nil {
		t.Fatal(e)
	}
}
func (f *fixture) count(t *testing.T, table string) int {
	t.Helper()
	var n int
	if e := f.a.DB().QueryRow("SELECT count(*) FROM " + table).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}
func (f *fixture) checkout(t *testing.T) string {
	t.Helper()
	id, _, e := f.s.CheckoutConfirmed("buyer_synthetic", f.offer, "stripe", f.revision)
	if e != nil {
		t.Fatal(e)
	}
	return id
}
func (f *fixture) paid(id string) {
	f.p.mu.Lock()
	defer f.p.mu.Unlock()
	m := f.p.sessions["cs_"+id]
	m["payment_status"] = "paid"
	m["status"] = "complete"
}
func (f *fixture) event(t *testing.T, svc *paymentsvc.PersistentService, kind, id string) (string, error) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"type": kind, "livemode": false, "data": map[string]any{"object": map[string]any{"id": id}}})
	stamp := strconv.FormatInt(f.now.Load(), 10)
	mac := hmac.New(sha256.New, []byte("whsec_synthetic"))
	mac.Write([]byte(stamp + "."))
	mac.Write(body)
	return svc.Webhook("stripe", body, "t="+stamp+",v1="+hex.EncodeToString(mac.Sum(nil)))
}
func (f *fixture) collect(t *testing.T) string {
	t.Helper()
	id := f.checkout(t)
	f.paid(id)
	if r, e := f.event(t, f.s, "checkout.session.completed", "cs_"+id); e != nil || r != "verified" {
		t.Fatalf("collect: %s %v", r, e)
	}
	return id
}
func (f *fixture) detail(t *testing.T, id string) paymentsvc.OrderDetail {
	t.Helper()
	v, e := f.admin.ManagementOrder("synthetic_administrator", id)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func reviewInput(d paymentsvc.OrderDetail, decision string) paymentsvc.ReviewInput {
	return paymentsvc.ReviewInput{OrderID: d.Order.ID, ExpectedState: d.Order.State, ExpectedReason: d.Order.ReviewReason, ExpectedToken: d.ReviewToken, ExpectedUpdated: d.Order.Updated, Decision: decision, Confirmed: true}
}

func TestPersistentPaymentCanonicalReceiptProjectionAckAndReplay(t *testing.T) {
	f := newFixture(t)
	id := f.collect(t)
	if r, e := f.event(t, f.s, "checkout.session.completed", "cs_"+id); e != nil || r != "duplicate" {
		t.Fatalf("replay: %s %v", r, e)
	}
	for _, table := range []string{"central_payment_orders", "central_payment_receipts", "central_payment_facts", "central_order_licenses", "central_license_facts", "central_payment_deliveries"} {
		if n := f.count(t, table); n != 1 {
			t.Fatalf("%s: %d", table, n)
		}
	}
	if f.count(t, "license_authority_bindings") != 0 {
		t.Fatal("purchase consumed an instance slot")
	}
}
func TestPersistentPaymentMasterOffPreservesOldCallbacks(t *testing.T) {
	f := newFixture(t)
	id := f.checkout(t)
	opts := f.opts
	opts.CollectionEnabled = false
	off, e := paymentsvc.New(f.a, opts)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = off.CheckoutConfirmed("buyer_synthetic", f.offer, "stripe", f.revision); e == nil {
		t.Fatal("master off checkout succeeded")
	}
	if f.p.checkoutCalls != 1 || f.count(t, "central_payment_orders") != 1 {
		t.Fatal("master off created provider request or order")
	}
	f.paid(id)
	if r, e := f.event(t, off, "checkout.session.completed", "cs_"+id); e != nil || r != "verified" {
		t.Fatalf("old callback lost: %s %v", r, e)
	}
}
func TestPersistentPaymentRequiresTrustedAdministrativeInvocation(t *testing.T) {
	f := newFixture(t)
	if _, e := f.s.SaveOffer("synthetic_administrator", offerForm("", "", "bad")); e == nil {
		t.Fatal("bare actor authorized")
	}
	bad := f.s.WithAdminContext(context.Background())
	if e := bad.SaveProvider("synthetic_administrator", "stripe", map[string]string{}); e == nil {
		t.Fatal("unmarked context authorized")
	}
	if _, e := f.s.Management("synthetic_administrator", "all", 0); e == nil {
		t.Fatal("bare actor read management")
	}
}
func TestPersistentPaymentConcurrentCheckoutAndCallback(t *testing.T) {
	f := newFixture(t)
	var wg sync.WaitGroup
	ids := make(chan string, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, _, e := f.s.CheckoutConfirmed("buyer_synthetic", f.offer, "stripe", f.revision)
			if e == nil {
				ids <- id
			}
		}()
	}
	wg.Wait()
	close(ids)
	id := ""
	for v := range ids {
		id = v
	}
	if id == "" || f.p.checkoutCalls != 1 || f.count(t, "central_payment_orders") != 1 {
		t.Fatal("duplicate or missing reservation")
	}
	f.paid(id)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := f.event(t, f.s, "checkout.session.completed", "cs_"+id); errs <- e }()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	if f.count(t, "central_payment_facts") != 1 || f.count(t, "central_payment_deliveries") != 1 {
		t.Fatal("concurrent callback duplicated delivery")
	}
}
func TestPersistentPaymentUnknownOutcomeNeverAgesOrFallsOutOfGuard(t *testing.T) {
	f := newFixture(t)
	f.p.loseCheckout = true
	id, _, e := f.s.CheckoutConfirmed("buyer_synthetic", f.offer, "stripe", f.revision)
	if e == nil || id == "" {
		t.Fatal("lost response not retained")
	}
	f.now.Add(48 * 3600)
	for i := 0; i < 101; i++ {
		f.exec(t, `INSERT INTO central_payment_orders SELECT ?,owner_id,?,product_ref,plan_name,amount,currency,kind,interval,days,max_instances,provider,provider_ref,checkout_url,'checkout',?,updated,provider_account,environment,offer_revision,context_hash,interval_count FROM central_payment_orders WHERE id=?`, fmt.Sprintf("other_%03d", i), fmt.Sprintf("other_offer_%03d", i), f.now.Load(), id)
	}
	if _, _, e = f.s.CheckoutConfirmed("buyer_synthetic", f.offer, "stripe", f.revision); e == nil {
		t.Fatal("old uncertain request escaped guard")
	}
	if f.p.checkoutCalls != 1 || f.count(t, "central_payment_orders") != 102 {
		t.Fatal("duplicate external checkout")
	}
}
func TestPersistentPaymentOldQuoteAndOfferEditCAS(t *testing.T) {
	f := newFixture(t)
	form := offerForm(f.offer, f.revision, "软件 😀")
	form["price"] = "30.00"
	if _, e := f.admin.SaveOffer("synthetic_administrator", form); e != nil {
		t.Fatal(e)
	}
	if _, e := f.admin.SaveOffer("synthetic_administrator", form); e == nil {
		t.Fatal("stale admin form overwrote offer")
	}
	if _, _, e := f.s.CheckoutConfirmed("buyer_synthetic", f.offer, "stripe", f.revision); e == nil {
		t.Fatal("old buyer quote charged new amount")
	}
	if f.p.checkoutCalls != 0 || f.count(t, "central_payment_orders") != 0 {
		t.Fatal("stale quote made intent")
	}
}
func TestPersistentPaymentRejectsMalformedStoredOfferBeforeAPI(t *testing.T) {
	for _, change := range []string{"amount=0", "currency='cny'", "kind='invented'", "interval_count=6", "days=-1", "name=CAST(name AS BLOB)"} {
		t.Run(change, func(t *testing.T) {
			f := newFixture(t)
			if storagetest.AccountsOnPostgres() && change == "name=CAST(name AS BLOB)" {
				if _, e := f.a.DB().Exec("UPDATE central_payment_offers SET " + change); e != nil {
					return
				}
				// PostgreSQL may coerce BYTEA to a new TEXT value. It remains
				// typed TEXT, so the public quote CAS (rather than a fictional
				// SQLite BLOB type) must refuse the buyer's old displayed offer.
				var name any
				if e := f.a.DB().QueryRow(`SELECT name FROM central_payment_offers WHERE id=?`, f.offer).Scan(&name); e != nil {
					t.Fatal(e)
				}
				if _, ok := name.(string); !ok {
					t.Fatal("PostgreSQL TEXT returned unexpected runtime type")
				}
				if _, _, e := f.s.CheckoutConfirmed("buyer_synthetic", f.offer, "stripe", f.revision); e == nil {
					t.Fatal("coerced changed text charged an old quote")
				}
				if f.p.checkoutCalls != 0 || f.count(t, "central_payment_orders") != 0 {
					t.Fatal("changed quote reached provider")
				}
				return
			}
			f.exec(t, "UPDATE central_payment_offers SET "+change)
			if _, _, e := f.s.Checkout("buyer_synthetic", f.offer, "stripe"); e == nil {
				t.Fatal("malformed terms accepted")
			}
			if f.p.checkoutCalls != 0 || f.count(t, "central_payment_orders") != 0 {
				t.Fatal("invalid terms reached provider")
			}
		})
	}
}
func TestPersistentPaymentProjectionCrashPreservesFactWithoutHalfLicense(t *testing.T) {
	f := newFixture(t)
	f.projector.fail.Store(true)
	id := f.checkout(t)
	f.paid(id)
	if r, e := f.event(t, f.s, "checkout.session.completed", "cs_"+id); e != nil || r != "verified_pending" {
		t.Fatalf("pending: %s %v", r, e)
	}
	if f.count(t, "central_payment_receipts") != 1 || f.count(t, "central_payment_facts") != 1 || f.count(t, "central_order_licenses") != 0 || f.count(t, "central_payment_deliveries") != 0 {
		t.Fatal("savepoint failed to isolate partial projection")
	}
	f.projector.fail.Store(false)
	if n, e := f.s.Deliver(10); e != nil || n != 1 {
		t.Fatalf("recover %d %v", n, e)
	}
	if n, e := f.s.DeliverPending(nil, 10); e != nil || n != 0 {
		t.Fatalf("legacy bound projector %d %v", n, e)
	}
}
func TestPersistentPaymentDisabledBuyerRecordedAndExplicitlyReviewed(t *testing.T) {
	f := newFixture(t)
	id := f.checkout(t)
	f.exec(t, `UPDATE accounts SET disabled=1 WHERE id='buyer_synthetic'`)
	f.paid(id)
	if r, e := f.event(t, f.s, "checkout.session.completed", "cs_"+id); e != nil || r != "paid_review" {
		t.Fatalf("disabled receipt %s %v", r, e)
	}
	if f.count(t, "central_payment_receipts") != 1 || f.count(t, "central_order_licenses") != 0 {
		t.Fatal("received money lost or license granted")
	}
	f.exec(t, `UPDATE accounts SET disabled=0 WHERE id='buyer_synthetic'`)
	if r, e := f.event(t, f.s, "checkout.session.completed", "cs_"+id); e != nil || r != "paid_review" {
		t.Fatalf("re-enable resurrected payment %s %v", r, e)
	}
	d := f.detail(t, id)
	if r, e := f.admin.ReviewOrder("synthetic_administrator", reviewInput(d, "release")); e != nil || r != "verified" {
		t.Fatalf("explicit review %s %v", r, e)
	}
	if f.count(t, "central_order_licenses") != 1 {
		t.Fatal("review failed")
	}
}
func TestPersistentPaymentFullRefundRevokesDisabledOwnerAndCannotReplay(t *testing.T) {
	f := newFixture(t)
	id := f.collect(t)
	var license string
	var end int64
	if e := f.a.DB().QueryRow(`SELECT license_id,entitlement_end FROM central_order_licenses WHERE order_id=?`, id).Scan(&license, &end); e != nil {
		t.Fatal(e)
	}
	f.exec(t, `INSERT INTO license_authority_bindings VALUES('instance_synthetic','buyer_synthetic',?,?,1,?,'active')`, id, license, end)
	f.exec(t, `UPDATE accounts SET disabled=1 WHERE id='buyer_synthetic'`)
	f.p.mu.Lock()
	c := f.p.charges["ch_"+id]
	c["amount_refunded"] = int64(500)
	c["refunded"] = true
	f.p.mu.Unlock()
	if r, e := f.event(t, f.s, "charge.refunded", "ch_"+id); e != nil || r != "refunded" {
		t.Fatalf("full refund %s %v", r, e)
	}
	var status string
	if e := f.a.DB().QueryRow(`SELECT status FROM license_authority_bindings WHERE instance_id='instance_synthetic'`).Scan(&status); e != nil || status != "revoked" {
		t.Fatal("binding not revoked")
	}
	f.exec(t, `UPDATE accounts SET disabled=0 WHERE id='buyer_synthetic'`)
	if r, e := f.event(t, f.s, "checkout.session.completed", "cs_"+id); e != nil || r != "refunded" {
		t.Fatalf("refund replay %s %v", r, e)
	}
}
func TestPersistentPaymentPartialRefundAndPartialLostDisputeRequireReview(t *testing.T) {
	for _, kind := range []string{"refund", "dispute"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			id := f.collect(t)
			event, idref := "charge.refunded", "ch_"+id
			f.p.mu.Lock()
			if kind == "refund" {
				f.p.charges["ch_"+id]["amount_refunded"] = int64(250)
			} else {
				event = "charge.dispute.closed"
				idref = "dp_synthetic"
				f.p.disputes[idref] = map[string]any{"id": idref, "charge": "ch_" + id, "status": "lost", "amount": int64(250), "currency": "usd", "livemode": false}
			}
			f.p.mu.Unlock()
			if r, e := f.event(t, f.s, event, idref); e != nil || r != "manual_review" {
				t.Fatalf("partial review %s %v", r, e)
			}
			var end int64
			if e := f.a.DB().QueryRow(`SELECT entitlement_end FROM central_order_licenses WHERE order_id=?`, id).Scan(&end); e != nil || end <= f.now.Load() {
				t.Fatal("partial event revoked whole purchase")
			}
		})
	}
}
func TestPersistentPaymentRefundLostResponseReconcilesWithoutSecondPOST(t *testing.T) {
	f := newFixture(t)
	id := f.collect(t)
	f.p.loseRefund = true
	if r, e := f.admin.RequestRefund("synthetic_administrator", id, "checkout:cs_"+id, 500, "usd", true); e != nil || r != "uncertain" {
		t.Fatalf("refund lost %s %v", r, e)
	}
	if _, e := f.admin.RequestRefund("synthetic_administrator", id, "checkout:cs_"+id, 500, "usd", true); e != nil {
		t.Fatal(e)
	}
	d := f.detail(t, id)
	if len(d.Refunds) != 1 {
		t.Fatal("missing durable attempt")
	}
	if r, e := f.admin.ReconcileRefund("synthetic_administrator", d.Refunds[0].ID); e != nil || r != "succeeded" {
		t.Fatalf("refund reconcile %s %v", r, e)
	}
	if f.p.refundPosts != 1 || f.count(t, "central_payment_refund_attempts") != 1 {
		t.Fatal("refund was resubmitted")
	}
	d = f.detail(t, id)
	if d.Order.State != "refunded" {
		t.Fatal("refund did not terminate license")
	}
}
func TestPersistentPaymentReviewTokenBindsSameSecondReceiptChanges(t *testing.T) {
	f := newFixture(t)
	id := f.collect(t)
	d := f.detail(t, id)
	f.exec(t, `INSERT INTO central_payment_refund_attempts VALUES('refund_other',?,'other_receipt',500,'usd','uncertain','',?,?)`, id, f.now.Load(), f.now.Load())
	if _, e := f.admin.ReviewOrder("synthetic_administrator", reviewInput(d, "revoke")); e == nil {
		t.Fatal("stale same-second evidence authorized")
	}
	d2 := f.detail(t, id)
	if d.ReviewToken == d2.ReviewToken {
		t.Fatal("new receipt set did not change token")
	}
}
func TestPersistentPaymentManagementBoundsAndCredentialRedaction(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 26; i++ {
		if _, e := f.admin.SaveOffer("synthetic_administrator", offerForm("", "", fmt.Sprintf("offer %d", i))); e != nil {
			t.Fatal(e)
		}
	}
	snap, e := f.admin.Management("synthetic_administrator", "all", 0)
	if e != nil || len(snap.Offers) != 25 || snap.OfferTotal != 27 {
		t.Fatalf("first page %d %d %v", len(snap.Offers), snap.OfferTotal, e)
	}
	page, e := f.admin.ManagementOffers("synthetic_administrator", 25)
	if e != nil || len(page.Offers) != 2 {
		t.Fatal("offer tail missing")
	}
	raw, _ := json.Marshal(snap)
	for _, secret := range []string{"sk_test_synthetic", "whsec_synthetic", "checkout.stripe.com"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("management leaked private settings or checkout capability")
		}
	}
	cfg, e := f.s.Config("stripe")
	if e != nil {
		t.Fatal(e)
	}
	raw, _ = json.Marshal(cfg)
	if strings.Contains(string(raw), "sk_test_") {
		t.Fatal("private config generic serialization leaked")
	}
}
func TestPersistentPaymentRejectsUnknownReceiptUniqueness(t *testing.T) {

	f := newFixture(t)
	f.exec(t, `DROP TABLE central_payment_receipts;CREATE TABLE central_payment_receipts(provider TEXT,receipt_id TEXT,order_id TEXT,amount INTEGER,currency TEXT,period_end INTEGER,state TEXT,created INTEGER,context_hash TEXT)`)
	if e := f.s.Initialize(); e == nil {
		t.Fatal("missing receipt unique constraint trusted")
	}
}

func TestPersistentPaymentTerminalNewInvoiceRetainsMoneyWithoutResurrection(t *testing.T) {
	f := newFixture(t)
	form := offerForm("", "", "subscription")
	form["kind"] = "subscription"
	form["interval"] = "month"
	id, e := f.admin.SaveOffer("synthetic_administrator", form)
	if e != nil {
		t.Fatal(e)
	}
	offers, e := f.s.Offers()
	if e != nil {
		t.Fatal(e)
	}
	for _, o := range offers {
		if o.ID == id {
			f.offer = id
			f.revision, e = paymentsvc.OfferRevision(o)
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	order := f.checkout(t)
	f.paid(order)
	if r, e := f.event(t, f.s, "invoice.paid", "in_"+order); e != nil || r != "verified" {
		t.Fatalf("initial invoice %s %v", r, e)
	}
	d := f.detail(t, order)
	if r, e := f.admin.ReviewOrder("synthetic_administrator", reviewInput(d, "revoke")); e != nil || r != "canceled_admin" {
		t.Fatalf("terminate %s %v", r, e)
	}
	if r, e := f.event(t, f.s, "invoice.paid", "in_"+order); e != nil || r != "canceled_admin" {
		t.Fatalf("old invoice replay %s %v", r, e)
	}
	f.p.mu.Lock()
	next := clone(f.p.invoices["in_"+order])
	next["id"] = "in_next_synthetic"
	next["period_end"] = f.now.Load() + 60*86400
	f.p.invoices["in_next_synthetic"] = next
	f.p.invoicePI["in_next_synthetic"] = "pi_" + order
	f.p.sub["sub_"+order]["latest_invoice"] = "in_next_synthetic"
	f.p.mu.Unlock()
	if r, e := f.event(t, f.s, "invoice.paid", "in_next_synthetic"); e != nil || r != "paid_review" {
		t.Fatalf("new money after termination %s %v", r, e)
	}
	if f.count(t, "central_payment_receipts") != 2 || f.count(t, "central_payment_facts") != 1 || f.count(t, "central_payment_deliveries") != 1 {
		t.Fatal("new collection lost or license resurrected")
	}
	var end int64
	if e = f.a.DB().QueryRow(`SELECT entitlement_end FROM central_order_licenses WHERE order_id=?`, order).Scan(&end); e != nil || end > f.now.Load() {
		t.Fatal("terminated subscription extended")
	}
}

func TestPersistentPaymentOfferRevisionMatchesIndependentPythonVectors(t *testing.T) {
	raw, e := os.ReadFile("testdata/offer_revision_vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var vectors []struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
	}
	if e = json.Unmarshal(raw, &vectors); e != nil {
		t.Fatal(e)
	}
	for _, v := range vectors {
		got, e := paymentsvc.OfferRevision(paymentsvc.Offer{ID: "offer_synthetic", ProductRef: "software", Name: v.Name, Amount: 500, Currency: "usd", Kind: "once", Interval: "", IntervalCount: 1, Days: 30, MaxInstances: 2, Enabled: true})
		if e != nil || got != v.SHA256 {
			t.Fatalf("canonical offer revision mismatch: %q %s %v", v.Name, got, e)
		}
	}
}

func (f *fixture) subscription(t *testing.T) string {
	t.Helper()
	form := offerForm("", "", "subscription")
	form["kind"] = "subscription"
	form["interval"] = "month"
	id, e := f.admin.SaveOffer("synthetic_administrator", form)
	if e != nil {
		t.Fatal(e)
	}
	offers, e := f.s.Offers()
	if e != nil {
		t.Fatal(e)
	}
	for _, o := range offers {
		if o.ID == id {
			f.offer = id
			f.revision, e = paymentsvc.OfferRevision(o)
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	order := f.checkout(t)
	f.paid(order)
	return order
}
func TestPersistentPaymentModernInvoiceEvidenceRejectsOOBPartialAndMultiple(t *testing.T) {
	for _, mode := range []string{"out_of_band", "partial", "multiple", "foreign_invoice", "wrong_billing_terms"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			id := f.subscription(t)
			f.p.mu.Lock()
			if mode == "wrong_billing_terms" {
				f.p.invoices["in_"+id]["billing_reason"] = "manual"
			} else {
				f.p.invoiceProofMode = mode
			}
			f.p.mu.Unlock()
			if r, e := f.event(t, f.s, "invoice.paid", "in_"+id); e != nil || r != "paid_review" {
				t.Fatalf("unproved money %s %v", r, e)
			}
			if f.count(t, "central_payment_receipts") != 1 || f.count(t, "central_order_licenses") != 0 || f.count(t, "central_payment_facts") != 0 {
				t.Fatal("unsupported invoice lost or authorized")
			}
		})
	}
}
func TestPersistentPaymentModernSubscriptionRefundFindsInvoiceViaPaymentIntent(t *testing.T) {
	f := newFixture(t)
	id := f.subscription(t)
	if r, e := f.event(t, f.s, "invoice.paid", "in_"+id); e != nil || r != "verified" {
		t.Fatalf("modern invoice %s %v", r, e)
	}
	f.p.mu.Lock()
	charge := f.p.charges["ch_"+id]
	delete(charge, "invoice")
	charge["amount_refunded"] = int64(500)
	charge["refunded"] = true
	f.p.mu.Unlock()
	if r, e := f.event(t, f.s, "charge.refunded", "ch_"+id); e != nil || r != "manual_review" {
		t.Fatalf("modern subscription refund %s %v", r, e)
	}
	d := f.detail(t, id)
	if d.Order.ReviewReason != "subscription_refund_review" {
		t.Fatal("historical subscription refund revoked whole order")
	}
}

func TestPersistentPaymentProviderSettingsCASAndPendingMerchantContext(t *testing.T) {
	f := newFixture(t)
	snapshot, e := f.admin.Management("synthetic_administrator", "all", 0)
	if e != nil {
		t.Fatal(e)
	}
	revision := snapshot.ProviderRevisions["stripe"]
	form := map[string]string{"enabled": "1", "environment": "test", "stripe_mode": "direct", "expected_revision": revision}
	if e = f.admin.SaveProvider("synthetic_administrator", "stripe", form); e != nil {
		t.Fatal(e)
	}
	if e = f.admin.SaveProvider("synthetic_administrator", "stripe", form); e == nil {
		t.Fatal("stale provider form replaced concurrent settings")
	}
	f.checkout(t)
	snapshot, e = f.admin.Management("synthetic_administrator", "all", 0)
	if e != nil {
		t.Fatal(e)
	}
	form["expected_revision"] = snapshot.ProviderRevisions["stripe"]
	form["api_key"] = "sk_test_replacement"
	if e = f.admin.SaveProvider("synthetic_administrator", "stripe", form); e == nil {
		t.Fatal("pending order merchant context rotated")
	}
	cfg, e := f.s.Config("stripe")
	if e != nil || cfg.APIKey != "sk_test_synthetic" {
		t.Fatal("failed context change partially saved")
	}
}

func TestPersistentPaymentUnauthenticatedSignatureMakesNoProviderCall(t *testing.T) {
	f := newFixture(t)
	id := f.checkout(t)
	before := f.p.allCalls
	body, _ := json.Marshal(map[string]any{"type": "checkout.session.completed", "livemode": false, "data": map[string]any{"object": map[string]any{"id": "cs_" + id}}})
	if _, e := f.s.Webhook("stripe", body, "t=1800000000,v1=invalid"); e == nil {
		t.Fatal("invalid signature accepted")
	}
	if f.p.allCalls != before || f.count(t, "central_payment_receipts") != 0 {
		t.Fatal("untrusted event reached provider or ledger")
	}
}

func TestPersistentPaymentReservedTierCannotBeSoldOrOverwritten(t *testing.T) {
	f := newFixture(t)
	form := offerForm("", "", "reserved")
	form["product_ref"] = licensing.TierProductRef
	if _, e := f.admin.SaveOffer("synthetic_administrator", form); e == nil {
		t.Fatal("reserved A/C tier offered for a second charge")
	}
	f.exec(t, `UPDATE central_payment_offers SET product_ref=? WHERE id=?`, licensing.TierProductRef, f.offer)
	if _, _, e := f.s.Checkout("buyer_synthetic", f.offer, "stripe"); e == nil {
		t.Fatal("legacy reserved offer charged")
	}
	if f.p.checkoutCalls != 0 {
		t.Fatal("reserved offer reached gateway")
	}
	f.exec(t, `UPDATE central_payment_offers SET product_ref='software' WHERE id=?`, f.offer)
	if e := f.a.SelectFeeTier("buyer_synthetic", "a"); e != nil {
		t.Fatal(e)
	}
	var beforeSlots, beforeEnd int64
	var beforeID string
	if e := f.a.DB().QueryRow(`SELECT license_id,max_instances,entitlement_end FROM central_order_licenses WHERE order_id=?`, licensing.TierOrderID("buyer_synthetic")).Scan(&beforeID, &beforeSlots, &beforeEnd); e != nil {
		t.Fatal(e)
	}
	id := f.checkout(t)
	f.exec(t, `UPDATE central_payment_orders SET product_ref=? WHERE id=?`, licensing.TierProductRef, id)
	f.paid(id)
	if r, e := f.event(t, f.s, "checkout.session.completed", "cs_"+id); e != nil || r != "paid_review" {
		t.Fatalf("legacy money %s %v", r, e)
	}
	if f.count(t, "central_payment_receipts") != 1 || f.count(t, "central_payment_facts") != 0 || f.count(t, "central_order_licenses") != 1 {
		t.Fatal("legacy reserved payment lost or duplicated tier authority")
	}
	var afterID string
	var afterSlots, afterEnd int64
	if e := f.a.DB().QueryRow(`SELECT license_id,max_instances,entitlement_end FROM central_order_licenses WHERE order_id=?`, licensing.TierOrderID("buyer_synthetic")).Scan(&afterID, &afterSlots, &afterEnd); e != nil || afterID != beforeID || afterSlots != beforeSlots || afterEnd != beforeEnd {
		t.Fatal("generic receipt altered current tier rights")
	}
}

func TestPersistentPaymentPendingRefundPinsMerchantUntilGETReconciliation(t *testing.T) {
	f := newFixture(t)
	id := f.collect(t)
	f.p.loseRefund = true
	if status, e := f.admin.RequestRefund("synthetic_administrator", id, "checkout:cs_"+id, 500, "usd", true); e != nil || status != "uncertain" {
		t.Fatalf("lost refund %s %v", status, e)
	}
	// Even a terminal order cannot hide an unresolved provider submission.
	if status, e := f.event(t, f.s, "charge.refunded", "ch_"+id); e != nil || status != "refunded" {
		t.Fatalf("refund callback %s %v", status, e)
	}
	snapshot, e := f.admin.Management("synthetic_administrator", "all", 0)
	if e != nil {
		t.Fatal(e)
	}
	for _, environment := range []string{"test", "live"} {
		key := "sk_test_replacement"
		if environment == "live" {
			key = "sk_live_replacement"
		}
		form := map[string]string{"enabled": "1", "environment": environment, "api_key": key, "stripe_mode": "direct", "expected_revision": snapshot.ProviderRevisions["stripe"], "confirm_live": "1"}
		if e = f.admin.SaveProvider("synthetic_administrator", "stripe", form); e == nil {
			t.Fatal("unresolved refund lost merchant context")
		}
	}
	d := f.detail(t, id)
	if len(d.Refunds) != 1 {
		t.Fatal("refund intent missing")
	}
	if status, e := f.admin.ReconcileRefund("synthetic_administrator", d.Refunds[0].ID); e != nil || status != "succeeded" {
		t.Fatalf("original context no longer reconciles: %s %v", status, e)
	}
	if f.p.refundPosts != 1 {
		t.Fatal("reconciliation repeated refund POST")
	}
}

func TestPersistentPaymentLegacyReservedFundsRefundLeavesTierAuthorityAlone(t *testing.T) {
	f := newFixture(t)
	if e := f.a.SelectFeeTier("buyer_synthetic", "a"); e != nil {
		t.Fatal(e)
	}
	var beforeID string
	var beforeEnd int64
	if e := f.a.DB().QueryRow(`SELECT license_id,entitlement_end FROM central_order_licenses WHERE order_id=?`, licensing.TierOrderID("buyer_synthetic")).Scan(&beforeID, &beforeEnd); e != nil {
		t.Fatal(e)
	}
	id := f.checkout(t)
	f.exec(t, `UPDATE central_payment_orders SET product_ref=? WHERE id=?`, licensing.TierProductRef, id)
	f.paid(id)
	if status, e := f.event(t, f.s, "checkout.session.completed", "cs_"+id); e != nil || status != "paid_review" {
		t.Fatalf("legacy money %s %v", status, e)
	}
	d := f.detail(t, id)
	if _, e := f.admin.ReviewOrder("synthetic_administrator", reviewInput(d, "revoke")); e == nil {
		t.Fatal("generic management accepted tier revocation")
	}
	f.p.mu.Lock()
	charge := f.p.charges["ch_"+id]
	charge["amount_refunded"] = int64(500)
	charge["refunded"] = true
	f.p.mu.Unlock()
	if status, e := f.event(t, f.s, "charge.refunded", "ch_"+id); e != nil || status != "refunded" {
		t.Fatalf("legacy refund ledger lost: %s %v", status, e)
	}
	var afterID string
	var afterEnd int64
	if e := f.a.DB().QueryRow(`SELECT license_id,entitlement_end FROM central_order_licenses WHERE order_id=?`, licensing.TierOrderID("buyer_synthetic")).Scan(&afterID, &afterEnd); e != nil || afterID != beforeID || afterEnd != beforeEnd {
		t.Fatal("legacy generic refund reduced current tier authority")
	}
}

func TestPersistentPaymentDelayedReviewAndDeliveryKeepFirstReceiptTerm(t *testing.T) {
	for _, mode := range []string{"review", "projection_retry"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			paidAt := f.now.Load()
			id := f.checkout(t)
			f.paid(id)
			if mode == "review" {
				f.exec(t, `UPDATE accounts SET disabled=1 WHERE id='buyer_synthetic'`)
			} else {
				f.projector.fail.Store(true)
			}
			status, e := f.event(t, f.s, "checkout.session.completed", "cs_"+id)
			if e != nil || status != "paid_review" && status != "verified_pending" {
				t.Fatalf("initial held payment %s %v", status, e)
			}
			f.now.Add(15 * 86400)
			if mode == "review" {
				f.exec(t, `UPDATE accounts SET disabled=0 WHERE id='buyer_synthetic'`)
				d := f.detail(t, id)
				if status, e = f.admin.ReviewOrder("synthetic_administrator", reviewInput(d, "release")); e != nil || status != "verified" {
					t.Fatalf("delayed review %s %v", status, e)
				}
			} else {
				f.projector.fail.Store(false)
				if n, e := f.s.Deliver(10); e != nil || n != 1 {
					t.Fatalf("delayed delivery %d %v", n, e)
				}
			}
			var created, end int64
			if e = f.a.DB().QueryRow(`SELECT f.created,l.entitlement_end FROM central_payment_facts f JOIN central_order_licenses l ON l.order_id=f.order_id WHERE f.order_id=?`, id).Scan(&created, &end); e != nil || created != paidAt || end != paidAt+30*86400 {
				t.Fatal("review/retry shifted paid-at term")
			}
		})
	}
}

func TestPersistentPaymentRefundCompletionSurvivesConcurrentAdministrativeRevocation(t *testing.T) {
	f := newFixture(t)
	id := f.collect(t)
	f.p.refundStatus = "pending"
	if status, e := f.admin.RequestRefund("synthetic_administrator", id, "checkout:cs_"+id, 500, "usd", true); e != nil || status != "processing" {
		t.Fatalf("pending refund %s %v", status, e)
	}
	d := f.detail(t, id)
	if status, e := f.admin.ReviewOrder("synthetic_administrator", reviewInput(d, "revoke")); e != nil || status != "canceled_admin" {
		t.Fatalf("concurrent revoke %s %v", status, e)
	}
	f.p.mu.Lock()
	for _, refund := range f.p.refunds {
		refund["status"] = "succeeded"
	}
	f.p.charges["ch_"+id]["amount_refunded"] = int64(500)
	f.p.charges["ch_"+id]["refunded"] = true
	f.p.mu.Unlock()
	if status, e := f.admin.ReconcileRefund("synthetic_administrator", d.Refunds[0].ID); e != nil || status != "succeeded" {
		t.Fatalf("real refund completion lost %s %v", status, e)
	}
	after := f.detail(t, id)
	if after.Order.State != "canceled_admin" || after.Refunds[0].State != "succeeded" {
		t.Fatal("financial completion overwrote stronger terminal authority or was discarded")
	}
	if f.p.refundPosts != 1 {
		t.Fatal("duplicate provider refund")
	}
}

func TestPersistentPaymentBrokenOldestFactDoesNotStarveHealthyOutbox(t *testing.T) {
	f := newFixture(t)
	f.projector.fail.Store(true)
	first := f.checkout(t)
	f.paid(first)
	if _, e := f.event(t, f.s, "checkout.session.completed", "cs_"+first); e != nil {
		t.Fatal(e)
	}
	f.now.Add(1)
	next, e := f.admin.SaveOffer("synthetic_administrator", offerForm("", "", "second software"))
	if e != nil {
		t.Fatal(e)
	}
	offers, e := f.s.Offers()
	if e != nil {
		t.Fatal(e)
	}
	for _, o := range offers {
		if o.ID == next {
			f.offer = next
			f.revision, _ = paymentsvc.OfferRevision(o)
		}
	}
	second := f.checkout(t)
	f.paid(second)
	if _, e = f.event(t, f.s, "checkout.session.completed", "cs_"+second); e != nil {
		t.Fatal(e)
	}
	f.projector.fail.Store(false)
	f.exec(t, `UPDATE central_payment_facts SET context_hash=? WHERE order_id=?`, strings.Repeat("c", 64), first)
	if count, e := f.s.Deliver(20); count != 1 || e == nil {
		t.Fatalf("healthy fact starved or bad fact silently accepted: %d %v", count, e)
	}
	if f.count(t, "central_payment_deliveries") != 1 {
		t.Fatal("healthy fact not acknowledged")
	}
	f.exec(t, `UPDATE central_payment_facts SET context_hash=(SELECT context_hash FROM central_payment_orders WHERE id=?) WHERE order_id=?`, first, first)
	f.now.Add(61)
	if count, e := f.s.Deliver(20); e != nil || count != 1 {
		t.Fatalf("bounded delayed retry %d %v", count, e)
	}
}

type syntheticAccrual struct{}

func (syntheticAccrual) Accrue(paymentsvc.Order) error { return nil }
func TestPersistentPaymentAccrualNeedsTransactionalTerminalAccounting(t *testing.T) {
	f := newFixture(t)
	opts := f.opts
	opts.Accrual = syntheticAccrual{}
	if _, e := paymentsvc.New(f.a, opts); e == nil {
		t.Fatal("accrual enabled without same-transaction reversal")
	}
}
func TestPersistentPaymentTerminalAccountingFailureRollsBackAuthorityAndFinancialState(t *testing.T) {
	f := newFixture(t)
	id := f.collect(t)
	f.exec(t, `CREATE TABLE synthetic_terminal_accounting(order_id TEXT PRIMARY KEY,reason TEXT NOT NULL)`)
	opts := f.opts
	opts.Accrual = syntheticAccrual{}
	opts.OnTerminal = func(tx *sql.Tx, orderID, reason string) error {
		if _, e := tx.Exec(`INSERT INTO synthetic_terminal_accounting VALUES(?,?)`, orderID, reason); e != nil {
			return e
		}
		return errors.New("synthetic accounting failure")
	}
	svc, e := paymentsvc.New(f.a, opts)
	if e != nil {
		t.Fatal(e)
	}
	admin := svc.WithAdminContext(context.WithValue(context.Background(), testAdminKey{}, "synthetic_administrator"))
	d := f.detail(t, id)
	if _, e = admin.ReviewOrder("synthetic_administrator", reviewInput(d, "revoke")); e == nil {
		t.Fatal("unacknowledged accounting silently committed")
	}
	if f.count(t, "synthetic_terminal_accounting") != 0 {
		t.Fatal("accounting escaped caller transaction")
	}
	after := f.detail(t, id)
	if after.Order.State != "verified" {
		t.Fatal("accounting failure committed terminal state")
	}
	var end int64
	if e = f.a.DB().QueryRow(`SELECT entitlement_end FROM central_order_licenses WHERE order_id=?`, id).Scan(&end); e != nil || end <= f.now.Load() {
		t.Fatal("accounting failure committed partial license revocation")
	}
	opts.OnTerminal = func(tx *sql.Tx, orderID, reason string) error {
		_, e := tx.Exec(`INSERT INTO synthetic_terminal_accounting VALUES(?,?)`, orderID, reason)
		return e
	}
	svc, e = paymentsvc.New(f.a, opts)
	if e != nil {
		t.Fatal(e)
	}
	admin = svc.WithAdminContext(context.WithValue(context.Background(), testAdminKey{}, "synthetic_administrator"))
	if status, e := admin.ReviewOrder("synthetic_administrator", reviewInput(after, "revoke")); e != nil || status != "canceled_admin" {
		t.Fatalf("accounting transaction %s %v", status, e)
	}
	if f.count(t, "synthetic_terminal_accounting") != 1 {
		t.Fatal("terminal accounting not committed")
	}
}
