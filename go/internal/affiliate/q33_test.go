package affiliate_test

// Q33 (Go-only fixes, beyond the Python golden transcript):
//   a. A referred user's FIRST verified payment decides the commission
//      slot. When the referrer was paused at that payment, a later
//      payment after reactivation must not earn a commission (the
//      reproduced 2 PASS / 1 FAIL counterexample), through Accrue and
//      through Reconcile, and Reconcile must not starve on facts that
//      can never accrue.
//   b. An unknown PayPal payout outcome is reconciled from canonical
//      PayPal facts only, bound to the recorded submission (merchant,
//      environment, sender batch id), and never POSTed again.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"openwises/platform/internal/affiliate"
)

type q33Env struct {
	t     *testing.T
	db    *sql.DB
	clock int64
	svc   *affiliate.Service
	http  *scriptHTTP
	ctx   context.Context
}

func (e *q33Env) DB() *sql.DB    { return e.db }
func (e *q33Env) Now() int64     { return e.clock }
func (e *q33Env) Origin() string { return "https://openwises.com" }

type scriptHTTP struct {
	script []any // map response, or error
	calls  []string
}

func (h *scriptHTTP) do(method, url string, headers map[string]string, data []byte) (any, error) {
	kind := method + " " + url[strings.Index(url, "/v1/"):]
	h.calls = append(h.calls, kind)
	if len(h.script) == 0 {
		return nil, errors.New("script exhausted")
	}
	item := h.script[0]
	h.script = h.script[1:]
	if err, ok := item.(error); ok {
		return nil, err
	}
	return item, nil
}

func newQ33(t *testing.T, facts bool) *q33Env {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(accountsDDL); err != nil {
		t.Fatal(err)
	}
	if facts {
		if _, err := db.Exec(factsDDL); err != nil {
			t.Fatal(err)
		}
	}
	e := &q33Env{t: t, db: db, clock: 1_800_000_000, http: &scriptHTTP{}, ctx: context.Background()}
	e.svc, err = affiliate.NewService(e, e.http.do)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *q33Env) account(id string) {
	e.t.Helper()
	if _, err := e.db.Exec(`INSERT INTO accounts(id,email,password,role,verified,disabled,created) VALUES(?,?,?,?,1,0,?)`, id, id+"@example.com", "x", "buyer", e.clock); err != nil {
		e.t.Fatal(err)
	}
}

// refer creates referrer aff and referred user buyer with the link.
func (e *q33Env) refer(aff, buyer string) {
	e.t.Helper()
	e.account(aff)
	e.account(buyer)
	a, err := e.svc.ForUser(e.ctx, aff)
	if err != nil {
		e.t.Fatal(err)
	}
	if ok, err := e.svc.Attribute(e.ctx, buyer+"@example.com", a.ReferralCode, ""); err != nil || !ok {
		e.t.Fatalf("attribute %v %v", ok, err)
	}
}

func (e *q33Env) commissions(buyer string) int {
	var n int
	e.db.QueryRow(`SELECT count(*) FROM affiliate_commissions WHERE referred_user=?`, buyer).Scan(&n)
	return n
}

func (e *q33Env) fact(owner, order string, amount, at int64) {
	e.t.Helper()
	if _, err := e.db.Exec(`INSERT INTO central_payment_facts VALUES(?,?,?,?,?)`, owner, order, amount, "USD", at); err != nil {
		e.t.Fatal(err)
	}
}

func TestQ33PausedReferrerFirstPaymentDecidesAccrue(t *testing.T) {
	e := newQ33(t, false)
	e.refer("aff", "buy")
	if err := e.svc.SetStatus(e.ctx, "aff", "suspended"); err != nil {
		t.Fatal(err)
	}
	// 1. First payment while paused: declined (as before).
	if ok, err := e.svc.Accrue(e.ctx, affiliate.OrderFact{OwnerID: "buy", ID: "o1", Amount: 10000, Currency: "USD"}); err != nil || ok {
		t.Fatalf("first while paused %v %v", ok, err)
	}
	if err := e.svc.SetStatus(e.ctx, "aff", "active"); err != nil {
		t.Fatal(err)
	}
	// 2. Later payment after reactivation: the slot was decided -> nothing.
	if ok, err := e.svc.Accrue(e.ctx, affiliate.OrderFact{OwnerID: "buy", ID: "o2", Amount: 10000, Currency: "USD"}); err != nil || ok {
		t.Fatalf("later fact accrued after a declined first payment: %v %v", ok, err)
	}
	// 3. Retrying the first fact does not flip the decision either.
	if ok, _ := e.svc.Accrue(e.ctx, affiliate.OrderFact{OwnerID: "buy", ID: "o1", Amount: 10000, Currency: "USD"}); ok || e.commissions("buy") != 0 {
		t.Fatal("first fact accrued on retry")
	}
	// Control: an active referrer's first payment still accrues once.
	e.refer("aff2", "buy2")
	if ok, err := e.svc.Accrue(e.ctx, affiliate.OrderFact{OwnerID: "buy2", ID: "p1", Amount: 10000, Currency: "USD"}); err != nil || !ok {
		t.Fatalf("control %v %v", ok, err)
	}
	if ok, _ := e.svc.Accrue(e.ctx, affiliate.OrderFact{OwnerID: "buy2", ID: "p2", Amount: 10000, Currency: "USD"}); ok || e.commissions("buy2") != 1 {
		t.Fatal("second commission")
	}
	var outcome string
	e.db.QueryRow(`SELECT outcome FROM affiliate_first_payments WHERE referred_user='buy'`).Scan(&outcome)
	if outcome != "referrer_inactive" {
		t.Fatalf("decision %q", outcome)
	}
}

func TestQ33PausedReferrerFirstPaymentDecidesReconcile(t *testing.T) {
	e := newQ33(t, true)
	e.refer("aff", "buy")
	if err := e.svc.SetStatus(e.ctx, "aff", "suspended"); err != nil {
		t.Fatal(err)
	}
	e.fact("buy", "f1", 10000, e.clock-100)
	if n, err := e.svc.Reconcile(e.ctx, 200); err != nil || n != 0 {
		t.Fatalf("reconcile paused %d %v", n, err)
	}
	if err := e.svc.SetStatus(e.ctx, "aff", "active"); err != nil {
		t.Fatal(err)
	}
	e.fact("buy", "f2", 10000, e.clock)
	if n, err := e.svc.Reconcile(e.ctx, 200); err != nil || n != 0 {
		t.Fatalf("reconcile after reactivation %d %v", n, err)
	}
	// Direct later fact (the reproduced counterexample).
	if ok, err := e.svc.Accrue(e.ctx, affiliate.OrderFact{OwnerID: "buy", ID: "f2", Amount: 10000, Currency: "USD"}); err != nil || ok {
		t.Fatalf("direct later fact %v %v", ok, err)
	}
	if e.commissions("buy") != 0 {
		t.Fatal("commission recorded")
	}
}

func TestQ33EarliestFactProof(t *testing.T) {
	e := newQ33(t, true)
	e.refer("aff", "buy")
	// Earliest fact not processed yet; a direct Accrue of a later order
	// (fact present or not yet written) must not take the slot.
	e.fact("buy", "f_old", 5000, e.clock-500)
	e.fact("buy", "f_new", 9000, e.clock-10)
	if ok, err := e.svc.Accrue(e.ctx, affiliate.OrderFact{OwnerID: "buy", ID: "f_new", Amount: 9000, Currency: "USD"}); err != nil || ok {
		t.Fatalf("later fact took the slot %v %v", ok, err)
	}
	if ok, err := e.svc.Accrue(e.ctx, affiliate.OrderFact{OwnerID: "buy", ID: "not_in_facts", Amount: 9000, Currency: "USD"}); err != nil || ok {
		t.Fatalf("unrecorded order took the slot %v %v", ok, err)
	}
	// The earliest fact earns the commission (on its own amount).
	if n, err := e.svc.Reconcile(e.ctx, 200); err != nil || n != 1 {
		t.Fatalf("reconcile %d %v", n, err)
	}
	var order string
	var amount int64
	e.db.QueryRow(`SELECT order_id,order_amount FROM affiliate_commissions WHERE referred_user='buy'`).Scan(&order, &amount)
	if order != "f_old" || amount != 5000 {
		t.Fatalf("commission on %s %d", order, amount)
	}
	// A user with no fact yet: the settle-time Accrue is first.
	e.refer("aff2", "buy2")
	if ok, err := e.svc.Accrue(e.ctx, affiliate.OrderFact{OwnerID: "buy2", ID: "settle1", Amount: 100, Currency: "USD"}); err != nil || !ok {
		t.Fatalf("settle-time first payment %v %v", ok, err)
	}
}

func TestQ33ReconcileDoesNotStarve(t *testing.T) {
	e := newQ33(t, true)
	for i := 0; i < 250; i++ {
		e.fact(fmt.Sprintf("lone%03d", i), fmt.Sprintf("l%03d", i), 100, e.clock-1000+int64(i))
	}
	e.refer("aff", "buy")
	e.fact("buy", "b1", 10000, e.clock)
	if n, err := e.svc.Reconcile(e.ctx, 200); err != nil || n != 1 {
		t.Fatalf("starved: %d %v", n, err)
	}
}

func paypalEnv(t *testing.T, id string) {
	t.Helper()
	t.Setenv("AFFILIATE_PAYPAL_CLIENT_ID", id)
	t.Setenv("AFFILIATE_PAYPAL_CLIENT_SECRET", "secret")
	t.Setenv("AFFILIATE_PAYPAL_MODE", "")
}

// fundPending makes one pending PayPal payout request of 3000 cents.
func (e *q33Env) fundPending() int64 {
	e.t.Helper()
	e.refer("aff", "buy")
	if err := e.svc.SaveSettings(e.ctx, map[string]string{"default_bp": "300", "hold_days": "0", "min_payout_cents": "100"}); err != nil {
		e.t.Fatal(err)
	}
	if ok, err := e.svc.Accrue(e.ctx, affiliate.OrderFact{OwnerID: "buy", ID: "o1", Amount: 100000, Currency: "USD"}); err != nil || !ok {
		e.t.Fatalf("accrue %v %v", ok, err)
	}
	if _, err := e.svc.BulkApprove(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	if err := e.svc.SaveWallet(e.ctx, "aff", "paypal", "aff@example.com"); err != nil {
		e.t.Fatal(err)
	}
	if err := e.svc.LockWallet(e.ctx, "aff"); err != nil {
		e.t.Fatal(err)
	}
	if err := e.svc.SetPIN(e.ctx, "aff", "123456", ""); err != nil {
		e.t.Fatal(err)
	}
	rid, err := e.svc.RequestPayout(e.ctx, "aff", "123456")
	if err != nil {
		e.t.Fatal(err)
	}
	return rid
}

func detail(rid int64, batch, status string) map[string]any {
	return map[string]any{
		"batch_header": map[string]any{"payout_batch_id": batch, "sender_batch_header": map[string]any{"sender_batch_id": fmt.Sprintf("affiliate-payout-%d", rid)}},
		"items": []any{map[string]any{
			"payout_batch_id": batch, "payout_item_id": "ITEM1", "transaction_status": status,
			"payout_item_fee": map[string]any{"currency": "USD", "value": "0.25"},
			"payout_item": map[string]any{"sender_item_id": fmt.Sprintf("payout-%d", rid), "receiver": "aff@example.com",
				"amount": map[string]any{"value": "30.00", "currency": "USD"}},
		}},
	}
}

func (e *q33Env) status(rid int64) string {
	var st string
	e.db.QueryRow(`SELECT status FROM affiliate_payout_requests WHERE id=?`, rid).Scan(&st)
	return st
}

func TestQ33UncertainPayoutReconcile(t *testing.T) {
	paypalEnv(t, "client-A")
	e := newQ33(t, false)
	rid := e.fundPending()
	token := map[string]any{"access_token": "tok"}
	// POST outcome lost -> uncertain, submission recorded first.
	e.http.script = []any{token, errors.New("connection reset")}
	var unc *affiliate.PayoutUncertain
	if err := e.svc.ResolvePayout(e.ctx, rid, "paid", "admin", ""); !errors.As(err, &unc) {
		t.Fatalf("resolve %v", err)
	}
	if e.status(rid) != "uncertain" {
		t.Fatal("not uncertain")
	}
	var env, merchant, sha, batch string
	if err := e.db.QueryRow(`SELECT env,merchant,payload_sha256,batch_id FROM affiliate_payout_submissions WHERE request_id=?`, rid).Scan(&env, &merchant, &sha, &batch); err != nil {
		t.Fatal(err)
	}
	if env != "sandbox" || len(merchant) != 16 || len(sha) != 64 || batch != "" || strings.Contains(merchant, "client") {
		t.Fatalf("submission %s %s %s %q", env, merchant, sha, batch)
	}
	// Approve again: observation only, no provider call.
	calls := len(e.http.calls)
	if err := e.svc.ResolvePayout(e.ctx, rid, "paid", "admin", ""); err != nil || len(e.http.calls) != calls {
		t.Fatalf("repeat approve %v %v", err, e.http.calls[calls:])
	}
	// Reconcile needs a batch id (outcome lost).
	if _, err := e.svc.ReconcilePayout(e.ctx, rid, "admin", ""); err == nil {
		t.Fatal("reconcile without batch")
	}
	// Another merchant configured: refused before any call.
	paypalEnv(t, "client-B")
	if _, err := e.svc.ReconcilePayout(e.ctx, rid, "admin", "BATCH1"); err == nil || len(e.http.calls) != calls {
		t.Fatalf("other merchant %v", err)
	}
	paypalEnv(t, "client-A")
	// A batch of another request does not verify (sender ids differ).
	e.http.script = []any{token, detail(rid+7, "BATCH9", "SUCCESS")}
	if res, err := e.svc.ReconcilePayout(e.ctx, rid, "admin", "BATCH9"); err != nil || res != "UNVERIFIED" || e.status(rid) != "uncertain" {
		t.Fatalf("foreign batch %q %v", res, err)
	}
	// Still pending at PayPal: unchanged, batch bound.
	e.http.script = []any{token, detail(rid, "BATCH1", "PENDING")}
	if res, err := e.svc.ReconcilePayout(e.ctx, rid, "admin", "BATCH1"); err != nil || res != "ITEM:PENDING" || e.status(rid) != "uncertain" {
		t.Fatalf("pending %q %v", res, err)
	}
	// Bound now: a different batch id is refused without a call.
	calls = len(e.http.calls)
	if _, err := e.svc.ReconcilePayout(e.ctx, rid, "admin", "BATCH2"); err == nil || len(e.http.calls) != calls {
		t.Fatal("rebinding accepted")
	}
	// SUCCESS -> paid; commissions paid; no POST was ever repeated.
	e.http.script = []any{token, detail(rid, "BATCH1", "SUCCESS")}
	if res, err := e.svc.ReconcilePayout(e.ctx, rid, "admin", ""); err != nil || res != "SUCCESS" || e.status(rid) != "paid" {
		t.Fatalf("success %q %v %s", res, err, e.status(rid))
	}
	var unpaid int
	e.db.QueryRow(`SELECT count(*) FROM affiliate_commissions WHERE payout_request_id=? AND paid_at IS NULL`, rid).Scan(&unpaid)
	if unpaid != 0 {
		t.Fatal("commissions not paid")
	}
	posts := 0
	for _, c := range e.http.calls {
		if strings.HasPrefix(c, "POST /v1/payments/payouts") {
			posts++
		}
	}
	if posts != 1 {
		t.Fatalf("payout POSTs %d: %v", posts, e.http.calls)
	}
	// Paid: nothing more to reconcile.
	if _, err := e.svc.ReconcilePayout(e.ctx, rid, "admin", ""); err == nil {
		t.Fatal("reconcile a paid request")
	}
}

func TestQ33ProcessingPayoutTerminalFailureReleases(t *testing.T) {
	paypalEnv(t, "client-A")
	e := newQ33(t, false)
	rid := e.fundPending()
	token := map[string]any{"access_token": "tok"}
	// Batch accepted but not final -> processing with the batch recorded.
	e.http.script = []any{token, map[string]any{"batch_header": map[string]any{"payout_batch_id": "BATCHP", "batch_status": "PENDING"}}}
	if err := e.svc.ResolvePayout(e.ctx, rid, "paid", "admin", ""); err != nil || e.status(rid) != "processing" {
		t.Fatalf("processing %v %s", err, e.status(rid))
	}
	var batch string
	e.db.QueryRow(`SELECT batch_id FROM affiliate_payout_submissions WHERE request_id=?`, rid).Scan(&batch)
	if batch != "BATCHP" {
		t.Fatalf("batch %q", batch)
	}
	e.http.script = []any{token, detail(rid, "BATCHP", "RETURNED")}
	if res, err := e.svc.ReconcilePayout(e.ctx, rid, "admin", ""); err != nil || res != "ITEM:RETURNED" || e.status(rid) != "failed" {
		t.Fatalf("returned %q %v %s", res, err, e.status(rid))
	}
	var approved int
	e.db.QueryRow(`SELECT count(*) FROM affiliate_commissions WHERE status='approved' AND payout_request_id IS NULL`).Scan(&approved)
	if approved != 1 {
		t.Fatal("commission not released")
	}
	// A new request gets a new sender batch id; the old submission stays.
	rid2, err := e.svc.RequestPayout(e.ctx, "aff", "123456")
	if err != nil || rid2 == rid {
		t.Fatalf("new request %d %v", rid2, err)
	}
	// No recorded submission (manual / pre-fix request): refused.
	if _, err := e.db.Exec(`UPDATE affiliate_payout_requests SET status='uncertain' WHERE id=?`, rid2); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ReconcilePayout(e.ctx, rid2, "admin", "BATCHX"); err == nil {
		t.Fatal("reconciled without a submission")
	}
}
