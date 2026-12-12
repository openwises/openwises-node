package hub

// Storage-projection parity for the retired website payment projection tests
// (tests/integration/test_payment_license_projection.py). Scenario ids and the
// NOT_PORTED worker cases are frozen in
// go/fixtures/website_ci/payment_projection_coverage.json and checked by
// TestProjectionParityLedger. Private SQLite, synthetic rows only; nothing
// here exercises a provider, a webhook signature, or a payment worker.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
)

const parityBuyer = "buyer-1"

type parityFixture struct {
	t       *testing.T
	db      *sql.DB
	dsn     string
	now     int64
	created int64
	offer   string
	ctx     string
	orders  *OrderLicenses
}

func parityDDL() []string {
	return []string{
		`CREATE TABLE accounts(id TEXT PRIMARY KEY, verified INTEGER, disabled INTEGER, role TEXT)`,
		`CREATE TABLE central_payment_orders(id TEXT PRIMARY KEY, provider TEXT, provider_account TEXT,
		   environment TEXT, offer_revision TEXT, context_hash TEXT, state TEXT, kind TEXT,
		   owner_id TEXT, product_ref TEXT, amount INTEGER, currency TEXT, days INTEGER, max_instances INTEGER)`,
		`CREATE TABLE central_payment_facts(id TEXT PRIMARY KEY, owner_id TEXT, order_id TEXT, product_ref TEXT,
		   receipt_provider TEXT, receipt_id TEXT, amount INTEGER, currency TEXT, period_end INTEGER,
		   days INTEGER, max_instances INTEGER, created INTEGER, context_hash TEXT)`,
		`CREATE TABLE central_payment_receipts(provider TEXT, receipt_id TEXT, context_hash TEXT,
		   state TEXT, order_id TEXT, amount INTEGER, currency TEXT, period_end INTEGER)`,
	}
}

// newParityFixture builds one verified order-1 / fact-1 / rcpt-1 for kind
// "once" (period_end 0) or "subscription" (period_end = periodEnd).
func newParityFixture(t *testing.T, kind string, periodEnd int64) *parityFixture {
	t.Helper()
	db, dsn := openTestDBPath(t)
	f := &parityFixture{t: t, db: db, dsn: dsn, now: 1700000000, offer: strings.Repeat("b", 64)}
	f.created = f.now - 1000
	f.orders = NewOrderLicenses(&fakeAccounts{db: db, now: f.now})
	execAll(t, db, parityDDL()...)
	if err := f.orders.Initialize(); err != nil {
		t.Fatal(err)
	}
	ctx, err := OrderContextHash("stripe", "acct_1", "live", f.offer)
	if err != nil {
		t.Fatal(err)
	}
	f.ctx = ctx
	f.exec(`INSERT INTO accounts VALUES(?,1,0,'buyer')`, parityBuyer)
	f.exec(`INSERT INTO central_payment_orders VALUES('order-1','stripe','acct_1','live',?,?,'verified',?,?,'prod-1',500,'usd',30,2)`,
		f.offer, ctx, kind, parityBuyer)
	f.addFact("fact-1", "rcpt-1", periodEnd, f.created)
	return f
}

func (f *parityFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.Exec(q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

func (f *parityFixture) addFact(factID, receiptID string, periodEnd, created int64) {
	f.t.Helper()
	f.exec(`INSERT INTO central_payment_facts VALUES(?,?,'order-1','prod-1','stripe',?,500,'usd',?,30,2,?,?)`,
		factID, parityBuyer, receiptID, periodEnd, created, f.ctx)
	f.exec(`INSERT INTO central_payment_receipts VALUES('stripe',?,?,'verified','order-1',500,'usd',?)`,
		receiptID, f.ctx, periodEnd)
}

func (f *parityFixture) project(factID string) (string, *LicenseRow, error) {
	f.t.Helper()
	return projectWith(f.t, f.db, f.orders, factID)
}

func projectWith(t *testing.T, db *sql.DB, orders *OrderLicenses, factID string) (string, *LicenseRow, error) {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		return "", nil, err
	}
	status, lic, err := orders.ProjectVerifiedPayment(tx, factID)
	if err != nil {
		_ = tx.Rollback()
		return status, lic, err
	}
	return status, lic, tx.Commit()
}

func (f *parityFixture) count(table string) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// requireNoRights asserts the buyer holds no license and nothing was applied.
func (f *parityFixture) requireNoRights() {
	f.t.Helper()
	got, err := f.orders.ForOwner(parityBuyer)
	if err != nil {
		f.t.Fatal(err)
	}
	if len(got) != 0 || f.count("central_order_licenses") != 0 || f.count("central_license_facts") != 0 {
		f.t.Fatalf("rights leaked: owner=%d licenses=%d facts=%d", len(got),
			f.count("central_order_licenses"), f.count("central_license_facts"))
	}
}

func requireConflict(t *testing.T, err error, contains string) {
	t.Helper()
	var pc *ProjectionConflict
	if !errors.As(err, &pc) {
		t.Fatalf("want ProjectionConflict, got %T %v", err, err)
	}
	if contains != "" && !strings.Contains(pc.Msg, contains) {
		t.Fatalf("conflict %q does not mention %q", pc.Msg, contains)
	}
}

// P01: a duplicate projection returns the same license and never extends it.
func TestProjectionParityDuplicateDoesNotExtend(t *testing.T) {
	f := newParityFixture(t, "once", 0)
	s1, first, err := f.project("fact-1")
	if err != nil || s1 != "accepted" {
		t.Fatalf("first = %s %v", s1, err)
	}
	s2, second, err := f.project("fact-1")
	if err != nil || s2 != "duplicate" {
		t.Fatalf("second = %s %v", s2, err)
	}
	if second.LicenseID != first.LicenseID || second.EntitlementEnd != first.EntitlementEnd ||
		second.Revision != first.Revision || first.EntitlementEnd != f.created+30*86400 {
		t.Fatalf("duplicate changed license: first=%+v second=%+v", first, second)
	}
	if other, err := f.orders.ForOwner("unrelated-owner"); err != nil || len(other) != 0 {
		t.Fatalf("unrelated owner sees %d licenses (%v)", len(other), err)
	}
	if f.count("central_license_facts") != 1 || f.count("central_order_licenses") != 1 {
		t.Fatal("duplicate wrote extra rows")
	}
}

// P02: the caller owns COMMIT; rolling back drops the license and its fact.
func TestProjectionParityCallerRollback(t *testing.T) {
	f := newParityFixture(t, "once", 0)
	tx, err := f.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if status, _, err := f.orders.ProjectVerifiedPayment(tx, "fact-1"); err != nil || status != "accepted" {
		t.Fatalf("in-tx project = %s %v", status, err)
	}
	if err := tx.Rollback(); err != nil { // synthetic worker crash before ack
		t.Fatal(err)
	}
	f.requireNoRights()
	if status, _, err := f.project("fact-1"); err != nil || status != "accepted" {
		t.Fatalf("retry after rollback = %s %v", status, err)
	}
}

// P03: any fact field that disagrees with the verified order/receipt is refused.
func TestProjectionParityMismatchedFact(t *testing.T) {
	for _, tc := range []struct {
		field string
		value any
	}{{"amount", 999}, {"owner_id", "other"}, {"max_instances", 100}, {"currency", "eur"}} {
		t.Run(tc.field, func(t *testing.T) {
			f := newParityFixture(t, "once", 0)
			f.exec(`UPDATE central_payment_facts SET `+tc.field+`=? WHERE id='fact-1'`, tc.value)
			_, _, err := f.project("fact-1")
			requireConflict(t, err, "")
			f.requireNoRights()
		})
	}
}

// P04: once applied, the fact content is frozen by its fingerprint.
func TestProjectionParityAppliedFactImmutable(t *testing.T) {
	f := newParityFixture(t, "once", 0)
	_, first, err := f.project("fact-1")
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE central_payment_facts SET days=31 WHERE id='fact-1'`)
	_, _, err = f.project("fact-1")
	requireConflict(t, err, "conflict")
	lic, err := f.orders.ForOwner(parityBuyer)
	if err != nil || len(lic) != 1 || lic[0].EntitlementEnd != first.EntitlementEnd {
		t.Fatalf("license changed after refused replay: %+v %v", lic, err)
	}
}

// P05: a disabled customer gets no new rights (a permission error, not a conflict).
func TestProjectionParityDisabledBuyer(t *testing.T) {
	f := newParityFixture(t, "once", 0)
	f.exec(`UPDATE accounts SET disabled=1 WHERE id=?`, parityBuyer)
	_, _, err := f.project("fact-1")
	var pc *ProjectionConflict
	if err == nil || errors.As(err, &pc) || !strings.Contains(err.Error(), "active verified customer") {
		t.Fatalf("disabled buyer = %T %v", err, err)
	}
	f.requireNoRights()
}

// P06: projection refuses to run outside a caller-owned transaction.
func TestProjectionParityTransactionRequired(t *testing.T) {
	f := newParityFixture(t, "once", 0)
	if _, _, err := f.orders.ProjectVerifiedPayment(nil, "fact-1"); err == nil {
		t.Fatal("nil transaction accepted")
	}
	f.requireNoRights()
}

// P07: subscriptions end at the verified invoice period, never created+days;
// a later invoice extends the same license and bumps its revision.
func TestProjectionParitySubscriptionInvoiceEnd(t *testing.T) {
	end := int64(1700000000) + 30*86400
	f := newParityFixture(t, "subscription", end)
	_, first, err := f.project("fact-1")
	if err != nil {
		t.Fatal(err)
	}
	if first.EntitlementEnd != end || first.EntitlementEnd == f.created+30*86400 || first.Revision != 1 {
		t.Fatalf("first = %+v", first)
	}
	f.addFact("fact-2", "in_second_synthetic", end+30*86400, f.now-500)
	_, second, err := f.project("fact-2")
	if err != nil {
		t.Fatal(err)
	}
	if second.LicenseID != first.LicenseID || second.EntitlementEnd != end+30*86400 || second.Revision != 2 {
		t.Fatalf("second = %+v", second)
	}
}

// P07 (binding): the invoice period must sit inside (created, created+400d];
// one-time orders cannot carry an invoice end; an older invoice never shortens.
func TestProjectionParityInvoicePeriodBinding(t *testing.T) {
	created := int64(1700000000) - 1000
	for _, tc := range []struct {
		name, kind string
		periodEnd  int64
		want       string
	}{
		{"subscriptionEndAtCreated", "subscription", created, "invoice period"},
		{"subscriptionEndBeforeCreated", "subscription", created - 1, "invoice period"},
		{"subscriptionEndBeyond400d", "subscription", created + 400*86400 + 1, "invoice period"},
		{"onceWithInvoiceEnd", "once", created + 86400, "cannot set invoice expiry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newParityFixture(t, tc.kind, tc.periodEnd)
			_, _, err := f.project("fact-1")
			requireConflict(t, err, tc.want)
			f.requireNoRights()
		})
	}
	t.Run("subscriptionEndAt400dAccepted", func(t *testing.T) {
		f := newParityFixture(t, "subscription", created+400*86400)
		if _, lic, err := f.project("fact-1"); err != nil || lic.EntitlementEnd != created+400*86400 {
			t.Fatalf("400d boundary = %+v %v", lic, err)
		}
	})
	t.Run("olderInvoiceDoesNotShorten", func(t *testing.T) {
		end := int64(1700000000) + 60*86400
		f := newParityFixture(t, "subscription", end)
		_, first, err := f.project("fact-1")
		if err != nil {
			t.Fatal(err)
		}
		f.addFact("fact-old", "in_older_synthetic", end-30*86400, f.now-900)
		status, lic, err := f.project("fact-old")
		if err != nil || status != "accepted" || lic.EntitlementEnd != end || lic.Revision != first.Revision {
			t.Fatalf("older invoice = %s %+v %v", status, lic, err)
		}
	})
}

// P08: changing any frozen merchant-context field on the order is refused.
func TestProjectionParityFrozenContextMutation(t *testing.T) {
	for _, tc := range []struct{ field, value string }{
		{"provider_account", "different-merchant-profile"},
		{"environment", "test"}, // fixture is live; any change breaks the frozen hash
		{"offer_revision", strings.Repeat("f", 64)},
	} {
		t.Run(tc.field, func(t *testing.T) {
			f := newParityFixture(t, "once", 0)
			f.exec(`UPDATE central_payment_orders SET `+tc.field+`=? WHERE id='order-1'`, tc.value)
			_, _, err := f.project("fact-1")
			requireConflict(t, err, "")
			f.requireNoRights()
		})
	}
}

// P09: the frozen context hash must match on order, receipt and fact.
func TestProjectionParityContextHashEveryRecord(t *testing.T) {
	for _, table := range []string{"central_payment_orders", "central_payment_receipts", "central_payment_facts"} {
		t.Run(table, func(t *testing.T) {
			f := newParityFixture(t, "once", 0)
			f.exec(`UPDATE ` + table + ` SET context_hash='` + strings.Repeat("e", 64) + `'`)
			_, _, err := f.project("fact-1")
			requireConflict(t, err, "")
			f.requireNoRights()
		})
	}
}

// P10: an order without a merchant connection profile fails closed.
func TestProjectionParityMissingMerchantProfile(t *testing.T) {
	f := newParityFixture(t, "once", 0)
	f.exec(`UPDATE central_payment_orders SET provider_account='' WHERE id='order-1'`)
	_, _, err := f.project("fact-1")
	requireConflict(t, err, "merchant")
	f.requireNoRights()
}

// Extra: a receipt is immutable across fact ids. Same content under a new
// fact id is a duplicate (no second license fact); different content conflicts.
func TestProjectionParityReceiptConflict(t *testing.T) {
	f := newParityFixture(t, "once", 0)
	_, first, err := f.project("fact-1")
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO central_payment_facts SELECT 'fact-replay',owner_id,order_id,product_ref,receipt_provider,
	        receipt_id,amount,currency,period_end,days,max_instances,created,context_hash FROM central_payment_facts WHERE id='fact-1'`)
	status, lic, err := f.project("fact-replay")
	if err != nil || status != "duplicate" || lic.LicenseID != first.LicenseID {
		t.Fatalf("same-content replay = %s %+v %v", status, lic, err)
	}
	f.exec(`INSERT INTO central_payment_facts SELECT 'fact-forged',owner_id,order_id,product_ref,receipt_provider,
	        receipt_id,amount,currency,period_end,31,max_instances,created,context_hash FROM central_payment_facts WHERE id='fact-1'`)
	_, _, err = f.project("fact-forged")
	requireConflict(t, err, "receipt content conflict")
	if f.count("central_license_facts") != 1 {
		t.Fatalf("license facts = %d, want 1", f.count("central_license_facts"))
	}
}

// P11/P13 storage half: two concurrent caller transactions (separate
// connections, IMMEDIATE locking, busy timeout) over the same fact produce
// exactly one accepted projection and one duplicate. This is not a worker test.
func TestProjectionParityConcurrentStorage(t *testing.T) {
	for round := 0; round < 5; round++ {
		f := newParityFixture(t, "once", 0)
		var wg sync.WaitGroup
		start := make(chan struct{})
		results := make([]string, 2)
		for i := range results {
			db, err := sql.Open("sqlite", f.dsn+"?_pragma=busy_timeout(10000)&_txlock=immediate")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			orders := NewOrderLicenses(&fakeAccounts{db: db, now: f.now})
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				status, _, err := projectWith(t, db, orders, "fact-1")
				if err != nil {
					status = "error: " + err.Error()
				}
				results[i] = status
			}(i)
		}
		close(start)
		wg.Wait()
		sort.Strings(results)
		if results[0] != "accepted" || results[1] != "duplicate" {
			t.Fatalf("round %d results = %q", round, results)
		}
		if f.count("central_order_licenses") != 1 || f.count("central_license_facts") != 1 {
			t.Fatalf("round %d double grant: licenses=%d facts=%d", round,
				f.count("central_order_licenses"), f.count("central_license_facts"))
		}
	}
}

// The frozen coverage ledger must match the old test file and name only
// tests that exist here; NOT_PORTED entries stay on the financial gate.
func TestProjectionParityLedger(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "website_ci", "payment_projection_coverage.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ledger struct {
		Source    string `json:"source"`
		Scenarios []struct {
			ID        string   `json:"id"`
			Python    string   `json:"python"`
			Status    string   `json:"status"`
			Gate      string   `json:"gate"`
			NotPorted string   `json:"not_ported"`
			Go        []string `json:"go"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &ledger); err != nil {
		t.Fatal(err)
	}
	if len(ledger.Scenarios) != 13 {
		t.Fatalf("ledger has %d scenarios, frozen source has 13", len(ledger.Scenarios))
	}

	// Test functions defined in this package.
	fset := token.NewFileSet()
	defined := map[string]bool{}
	files, _ := filepath.Glob("*_test.go")
	for _, name := range files {
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") {
				defined[fn.Name.Name] = true
			}
		}
	}

	// The retired Python file is still in the tree; when present, the ledger
	// must list exactly its test functions.
	if src, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(ledger.Source))); err == nil {
		want := map[string]bool{}
		for _, m := range regexp.MustCompile(`(?m)^def (test_\w+)\(`).FindAllStringSubmatch(string(src), -1) {
			want[m[1]] = true
		}
		if len(want) != len(ledger.Scenarios) {
			t.Fatalf("source has %d tests, ledger %d", len(want), len(ledger.Scenarios))
		}
		for _, s := range ledger.Scenarios {
			if !want[s.Python] {
				t.Errorf("%s: %s not in %s", s.ID, s.Python, ledger.Source)
			}
		}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}

	for _, s := range ledger.Scenarios {
		switch s.Status {
		case "PORTED":
			if len(s.Go) == 0 || s.Gate != "go_projection" {
				t.Errorf("%s PORTED needs Go tests on go_projection", s.ID)
			}
		case "PORTED_PARTIAL":
			if len(s.Go) == 0 || s.NotPorted == "" {
				t.Errorf("%s PORTED_PARTIAL needs Go tests and the missing part", s.ID)
			}
		case "NOT_PORTED":
			if s.NotPorted == "" || s.Gate != "financial_release" {
				t.Errorf("%s NOT_PORTED needs a reason and must stay on financial_release", s.ID)
			}
		default:
			t.Errorf("%s: unknown status %q", s.ID, s.Status)
		}
		for _, name := range s.Go {
			if !defined[name] {
				t.Errorf("%s names missing Go test %s", s.ID, name)
			}
		}
	}
}
