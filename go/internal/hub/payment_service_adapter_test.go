package hub

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"openwises/platform/internal/licensing"
	"openwises/platform/internal/paymentsvc"
	"openwises/platform/internal/portal"
	"openwises/platform/internal/storage/pgcompat"
	"openwises/platform/internal/storage/storagetest"
)

type paymentAdapterFixture struct {
	db  *sql.DB
	a   *fakeAccounts
	p   *PaymentProjector
	ctx string
}

func newPaymentAdapterFixture(t *testing.T) *paymentAdapterFixture {
	t.Helper()
	var db *sql.DB
	if storagetest.AccountsOnPostgres() {
		opts := portal.TestBackendFor(t.TempDir())
		var e error
		db, e = pgcompat.Open(context.Background(), opts.PostgresDSN, opts.PostgresSchema)
		if e != nil {
			t.Fatal("synthetic PostgreSQL fixture unavailable")
		}
		t.Cleanup(func() { db.Close() })
	} else {
		db = openTestDB(t)
	}
	a := &fakeAccounts{db: db, now: 1800000000}
	f := &paymentAdapterFixture{db: db, a: a}
	for _, ddl := range []string{
		`CREATE TABLE identity_plane(id INTEGER PRIMARY KEY,scope TEXT NOT NULL);INSERT INTO identity_plane VALUES(1,'customer')`,
		`CREATE TABLE accounts(id TEXT PRIMARY KEY,role TEXT,verified INTEGER,disabled INTEGER);INSERT INTO accounts VALUES('buyer-1','buyer',1,0)`,
		buyerGatePaymentDDL,
		licensing.AuthoritySchema,
	} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatal(err)
		}
	}
	o := NewOrderLicenses(a)
	if err := o.Initialize(); err != nil {
		t.Fatal(err)
	}
	f.p = NewPaymentProjector(o)
	var err error
	f.ctx, err = OrderContextHash("stripe", "mp_fixture", "live", strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	created := a.now - 3600
	f.exec(t, `INSERT INTO central_payment_orders(id,owner_id,offer_id,product_ref,plan_name,amount,currency,kind,interval,days,max_instances,provider,state,created,updated,provider_account,environment,offer_revision,context_hash) VALUES('order-1','buyer-1','offer-1','software','Synthetic',500,'usd','once','',30,2,'stripe','verified',?,?,'mp_fixture','live',?,?)`, created, created, strings.Repeat("b", 64), f.ctx)
	f.exec(t, `INSERT INTO central_payment_receipts VALUES('stripe','receipt-1','order-1',500,'usd',0,'verified',?,?)`, created, f.ctx)
	f.exec(t, `INSERT INTO central_payment_facts VALUES('fact-1','buyer-1','order-1','software','stripe','receipt-1',500,'usd',0,30,2,?,?)`, created, f.ctx)
	return f
}

func (f *paymentAdapterFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func (f *paymentAdapterFixture) begin(t *testing.T) *sql.Tx {
	t.Helper()
	tx, err := f.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	// Match the service's writer/plane-lock-before-read transaction contract.
	if _, err := tx.Exec(`UPDATE main.identity_plane SET scope=scope WHERE id=1 AND scope='customer'`); err != nil {
		t.Fatal(err)
	}
	return tx
}

func (f *paymentAdapterFixture) project(t *testing.T) paymentsvc.Projection {
	t.Helper()
	tx := f.begin(t)
	p, err := f.p.ProjectInTx(tx, "fact-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPaymentProjectorCallerTransactionAndAcknowledgement(t *testing.T) {
	f := newPaymentAdapterFixture(t)
	if f.p.Database() != f.db {
		t.Fatal("different account adapter")
	}
	if err := f.p.ValidateCheckoutContext(map[string]any{"provider": "stripe", "provider_account": "mp_fixture", "environment": "live", "offer_revision": strings.Repeat("b", 64), "context_hash": f.ctx}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.p.ProjectInTx(nil, "fact-1"); err == nil {
		t.Fatal("nil transaction accepted")
	}
	tx := f.begin(t)
	p, err := f.p.ProjectInTx(tx, "fact-1")
	if err != nil || p.Status != "accepted" || p.OwnerID != "buyer-1" || p.OrderID != "order-1" || p.EntitlementEnd != f.a.now-3600+30*86400 {
		t.Fatalf("projection: %+v, %v", p, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.db.QueryRow(`SELECT count(*) FROM central_order_licenses`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rollback retained license: %d %v", n, err)
	}
	tx = f.begin(t)
	p, err = f.p.ProjectInTx(tx, "fact-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(`SELECT count(*) FROM central_payment_deliveries`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("adapter acknowledged on caller's behalf: %d %v", n, err)
	}
	if _, err := tx.Exec(`INSERT INTO central_payment_deliveries VALUES('fact-1',?,?)`, p.LicenseID, f.a.now); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	duplicate := f.project(t)
	if duplicate.Status != "duplicate" || duplicate.LicenseID != p.LicenseID || duplicate.Revision != p.Revision {
		t.Fatalf("duplicate: %+v", duplicate)
	}
}

func TestPaymentProjectorDuplicateRechecksCurrentAuthority(t *testing.T) {
	for _, tc := range []struct{ name, sql string }{
		{"disabled_buyer", `UPDATE accounts SET disabled=1`},
		{"unverified_buyer", `UPDATE accounts SET verified=NULL`},
		{"administrator_buyer", `UPDATE accounts SET role='admin'`},
		{"refunded_order", `UPDATE central_payment_orders SET state='refunded'`},
		{"manual_review_order", `UPDATE central_payment_orders SET state='manual_review'`},
		{"refunded_receipt", `UPDATE central_payment_receipts SET state='refunded'`},
		{"receipt_amount", `UPDATE central_payment_receipts SET amount=501`},
		{"fact_paid_at", `UPDATE central_payment_facts SET created=created+1`},
		{"receipt_blob", `UPDATE central_payment_receipts SET amount=CAST(amount AS BLOB)`},
		{"order_amount", `UPDATE central_payment_orders SET amount=501`},
		{"foreign_license", `UPDATE central_order_licenses SET owner_id='foreign'`},
		{"short_license", `UPDATE central_order_licenses SET entitlement_end=1`},
		{"extended_once_license", `UPDATE central_order_licenses SET entitlement_end=entitlement_end+1`},
	} {
		t.Run(tc.name, func(t *testing.T) {

			f := newPaymentAdapterFixture(t)
			f.project(t)
			if tc.name == "receipt_blob" && storagetest.AccountsOnPostgres() {
				if _, e := f.db.Exec(tc.sql); e == nil {
					t.Fatal("PostgreSQL allowed BLOB into INTEGER receipt amount")
				}
				return
			}
			f.exec(t, tc.sql)
			tx := f.begin(t)
			if p, err := f.p.ProjectInTx(tx, "fact-1"); err == nil || p.LicenseID != "" {
				t.Fatalf("stale chain accepted: %+v %v", p, err)
			}
		})
	}
}

func TestPaymentProjectorRevokeDisabledOwnerAtomicAndIdempotent(t *testing.T) {
	f := newPaymentAdapterFixture(t)
	p := f.project(t)
	f.exec(t, `INSERT INTO license_authority_bindings VALUES('instance-1','buyer-1','order-1',?,4,?,'active')`, p.LicenseID, p.EntitlementEnd)
	f.exec(t, `INSERT INTO license_authority_bindings VALUES('instance-2','buyer-1','order-1',?,6,?,'expired')`, p.LicenseID, f.a.now-100)
	f.exec(t, `INSERT INTO license_authority_bindings VALUES('foreign-instance','foreign','foreign-order','foreign-license',1,?,'active')`, f.a.now+86400)
	f.exec(t, `UPDATE accounts SET disabled=1;UPDATE central_payment_orders SET state='refunded'`)
	tx := f.begin(t)
	if n, err := f.p.RevokeOrderInTx(tx, "order-1", "Charge refunded"); err != nil || n != 1 {
		t.Fatalf("revoke: %d %v", n, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var end, revision int64
	var state string
	if err := f.db.QueryRow(`SELECT entitlement_end,revision FROM central_order_licenses WHERE order_id='order-1'`).Scan(&end, &revision); err != nil || end != p.EntitlementEnd || revision != p.Revision {
		t.Fatalf("rollback changed license: %d %d %v", end, revision, err)
	}
	tx = f.begin(t)
	if n, err := f.p.RevokeOrderInTx(tx, "order-1", "Charge refunded"); err != nil || n != 1 {
		t.Fatalf("revoke: %d %v", n, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := f.db.QueryRow(`SELECT entitlement_end,revision FROM central_order_licenses WHERE order_id='order-1'`).Scan(&end, &revision); err != nil || end != f.a.now || revision != p.Revision+1 {
		t.Fatalf("license not reduced: %d %d %v", end, revision, err)
	}
	if err := f.db.QueryRow(`SELECT status,entitlement_end,revision FROM license_authority_bindings WHERE instance_id='instance-1'`).Scan(&state, &end, &revision); err != nil || state != "revoked" || end != f.a.now || revision != 5 {
		t.Fatalf("binding not revoked: %s %d %d %v", state, end, revision, err)
	}
	f.a.now++
	tx = f.begin(t)
	if n, err := f.p.RevokeOrderInTx(tx, "order-1", "Charge refunded"); err != nil || n != 0 {
		t.Fatalf("duplicate revoke: %d %v", n, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := f.db.QueryRow(`SELECT status,revision FROM license_authority_bindings WHERE instance_id='foreign-instance'`).Scan(&state, &revision); err != nil || state != "active" || revision != 1 {
		t.Fatalf("foreign binding changed: %s %d %v", state, revision, err)
	}
	// Enabling the same buyer again cannot resurrect a refunded payment fact.
	f.exec(t, `UPDATE accounts SET disabled=0`)
	tx = f.begin(t)
	if result, err := f.p.ProjectInTx(tx, "fact-1"); err == nil || result.LicenseID != "" {
		t.Fatalf("terminal fact revived after enable: %+v %v", result, err)
	}
}

func TestPaymentProjectorRevokeRequiresWholeOrderTerminalDecision(t *testing.T) {
	for _, state := range []string{"verified", "pending", "manual_review", "partial_refund"} {
		t.Run(state, func(t *testing.T) {
			f := newPaymentAdapterFixture(t)
			f.project(t)
			f.exec(t, `UPDATE central_payment_orders SET state=?`, state)
			tx := f.begin(t)
			if _, err := f.p.RevokeOrderInTx(tx, "order-1", "Review"); err == nil {
				t.Fatal("nonterminal order revoked")
			}
		})
	}
	for _, state := range []string{"refunded", "disputed_lost", "canceled_admin"} {
		t.Run(state, func(t *testing.T) {
			f := newPaymentAdapterFixture(t)
			f.project(t)
			f.exec(t, `UPDATE central_payment_orders SET state=?`, state)
			tx := f.begin(t)
			if _, err := f.p.RevokeOrderInTx(tx, "order-1", "Whole-order decision"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPaymentProjectorRejectsForeignBindingBeforeAnyReduction(t *testing.T) {
	f := newPaymentAdapterFixture(t)
	p := f.project(t)
	f.exec(t, `INSERT INTO license_authority_bindings VALUES('instance-1','foreign','order-1',?,1,?,'active')`, p.LicenseID, p.EntitlementEnd)
	f.exec(t, `UPDATE central_payment_orders SET state='disputed_lost'`)
	tx := f.begin(t)
	if _, err := f.p.RevokeOrderInTx(tx, "order-1", "Dispute lost"); err == nil {
		t.Fatal("foreign binding revoked")
	}
	var end int64
	if err := tx.QueryRow(`SELECT entitlement_end FROM central_order_licenses WHERE order_id='order-1'`).Scan(&end); err != nil || end != p.EntitlementEnd {
		t.Fatalf("license partly reduced before failed integrity check: %d %v", end, err)
	}
}

func TestPaymentProjectorCustomerPlaneAndUnprojectedRefund(t *testing.T) {
	f := newPaymentAdapterFixture(t)
	f.exec(t, `UPDATE central_payment_orders SET state='refunded'`)
	tx := f.begin(t)
	if n, err := f.p.RevokeOrderInTx(tx, "order-1", "Refund before delivery"); err != nil || n != 0 {
		t.Fatalf("unprojected refund: %d %v", n, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE identity_plane SET scope='admin'`)
	tx = f.begin(t)
	if _, err := f.p.ProjectInTx(tx, "fact-1"); err == nil {
		t.Fatal("administrator plane projected")
	}
	if _, err := f.p.RevokeOrderInTx(tx, "order-1", "Refund"); err == nil {
		t.Fatal("administrator plane revoked")
	}
	if NewPaymentProjector(nil).Database() != nil {
		t.Fatal("nil projector database")
	}
}

func TestPaymentProjectorBindingCASFailureRollsBackWholeCallerTransaction(t *testing.T) {
	storagetest.SQLiteOnly(t, "SQLite RAISE(IGNORE) trigger injects a lost CAS; PostgreSQL atomic rollback is covered by the shared service projection-write failure and adapter rollback cases")
	f := newPaymentAdapterFixture(t)
	p := f.project(t)
	for _, instance := range []string{"instance-1", "instance-2"} {
		f.exec(t, `INSERT INTO license_authority_bindings VALUES(?,'buyer-1','order-1',?,1,?,'active')`, instance, p.LicenseID, p.EntitlementEnd)
	}
	f.exec(t, `UPDATE central_payment_orders SET state='refunded'`)
	// Model a lost CAS on the second binding after the first binding and license
	// have been updated. The caller must discard the complete transaction.
	f.exec(t, `CREATE TRIGGER reject_second_binding BEFORE UPDATE ON license_authority_bindings WHEN old.instance_id='instance-2' BEGIN SELECT RAISE(IGNORE); END`)
	tx := f.begin(t)
	if _, err := f.p.RevokeOrderInTx(tx, "order-1", "Charge refunded"); err == nil {
		t.Fatal("binding CAS failure accepted")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.db.QueryRow(`SELECT count(*) FROM license_authority_bindings WHERE order_id='order-1' AND status='active' AND revision=1 AND entitlement_end=?`, p.EntitlementEnd).Scan(&n); err != nil || n != 2 {
		t.Fatalf("partial binding revocation survived rollback: %d %v", n, err)
	}
	var end, rev int64
	if err := f.db.QueryRow(`SELECT entitlement_end,revision FROM central_order_licenses WHERE order_id='order-1'`).Scan(&end, &rev); err != nil || end != p.EntitlementEnd || rev != p.Revision {
		t.Fatalf("partial license revocation survived rollback: %d %d %v", end, rev, err)
	}
}
