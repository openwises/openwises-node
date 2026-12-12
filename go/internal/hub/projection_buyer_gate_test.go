package hub

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/portal"
)

// Regression for the Codex peer finding
// CODEX-GO-HUB-PROJECTION-NULL-FINDING-20261104: the buyer gate in
// ProjectVerifiedPayment must follow Python's truthiness
// (order_licenses.py: `not buyer["verified"] or buyer["disabled"]`),
// so a missing verified flag (SQL NULL) fails closed instead of
// passing an int64(0)-only comparison. The fixture mirrors the
// peer probe's bounded counter on the real accounts schema:
// verified=1 accepted, verified=0 denied, verified=NULL denied.
// Transactions are caller-owned and rolled back, as in the probe.

const buyerGatePaymentDDL = `
CREATE TABLE IF NOT EXISTS central_payment_offers(
 id TEXT PRIMARY KEY,product_ref TEXT NOT NULL,name TEXT NOT NULL,amount INTEGER NOT NULL,
 currency TEXT NOT NULL,kind TEXT NOT NULL,interval TEXT NOT NULL,days INTEGER NOT NULL,
 max_instances INTEGER NOT NULL,enabled INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS central_payment_orders(
 id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,offer_id TEXT NOT NULL,product_ref TEXT NOT NULL,
 plan_name TEXT NOT NULL,amount INTEGER NOT NULL,currency TEXT NOT NULL,kind TEXT NOT NULL,
 interval TEXT NOT NULL,days INTEGER NOT NULL,max_instances INTEGER NOT NULL,provider TEXT NOT NULL,
 provider_ref TEXT NOT NULL DEFAULT '',checkout_url TEXT NOT NULL DEFAULT '',
 state TEXT NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL,
 provider_account TEXT NOT NULL,environment TEXT NOT NULL,offer_revision TEXT NOT NULL,context_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS central_payment_receipts(
 provider TEXT NOT NULL,receipt_id TEXT NOT NULL,order_id TEXT NOT NULL,amount INTEGER NOT NULL,
 currency TEXT NOT NULL,period_end INTEGER NOT NULL,state TEXT NOT NULL,created INTEGER NOT NULL,context_hash TEXT NOT NULL,
 PRIMARY KEY(provider,receipt_id));
CREATE TABLE IF NOT EXISTS central_payment_subscriptions(
 id TEXT PRIMARY KEY,order_id TEXT NOT NULL,owner_id TEXT NOT NULL,customer_id TEXT NOT NULL,
 state TEXT NOT NULL,cancel_at_period_end INTEGER NOT NULL,updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS central_payment_facts(
 id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,order_id TEXT NOT NULL,product_ref TEXT NOT NULL,
 receipt_provider TEXT NOT NULL,receipt_id TEXT NOT NULL,amount INTEGER NOT NULL,currency TEXT NOT NULL,
 period_end INTEGER NOT NULL,days INTEGER NOT NULL,max_instances INTEGER NOT NULL,created INTEGER NOT NULL,context_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS central_payment_deliveries(fact_id TEXT PRIMARY KEY,license_id TEXT NOT NULL,delivered INTEGER NOT NULL);
`

func buyerGatePortal(t *testing.T) *portal.Accounts {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	a, err := portal.Open(dir, portal.PlaneCustomer, portal.CustomerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	return a
}

func TestProjectVerifiedPaymentBuyerGate(t *testing.T) {
	for _, tc := range []struct {
		name     string
		verified any
		accept   bool
	}{
		{"verified1", int64(1), true},
		{"verified0", int64(0), false},
		{"verifiedNULL", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := buyerGatePortal(t)
			now := int64(1800000000)
			a.Clock = func() int64 { return now }
			db := a.DB()
			if _, err := db.Exec(buyerGatePaymentDDL); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO accounts VALUES('buyer_fixture','buyer@example.invalid',NULL,'buyer',?,0,1)`, tc.verified); err != nil {
				t.Fatal(err)
			}
			orders := NewOrderLicenses(a)
			if err := orders.Initialize(); err != nil {
				t.Fatal(err)
			}
			rev := strings.Repeat("b", 64)
			ctxHash, err := OrderContextHash("stripe", "mp_fixture", "test", rev)
			if err != nil {
				t.Fatal(err)
			}
			created := now - 1000
			if _, err := db.Exec(`INSERT INTO central_payment_orders(id,owner_id,offer_id,product_ref,plan_name,amount,currency,kind,interval,days,max_instances,provider,state,created,updated,provider_account,environment,offer_revision,context_hash) VALUES('order_fixture','buyer_fixture','offer_fixture','gateway','Synthetic',500,'usd','once','',30,2,'stripe','verified',?,?,'mp_fixture','test',?,?)`, created, created, rev, ctxHash); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO central_payment_receipts VALUES('stripe','receipt_fixture','order_fixture',500,'usd',0,'verified',?,?)`, created, ctxHash); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO central_payment_facts VALUES('fact_fixture','buyer_fixture','order_fixture','gateway','stripe','receipt_fixture',500,'usd',0,30,2,?,?)`, created, ctxHash); err != nil {
				t.Fatal(err)
			}
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			status, lic, err := orders.ProjectVerifiedPayment(tx, "fact_fixture")
			if tc.accept {
				if err != nil || status != "accepted" || lic == nil || lic.EntitlementEnd != created+30*86400 {
					t.Fatalf("valid projection rejected: status=%q lic=%v err=%v", status, lic, err)
				}
			} else if err == nil {
				t.Fatal("nonverified buyer received projection")
			}
		})
	}
}
