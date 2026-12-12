package hub

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

// --- fakes ---

type fakeAccounts struct {
	db  *sql.DB
	now int64
}

func (f *fakeAccounts) DB() *sql.DB { return f.db }
func (f *fakeAccounts) Now() int64  { return f.now }
func (f *fakeAccounts) CipherEncrypt(plain []byte) (string, error) {
	return base64.StdEncoding.EncodeToString(plain), nil
}
func (f *fakeAccounts) CipherDecrypt(sealed string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(sealed)
}

type fakeService struct {
	store    *identity.Store
	snapshot *licensing.AuthoritySnapshot
	owner    string
}

func (f *fakeService) Owner(handle, origin, csrf string) (string, error) { return f.owner, nil }
func (f *fakeService) Gate() error                                       { return nil }
func (f *fakeService) Preview(handle, origin, csrf, requestID string) (*licensing.PreviewResult, error) {
	return nil, nil
}
func (f *fakeService) Snapshot(c *identity.Conn, instanceID string, now int64, requireActive bool) (*licensing.AuthoritySnapshot, error) {
	if f.snapshot != nil && f.snapshot.Binding.InstanceID != instanceID {
		// Multi-job scheduler fixtures explicitly seed registrations. Only
		// those rows with the fixture's exact owner/order/license may share
		// its active authority; unknown or mismatched instances stay denied.
		row, err := registrationRow(c, f.store, instanceID)
		if err != nil {
			return nil, err
		}
		b := f.snapshot.Binding
		if row != nil && row.Str("owner_id") == b.OwnerID && row.Str("order_id") == b.OrderID && row.Str("license_id") == b.LicenseID {
			copy := *f.snapshot
			copy.Binding.InstanceID = instanceID
			return &copy, nil
		}
	}
	return f.snapshot, nil
}
func (f *fakeService) Proof(rawProof, path string, access *string, peer string) (*identity.Proof, error) {
	return &identity.Proof{Thumbprint: "jkt-1"}, nil
}
func (f *fakeService) Store() *identity.Store { return f.store }

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, _ := openTestDBPath(t)
	return db
}

func openTestDBPath(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "test.db")
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, dsn
}

// testSiteID is a canonical UUID: identity.NewStore rejects anything
// else with site_not_configured.
const testSiteID = "a2fdd6c4-455f-4bb4-8c50-e4e6cee2adc5"

func newTestStore(t *testing.T, dsn string, now int64) *identity.Store {
	t.Helper()
	consent := true
	// The store factory mints a fresh handle per operation: the
	// identity Conn closes its handle when a transaction settles, so
	// returning one shared handle would break the second operation.
	factory := func() (*sql.DB, error) { return sql.Open("sqlite", dsn) }
	store, err := identity.NewStore(identity.StoreConfig{
		DB:  factory,
		Now: func() int64 { return now },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) {
			return &identity.Account{Subject: uid.(string), Status: "active", PasswordStamp: "stamp"}, nil
		},
		Audit: func(c *identity.Conn, event, deviceID string, userID any) error {
			_, err := c.Exec(`INSERT INTO auth_audit VALUES(?,?,?)`, userID, "instance."+event, now)
			return err
		},
		RateKey:            []byte("0123456789abcdef0123456789abcdef"),
		Origin:             "https://openwises.com",
		SiteID:             testSiteID,
		RequireSiteConsent: &consent,
		Profile:            identity.InstanceProfile,
	})
	if err != nil {
		t.Fatal(err)
	}
	setup, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close()
	if _, err := setup.Exec(`CREATE TABLE IF NOT EXISTS auth_audit(owner TEXT, kind TEXT, at INTEGER)`); err != nil {
		t.Fatal(err)
	}
	return store
}

func execAll(t *testing.T, db *sql.DB, stmts ...string) {
	t.Helper()
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// --- canonical JSON / context hash vectors ---

func TestCanonicalJSONVectors(t *testing.T) {
	if got := canonicalJSON([]any{"website-instance-identity-v1", "u1", "pw"}); got != `["website-instance-identity-v1","u1","pw"]` {
		t.Errorf("framing = %s", got)
	}
	if got := canonicalJSON([]string{"8.8.8.8", "1.1.1.1"}); got != `["8.8.8.8","1.1.1.1"]` {
		t.Errorf("addresses = %s", got)
	}
	offer := strings.Repeat("a", 64)
	want := sha256.Sum256([]byte(`{"environment":"live","offer_revision":"` + offer + `","provider":"stripe","provider_account":"acct_1"}`))
	got, err := OrderContextHash("stripe", "acct_1", "live", offer)
	if err != nil || got != hex.EncodeToString(want[:]) {
		t.Errorf("context hash = %s %v", got, err)
	}
	if _, err := OrderContextHash("bogus", "acct_1", "live", offer); err == nil {
		t.Error("bogus provider accepted")
	}
}

// --- OrderLicenses projection flow ---

func TestOrderLicensesFlow(t *testing.T) {
	db := openTestDB(t)
	now := int64(1700000000)
	fa := &fakeAccounts{db: db, now: now}
	execAll(t, db,
		`CREATE TABLE accounts(id TEXT PRIMARY KEY, verified INTEGER, disabled INTEGER, role TEXT)`,
		`CREATE TABLE central_payment_orders(id TEXT PRIMARY KEY, provider TEXT, provider_account TEXT,
		   environment TEXT, offer_revision TEXT, context_hash TEXT, state TEXT, kind TEXT,
		   owner_id TEXT, product_ref TEXT, amount INTEGER, currency TEXT, days INTEGER, max_instances INTEGER)`,
		`CREATE TABLE central_payment_facts(id TEXT PRIMARY KEY, owner_id TEXT, order_id TEXT, product_ref TEXT,
		   receipt_provider TEXT, receipt_id TEXT, amount INTEGER, currency TEXT, period_end INTEGER,
		   days INTEGER, max_instances INTEGER, created INTEGER, context_hash TEXT)`,
		`CREATE TABLE central_payment_receipts(provider TEXT, receipt_id TEXT, context_hash TEXT,
		   state TEXT, order_id TEXT, amount INTEGER, currency TEXT, period_end INTEGER)`,
		`INSERT INTO accounts VALUES('buyer-1', 1, 0, 'buyer')`,
	)
	orders := NewOrderLicenses(fa)
	if err := orders.Initialize(); err != nil {
		t.Fatal(err)
	}
	offer := strings.Repeat("b", 64)
	ctxHash, err := OrderContextHash("stripe", "acct_1", "live", offer)
	if err != nil {
		t.Fatal(err)
	}
	created := now - 1000
	execAll(t, db,
		`INSERT INTO central_payment_orders VALUES('order-1','stripe','acct_1','live','`+offer+`','`+ctxHash+`','verified','once','buyer-1','prod-1',500,'usd',30,2)`,
		`INSERT INTO central_payment_facts VALUES('fact-1','buyer-1','order-1','prod-1','stripe','rcpt-1',500,'usd',0,30,2,`+itoa(created)+`,'`+ctxHash+`')`,
		`INSERT INTO central_payment_receipts VALUES('stripe','rcpt-1','`+ctxHash+`','verified','order-1',500,'usd',0)`,
	)
	project := func(factID string) (string, *LicenseRow, error) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		status, lic, err := orders.ProjectVerifiedPayment(tx, factID)
		if err != nil {
			_ = tx.Rollback()
			return status, lic, err
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return status, lic, nil
	}
	status, lic, err := project("fact-1")
	if err != nil || status != "accepted" || lic == nil {
		t.Fatalf("project = %s %+v %v", status, lic, err)
	}
	if lic.EntitlementEnd != created+30*86400 || lic.Revision != 1 || lic.MaxInstances != 2 {
		t.Errorf("license = %+v", lic)
	}
	status, lic2, err := project("fact-1")
	if err != nil || status != "duplicate" || lic2.LicenseID != lic.LicenseID {
		t.Errorf("duplicate = %s %+v %v", status, lic2, err)
	}
	if _, _, err := project("missing"); err == nil {
		t.Error("missing fact accepted")
	}
	// One-time order cannot be delivered twice via a second fact.
	execAll(t, db,
		`INSERT INTO central_payment_facts VALUES('fact-2','buyer-1','order-1','prod-1','stripe','rcpt-2',500,'usd',0,30,2,`+itoa(created)+`,'`+ctxHash+`')`,
		`INSERT INTO central_payment_receipts VALUES('stripe','rcpt-2','`+ctxHash+`','verified','order-1',500,'usd',0)`,
	)
	if _, _, err := project("fact-2"); err == nil || !strings.Contains(err.Error(), "already delivered") {
		t.Errorf("second once delivery = %v", err)
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }
