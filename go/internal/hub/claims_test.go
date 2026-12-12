package hub

// Round-7 claims tests: OrderInstanceClaims.claim against a
// synthetic canonical store — first claim installs the binding,
// a repeat claim returns it, capacity and license gates refuse
// with Python's messages.

import (
	"database/sql"
	"strings"
	"testing"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"

	_ "modernc.org/sqlite"
)

type stubAccounts struct {
	db  *sql.DB
	now int64
}

func (s stubAccounts) DB() *sql.DB { return s.db }
func (s stubAccounts) Now() int64  { return s.now }
func (s stubAccounts) CipherEncrypt(plain []byte) (string, error) {
	return "", nil
}
func (s stubAccounts) CipherDecrypt(sealed string) ([]byte, error) { return nil, nil }

type stubService struct {
	owner string
	store *identity.Store
}

func (s stubService) Owner(handle, origin, csrf string) (string, error) { return s.owner, nil }
func (s stubService) Gate() error                                       { return nil }
func (s stubService) Preview(handle, origin, csrf, requestID string) (*licensing.PreviewResult, error) {
	return nil, nil
}
func (s stubService) Snapshot(c *identity.Conn, instanceID string, now int64, requireActive bool) (*licensing.AuthoritySnapshot, error) {
	return nil, nil
}
func (s stubService) Proof(rawProof, path string, access *string, peer string) (*identity.Proof, error) {
	return nil, nil
}
func (s stubService) Store() *identity.Store { return s.store }

func TestClaimsFlow(t *testing.T) {
	const now = int64(2_000_000_000)
	path := t.TempDir() + "/claims.db"
	factory := func() (*sql.DB, error) {
		return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)")
	}
	db, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE accounts(id TEXT PRIMARY KEY, role TEXT, verified INTEGER, disabled INTEGER)`,
		`INSERT INTO accounts VALUES('buyer-1','buyer',1,0)`,
		`INSERT INTO accounts VALUES('admin-1','admin',1,0)`,
		`CREATE TABLE central_order_licenses(order_id TEXT, owner_id TEXT, license_id TEXT,
		 product_ref TEXT, max_instances INTEGER, entitlement_end INTEGER, revision INTEGER, context_hash TEXT)`,
		`INSERT INTO central_order_licenses VALUES('order-1','buyer-1','license-1','openwises',1,?,2,?)`,
	}
	for _, stmt := range stmts {
		var args []any
		if strings.Contains(stmt, "central_order_licenses VALUES") {
			args = []any{now + 3600, strings.Repeat("a", 64)}
		}
		if _, err := db.Exec(stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	consent := true
	store, err := identity.NewStore(identity.StoreConfig{
		DB:          factory,
		Now:         func() int64 { return now },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) { return nil, nil },
		Audit:       func(c *identity.Conn, kind, device string, userID any) error { return nil },
		Origin:      "https://openwises.com", SiteID: "123e4567-e89b-42d3-a456-426614174001",
		RateKey: []byte("synthetic-rate-key-only-32-bytes!!"), RequireSiteConsent: &consent,
		Profile: identity.InstanceProfile,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSiteAllowed(true, "synthetic-admin"); err != nil {
		t.Fatal(err)
	}
	authority := &licensing.Authority{
		Open:          factory,
		AccountExists: func(ownerID string) bool { return ownerID == "buyer-1" || ownerID == "admin-1" },
	}
	if err := authority.Initialize(); err != nil {
		t.Fatal(err)
	}
	accounts := stubAccounts{db: db, now: now}
	claims, err := NewClaims(accounts, authority, stubService{owner: "buyer-1", store: store})
	if err != nil {
		t.Fatal(err)
	}

	snap, err := claims.Claim("handle", "https://openwises.com", "csrf", "order-1", "instance-1")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Binding.LicenseID != "license-1" || snap.Revision != 2 || snap.EntitlementEnd != now+3600 || snap.Status != "active" {
		t.Fatalf("snapshot = %+v", snap)
	}
	// Repeat claim returns the same binding without error.
	again, err := claims.Claim("handle", "https://openwises.com", "csrf", "order-1", "instance-1")
	if err != nil || again.Binding != snap.Binding {
		t.Fatalf("repeat claim: %+v %v", again, err)
	}
	// Capacity: max_instances=1 is now used by instance-1.
	_, err = claims.Claim("handle", "https://openwises.com", "csrf", "order-1", "instance-2")
	if err == nil || !strings.Contains(err.Error(), "Software instance capacity reached") {
		t.Fatalf("capacity error = %v", err)
	}
	// Unknown order: no delivered license row.
	_, err = claims.Claim("handle", "https://openwises.com", "csrf", "order-9", "instance-3")
	if err == nil || !strings.Contains(err.Error(), "Active delivered software license required") {
		t.Fatalf("license error = %v", err)
	}
	// A non-buyer owner is refused before the license gate.
	adminClaims, err := NewClaims(accounts, authority, stubService{owner: "admin-1", store: store})
	if err != nil {
		t.Fatal(err)
	}
	_, err = adminClaims.Claim("handle", "https://openwises.com", "csrf", "order-1", "instance-9")
	if err == nil || !strings.Contains(err.Error(), "Existing active customer required") {
		t.Fatalf("buyer error = %v", err)
	}
	// Bad identifier shapes are ValueError-class.
	_, err = claims.Claim("handle", "https://openwises.com", "csrf", "order 1", "instance-1")
	if err == nil || !strings.Contains(err.Error(), "Opaque order and instance identifiers required") {
		t.Fatalf("shape error = %v", err)
	}
}

func TestHandoffGuards(t *testing.T) {
	h := &Handoff{}
	if err := h.SaveApproved("not-a-uuid", map[string]any{"code": "c", "device_id": "d", "state": "s"}); err == nil {
		t.Fatal("SaveApproved accepted a non-UUID request id")
	}
	if _, err := h.Poll("not-a-uuid", "proof", "peer"); err == nil {
		t.Fatal("Poll accepted a non-UUID request id")
	}
	if err := h.SaveApproved("123e4567-e89b-42d3-a456-426614174000", map[string]any{"code": "c"}); err == nil {
		t.Fatal("SaveApproved accepted a partial result")
	}
}
