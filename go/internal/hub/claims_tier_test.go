package hub

// Tier licenses (licensing/tierslots.go): only live bindings use a
// slot, and a repeat claim never extends a tier binding.

import (
	"database/sql"
	"strings"
	"testing"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"

	_ "modernc.org/sqlite"
)

func TestClaimsTierSlots(t *testing.T) {
	now := int64(2_000_000_000)
	path := t.TempDir() + "/tier.db"
	factory := func() (*sql.DB, error) {
		return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)")
	}
	db, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`CREATE TABLE accounts(id TEXT PRIMARY KEY, role TEXT, verified INTEGER, disabled INTEGER)`,
		`INSERT INTO accounts VALUES('buyer-1','buyer',1,0)`,
		`CREATE TABLE central_order_licenses(order_id TEXT, owner_id TEXT, license_id TEXT,
		 product_ref TEXT, max_instances INTEGER, entitlement_end INTEGER, revision INTEGER, context_hash TEXT)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	order := licensing.TierOrderID("buyer-1")
	if _, err := db.Exec(`INSERT INTO central_order_licenses VALUES(?,'buyer-1','tier-lic',?,1,?,1,?)`,
		order, licensing.TierProductRef, now+licensing.TierTerm, licensing.TierContextHash("buyer-1")); err != nil {
		t.Fatal(err)
	}
	consent := true
	clock := func() int64 { return now }
	store, err := identity.NewStore(identity.StoreConfig{
		DB: factory, Now: clock,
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
	authority := &licensing.Authority{Open: factory, AccountExists: func(o string) bool { return o == "buyer-1" }}
	if err := authority.Initialize(); err != nil {
		t.Fatal(err)
	}
	accounts := &tierClockAccounts{stubAccounts{db: db, now: now}, &now}
	claims, err := NewClaims(accounts, authority, stubService{owner: "buyer-1", store: store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := claims.ClaimForOwner("buyer-1", order, "inst-1"); err != nil {
		t.Fatalf("first node on free: %v", err)
	}
	if _, err := claims.ClaimForOwner("buyer-1", order, "inst-2"); err == nil || !strings.Contains(err.Error(), "capacity reached") {
		t.Fatalf("second node on free: %v", err)
	}
	// Annual: 3 slots.
	db.Exec(`UPDATE central_order_licenses SET max_instances=3`)
	for _, iid := range []string{"inst-2", "inst-3"} {
		if _, err := claims.ClaimForOwner("buyer-1", order, iid); err != nil {
			t.Fatalf("%s on annual: %v", iid, err)
		}
	}
	if _, err := claims.ClaimForOwner("buyer-1", order, "inst-4"); err == nil {
		t.Fatal("4th node on annual accepted")
	}
	// Downgrade: no claim beyond the slot while 3 are live.
	db.Exec(`UPDATE central_order_licenses SET max_instances=1,entitlement_end=?,revision=2`, now+2*licensing.TierTerm)
	if _, err := claims.ClaimForOwner("buyer-1", order, "inst-4"); err == nil {
		t.Fatal("claim beyond the slots after downgrade")
	}
	// A repeat claim does not extend a tier binding.
	snap, err := claims.ClaimForOwner("buyer-1", order, "inst-3")
	if err != nil || snap.EntitlementEnd != now+licensing.TierTerm || snap.Revision != 1 {
		t.Fatalf("repeat claim extended: %+v %v", snap, err)
	}
	// Two ended (not renewed), one renewed elsewhere: one live -> full;
	// after it ends too, the slot is free again.
	db.Exec(`UPDATE license_authority_bindings SET entitlement_end=? WHERE instance_id IN ('inst-1','inst-2')`, now)
	if _, err := claims.ClaimForOwner("buyer-1", order, "inst-4"); err == nil {
		t.Fatal("claim while the slot is live")
	}
	db.Exec(`UPDATE license_authority_bindings SET entitlement_end=? WHERE instance_id='inst-3'`, now)
	if _, err := claims.ClaimForOwner("buyer-1", order, "inst-4"); err != nil {
		t.Fatalf("free slot after the bindings ended: %v", err)
	}
	// Tier licenses are claimed only with an install code: the manual
	// order-id claim is refused (owner 2026-11-11).
	if _, err := claims.Claim("handle", "https://openwises.com", "csrf", order, "inst-manual"); err == nil || !strings.Contains(err.Error(), "install code") {
		t.Fatalf("manual tier claim: %v", err)
	}
}

type tierClockAccounts struct {
	stubAccounts
	now *int64
}

func (a *tierClockAccounts) Now() int64 { return *a.now }
