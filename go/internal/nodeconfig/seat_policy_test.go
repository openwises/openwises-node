package nodeconfig

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"openwises/platform/internal/identity"
)

func TestSeatPolicyOnlyForCapableListedNode(t *testing.T) {
	path := t.TempDir() + "/sp.db"
	factory := func() (*sql.DB, error) { return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)") }
	db, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	table := BuiltinRates()
	s := &Service{DB: db, Now: func() int64 { return testNow }, Origin: "https://openwises.com", Official: func() *RateTable { return table }}
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(db); err != nil {
		t.Fatal(err)
	}
	store, err := identity.NewStore(identity.StoreConfig{DB: factory, Now: func() int64 { return testNow },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) { return nil, nil },
		Audit:       func(c *identity.Conn, kind, device string, userID any) error { return nil },
		Origin:      "https://openwises.com", SiteID: "a2fdd6c4-455f-4bb4-8c50-e4e6cee2adc5", RateKey: []byte("synthetic-rate-key-only-32-bytes!!"), Profile: identity.InstanceProfile})
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(inst string, applied int64, caps []string) (int64, map[string]any, map[string]any) {
		t.Helper()
		var out map[string]any
		if err := store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = s.Exchange(c, &Request{InstanceID: inst, AppliedRev: applied, Caps: caps}, testNow)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		cfg, _ := out["config"].(map[string]any)
		return out["rev"].(int64), cfg, out
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS auth_audit(actor TEXT,action TEXT,at INTEGER)`); err != nil {
		t.Fatal(err)
	}
	hanoi := HanoiInstance
	// Old agent (no caps): no key, reply stays exactly {config, rev}.
	rev, cfg, out := exchange(hanoi, 0, nil)
	if _, has := cfg["seat_policy"]; has || len(out) != 2 {
		t.Fatalf("old node: %v", out)
	}
	// 1.0.15 agent on Hanoi (seeded by Migrate): key present, rev bumped, no extra reply keys.
	rev2, cfg, out := exchange(hanoi, rev, []string{CapSeatPolicy})
	sp, _ := cfg["seat_policy"].(map[string]any)
	if rev2 == rev || sp == nil || sp["upstream_week_stop_pct"] != int64(95) || sp["no_h5_limit"] != true || len(sp) != 2 || len(out) != 2 {
		t.Fatalf("capable Hanoi: rev %d->%d %v", rev, rev2, out)
	}
	// Any other node, even capable: no key until an admin sets one.
	if _, cfg, _ := exchange("inst-other", 0, []string{CapSeatPolicy}); cfg == nil {
		t.Fatal("other node got no config")
	} else if _, has := cfg["seat_policy"]; has {
		t.Fatal("node without policy got seat_policy")
	}
	ctx := context.Background()
	if err := s.SetNodePolicy(ctx, "inst-other", NodePolicy{WeekStopPct: 49, Note: "x"}, "admin-plane:a"); err != ErrPolicy {
		t.Fatalf("49%%: %v", err)
	}
	if err := s.SetNodePolicy(ctx, "inst-other", NodePolicy{WeekStopPct: 80}, "admin-plane:a"); err != ErrOverrideNote {
		t.Fatalf("no note: %v", err)
	}
	if err := s.SetNodePolicy(ctx, "inst-other", NodePolicy{WeekStopPct: 80, Note: "bigger buffer"}, "admin-plane:a"); err != nil {
		t.Fatal(err)
	}
	if _, cfg, _ := exchange("inst-other", 0, []string{CapSeatPolicy}); fmt.Sprint(cfg["seat_policy"]) != "map[upstream_week_stop_pct:80]" {
		t.Fatalf("admin policy: %v", cfg["seat_policy"])
	}
	// Not capable: never.
	if _, cfg, _ := exchange("inst-other", 0, []string{CapUpdateCheck}); cfg["seat_policy"] != nil {
		t.Fatal("seat_policy to a node without the cap")
	}
	// Back to defaults: key gone; a restart (Migrate again) keeps Hanoi's admin choice.
	if err := s.SetNodePolicy(ctx, hanoi, NodePolicy{Note: "defaults"}, "admin-plane:a"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(db); err != nil {
		t.Fatal(err)
	}
	if _, cfg, _ := exchange(hanoi, 0, []string{CapSeatPolicy}); cfg["seat_policy"] != nil {
		t.Fatalf("defaults still sent: %v", cfg["seat_policy"])
	}
	var audits int
	_ = db.QueryRow(`SELECT count(*) FROM auth_audit WHERE action LIKE 'node.policy:%'`).Scan(&audits)
	if audits != 2 {
		t.Fatalf("audits %d", audits)
	}
}
