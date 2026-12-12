package nodeconfig

// Assign-only plans (2026-12-06): price 0 only while not on sale; 上架
// needs a price; the wire carries price 0 + assign_only only to nodes on
// AssignOnlyNodeVersion or newer, older nodes get 0.01 (they refuse 0).

import (
	"database/sql"
	"testing"

	"openwises/platform/internal/identity"
)

func TestAssignOnlyPlans(t *testing.T) {
	s := testService(t)
	if err := s.SavePlan("owner", "inst-a", Plan{Name: "手动份额", AICategory: "Claude", Seats: 1, PriceMinor: 0, Currency: "USD", Period: "month"}); err != nil {
		t.Fatalf("assign-only save: %v", err)
	}
	st, _ := s.Load("owner", "inst-a")
	var ref string
	for _, p := range st.Plans {
		if p.Name == "手动份额" {
			ref = p.Ref
			if !p.AssignOnly() {
				t.Fatal("not assign-only")
			}
		}
	}
	if err := s.SetEnabled("owner", "inst-a", ref, true); err != ErrPriceForSale {
		t.Fatalf("on sale without a price: %v", err)
	}
	if err := s.SavePlan("owner", "inst-a", Plan{Name: "on sale free", Seats: 1, PriceMinor: 0, Currency: "USD", Period: "month", Enabled: true}); err != ErrPrice {
		t.Fatalf("listed plan with price 0: %v", err)
	}
}

func TestAssignOnlyWireFollowsNodeVersion(t *testing.T) {
	path := t.TempDir() + "/ao.db"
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
	if _, err := db.Exec(`INSERT INTO node_plans(ref,instance_id,plan_id,name,ai_category,seats,price_minor,currency,period,enabled,position,limits,max_seats_total,created,updated)
 VALUES('np_00000000000000c1','inst-ao',0,'手动份额','Codex',1,0,'USD','month',0,0,'',0,1,1)`); err != nil {
		t.Fatal(err)
	}
	plan := func(applied int64) map[string]any {
		t.Helper()
		var out map[string]any
		if err := store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = s.Exchange(c, &Request{InstanceID: "inst-ao", AppliedRev: applied}, testNow)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		cfg, _ := out["config"].(map[string]any)
		if cfg == nil {
			t.Fatal("no config")
		}
		return cfg["plans"].([]any)[0].(map[string]any)
	}
	p := plan(0)
	if p["price_minor"] != int64(1) || p["assign_only"] != nil || p["enabled"] != false {
		t.Fatalf("old node wire: %v", p)
	}
	if _, err := db.Exec(`INSERT INTO node_release(instance_id,version,updated) VALUES('inst-ao',?,1)`, AssignOnlyNodeVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE node_config SET rev=rev+1 WHERE instance_id='inst-ao'`); err != nil {
		t.Fatal(err)
	}
	p = plan(0)
	if p["price_minor"] != int64(0) || p["assign_only"] != true {
		t.Fatalf("new node wire: %v", p)
	}
}
