package nodeconfig

import (
	"database/sql"
	"testing"

	"openwises/platform/internal/identity"
)

func TestCapacityPinWire(t *testing.T) {
	path := t.TempDir() + "/pin.db"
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
 VALUES('np_00000000000000e1','inst-pin',0,'Pct Plan','Claude',1,1000,'USD','month',1,0,'',0,1,1),
       ('np_00000000000000e2','inst-pin',0,'Auto Plan','Claude',1,1000,'USD','month',1,1,'',0,1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO node_plan_pct(instance_id,ref,family,h5,week,updated) VALUES('inst-pin','np_00000000000000e1','claude',255,300,1)`); err != nil {
		t.Fatal(err)
	}
	plans := func() []any {
		t.Helper()
		var out map[string]any
		if err := store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = s.Exchange(c, &Request{InstanceID: "inst-pin", AppliedRev: 0}, testNow)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		return out["config"].(map[string]any)["plans"].([]any)
	}

	if _, err := db.Exec(`INSERT INTO node_release(instance_id,version,updated) VALUES('inst-pin',?,1)`, LimitsPctNodeVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO node_upstream_state(instance_id,ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated) VALUES('inst-pin','aaaaaaaaaaaa','claude','max_5x','ok',0,-1,-1,0,0,1)`); err != nil {
		t.Fatal(err)
	}
	// Without a pin the node gets limits_pct (it computes with its own table).
	if p := plans()[0].(map[string]any); p["limits_pct"] == nil {
		t.Fatalf("no pin: %v", p)
	}
	// Pinned USD 1300/week: dollars from the pin, no limits_pct for claude.
	if _, err := db.Exec(`INSERT INTO node_capacity_pin(instance_id,family,h5,week,actor,at) VALUES('inst-pin','claude',0,1300000000,'t',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE node_config SET rev=rev+1 WHERE instance_id='inst-pin'`); err != nil {
		t.Fatal(err)
	}
	p := plans()[0].(map[string]any)
	if lp, _ := p["limits_pct"].(map[string]map[string]float64); len(lp) != 0 {
		t.Fatalf("pinned still sends limits_pct: %v", p)
	}
	lim := p["limits"].(map[string]any)["claude"].(map[string]any)
	if lim["week"] != Dollars(390000000) || lim["h5"] == nil {
		t.Fatalf("pinned limits %v", lim)
	}
	if c := s.FamilyCapacity("inst-pin")["claude"]; c.Week != 1300000000 {
		t.Fatalf("capacity %+v", c)
	}
}
