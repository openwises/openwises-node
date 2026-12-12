package nodeconfig

import (
	"database/sql"
	"testing"

	"openwises/platform/internal/identity"
)

func TestLimitsPctWireFollowsNodeVersion(t *testing.T) {
	path := t.TempDir() + "/lp.db"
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
 VALUES('np_00000000000000e1','inst-lp',0,'Pct Plan','Claude',1,1000,'USD','month',1,0,'',0,1,1),
       ('np_00000000000000e2','inst-lp',0,'Auto Plan','Claude',1,1000,'USD','month',1,1,'',0,1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO node_plan_pct(instance_id,ref,family,h5,week,updated) VALUES('inst-lp','np_00000000000000e1','claude',255,300,1)`); err != nil {
		t.Fatal(err)
	}
	plans := func() []any {
		t.Helper()
		var out map[string]any
		if err := store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = s.Exchange(c, &Request{InstanceID: "inst-lp", AppliedRev: 0}, testNow)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		return out["config"].(map[string]any)["plans"].([]any)
	}

	// Older node (1.0.32): must NOT carry limits_pct.
	if _, err := db.Exec(`INSERT INTO node_release(instance_id,version,updated) VALUES('inst-lp','1.0.32',1)`); err != nil {
		t.Fatal(err)
	}
	p0 := plans()[0].(map[string]any)
	if p0["limits_pct"] != nil {
		t.Fatalf("1.0.32 node received limits_pct: %v", p0)
	}

	// Node on LimitsPctNodeVersion (1.0.33): receives limits_pct for plans that have it, omits for plans that do not.
	if _, err := db.Exec(`UPDATE node_release SET version=? WHERE instance_id='inst-lp'`, LimitsPctNodeVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE node_config SET rev=rev+1 WHERE instance_id='inst-lp'`); err != nil {
		t.Fatal(err)
	}
	ps := plans()
	p0 = ps[0].(map[string]any)
	p1 := ps[1].(map[string]any)
	lp, ok := p0["limits_pct"].(map[string]map[string]float64)
	if !ok || lp["claude"]["h5"] != 25.5 || lp["claude"]["week"] != 30 {
		t.Fatalf("new node limits_pct: %#v", p0["limits_pct"])
	}
	if p1["limits_pct"] != nil {
		t.Fatalf("plan without pct should omit limits_pct: %#v", p1["limits_pct"])
	}
}
