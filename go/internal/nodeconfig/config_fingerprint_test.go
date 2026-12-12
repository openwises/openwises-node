package nodeconfig

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"openwises/platform/internal/identity"
)

func TestExchangeBumpsRevOnceWhenConfigChanges(t *testing.T) {
	path := t.TempDir() + "/fp.db"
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
	if err := Migrate(db); err != nil {
		t.Fatal("migration not idempotent:", err)
	}
	store, err := identity.NewStore(identity.StoreConfig{DB: factory, Now: func() int64 { return testNow },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) { return nil, nil },
		Audit:       func(c *identity.Conn, kind, device string, userID any) error { return nil },
		Origin:      "https://openwises.com", SiteID: "a2fdd6c4-455f-4bb4-8c50-e4e6cee2adc5", RateKey: []byte("synthetic-rate-key-only-32-bytes!!"), Profile: identity.InstanceProfile})
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(applied int64) (int64, map[string]any) {
		t.Helper()
		var out map[string]any
		if err := store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = s.Exchange(c, &Request{InstanceID: "inst-fp", AppliedRev: applied}, testNow)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		cfg, _ := out["config"].(map[string]any)
		return out["rev"].(int64), cfg
	}
	expect := func(applied, rev int64, wantConfig bool) map[string]any {
		t.Helper()
		got, cfg := exchange(applied)
		if got != rev || (cfg != nil) != wantConfig {
			t.Fatalf("applied %d: rev %d config %v, want rev %d config %v", applied, got, cfg != nil, rev, wantConfig)
		}
		return cfg
	}
	expect(0, 1, true)
	expect(1, 1, false)
	expect(1, 1, false)
	// an official price change (a new model) reaches the node once
	added := table.Models[0]
	added.Name = "gpt-6.2"
	table = &RateTable{Models: append(append([]OfficialModel{}, table.Models...), added)}
	cfg := expect(1, 2, true)
	raw, _ := json.Marshal(cfg["prices"])
	if !strings.Contains(string(raw), "gpt-6.2") {
		t.Fatal("new official model missing from the delivered prices")
	}
	expect(2, 2, false)
	expect(2, 2, false)
	// first exchange after the migration (empty fingerprint) on a current node: one bump
	if _, err := db.Exec(`UPDATE node_config SET sent_fp='' WHERE instance_id='inst-fp'`); err != nil {
		t.Fatal(err)
	}
	expect(2, 3, true)
	expect(3, 3, false)
	// an owner save bumps rev itself: no second bump for the same change
	if _, err := db.Exec(`UPDATE node_config SET rev=rev+1 WHERE instance_id='inst-fp'`); err != nil {
		t.Fatal(err)
	}
	expect(3, 4, true)
	expect(4, 4, false)
}
