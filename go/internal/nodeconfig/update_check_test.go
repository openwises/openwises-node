package nodeconfig

import (
	"database/sql"
	"testing"

	"openwises/platform/internal/identity"
)

func TestParseCaps(t *testing.T) {
	for _, c := range []struct {
		body map[string]any
		caps []string
		ok   bool
	}{
		{map[string]any{"schema_version": 1, "instance_id": "inst-a", "applied_rev": 0}, nil, true},
		{map[string]any{"schema_version": 1, "instance_id": "inst-a", "applied_rev": 0, "caps": []any{"update_check"}}, []string{"update_check"}, true},
		{map[string]any{"schema_version": 1, "instance_id": "inst-a", "applied_rev": 0, "caps": []any{"later_thing", "update_check", "update_check"}}, []string{"update_check"}, true},
		{map[string]any{"schema_version": 1, "instance_id": "inst-a", "applied_rev": 0, "caps": "update_check"}, nil, true}, // malformed: dropped
		{map[string]any{"schema_version": 1, "instance_id": "inst-a", "applied_rev": 0, "capz": []any{}}, nil, false},
	} {
		req, err := Parse(c.body)
		if (err == nil) != c.ok {
			t.Fatalf("%v: err %v", c.body, err)
		}
		if err == nil && len(req.Caps) != len(c.caps) {
			t.Fatalf("%v: caps %v want %v", c.body, req.Caps, c.caps)
		}
	}
}

// The update_check key reaches only nodes that declared the capability,
// as an integer, and only while a request exists; asking again bumps the
// config revision so the node gets the document without an owner save.
func TestUpdateCheckOnlyForCapableNodes(t *testing.T) {
	path := t.TempDir() + "/uc.db"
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
	exchange := func(applied int64, caps []string) (int64, map[string]any) {
		t.Helper()
		var out map[string]any
		if err := store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = s.Exchange(c, &Request{InstanceID: "inst-uc", AppliedRev: applied, Caps: caps}, testNow)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		cfg, _ := out["config"].(map[string]any)
		return out["rev"].(int64), cfg
	}
	rev, cfg := exchange(0, []string{CapUpdateCheck})
	if _, has := cfg["update_check"]; has || cfg == nil {
		t.Fatalf("no request yet: %v", cfg)
	}
	if st := UpdateCheckOf(db, "inst-uc"); !st.Supported || st.RequestedAt != 0 {
		t.Fatalf("caps not recorded: %+v", st)
	}
	if _, err := db.Exec(`INSERT INTO node_update_checks(instance_id,requested_at,actor) VALUES('inst-uc',1700000123,'a')`); err != nil {
		t.Fatal(err)
	}
	// An old node (no caps) never sees the key.
	if _, cfg := exchange(0, nil); cfg == nil {
		t.Fatal("old node got no config")
	} else if _, has := cfg["update_check"]; has {
		t.Fatal("old node got update_check")
	}
	rev2, cfg := exchange(rev, []string{CapUpdateCheck})
	uc, _ := cfg["update_check"].(map[string]any)
	if rev2 == rev || uc == nil || uc["at"] != int64(1700000123) {
		t.Fatalf("capable node after a request: rev %d->%d %v", rev, rev2, cfg)
	}
}
