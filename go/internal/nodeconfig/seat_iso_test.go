package nodeconfig

import (
	"database/sql"
	"strings"
	"testing"

	"openwises/platform/internal/identity"
)

func TestParseSeatIso(t *testing.T) {
	base := func(extra map[string]any) map[string]any {
		b := map[string]any{"schema_version": 1, "instance_id": "inst-a", "applied_rev": 0}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	req, err := Parse(base(map[string]any{"caps": []any{"seat_iso_ok", "update_check"}}))
	if err != nil || strings.Join(req.Caps, ",") != "seat_iso_ok,update_check" {
		t.Fatalf("ok cap: %+v %v", req, err)
	}
	req, err = Parse(base(map[string]any{"caps": []any{"seat_iso_degraded"}, "seat_iso_codes": []any{"read_node", "firewall_off", "some_future_code_2"}}))
	if err != nil || strings.Join(req.Caps, ",") != "seat_iso_degraded" || strings.Join(req.SeatIsoCodes, ",") != "read_node,firewall_off,some_future_code_2" {
		t.Fatalf("degraded: %+v %v", req, err)
	}
	// A malformed code list is dropped, never stops the report.
	for _, bad := range []any{"read_node", []any{"Read_Node"}, []any{"a", "a"}, []any{strings.Repeat("x", 41)}, []any{1}, make([]any, MaxSeatIsoCodes+1)} {
		req, err := Parse(base(map[string]any{"caps": []any{"seat_iso_degraded"}, "seat_iso_codes": bad}))
		if err != nil || req.SeatIsoCodes != nil || !hasCap(req.Caps, CapSeatIsoDegraded) {
			t.Fatalf("%v: %+v %v", bad, req, err)
		}
	}
}

// Both caps are stored with the others; the state row follows the
// reports: degraded keeps its episode start, ok resets it, a regression
// starts a new episode, neither cap removes the row.
func TestSeatIsoRecorded(t *testing.T) {
	path := t.TempDir() + "/si.db"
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
	exchange := func(at int64, caps []string, codes []string) map[string]any {
		t.Helper()
		var out map[string]any
		if err := store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = s.Exchange(c, &Request{InstanceID: "inst-si", Caps: caps, SeatIsoCodes: codes}, at)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	state := func() (result, codes string, since int64, found bool) {
		t.Helper()
		err := db.QueryRow(`SELECT result,codes,since FROM node_seat_iso WHERE instance_id='inst-si'`).Scan(&result, &codes, &since)
		if err == sql.ErrNoRows {
			return "", "", 0, false
		}
		if err != nil {
			t.Fatal(err)
		}
		return result, codes, since, true
	}
	accepts := func(out map[string]any) string {
		parts := []string{}
		l, _ := out["accepts"].([]any)
		for _, x := range l {
			parts = append(parts, x.(string))
		}
		return strings.Join(parts, ",")
	}
	out := exchange(testNow, []string{CapUpdateCheck, CapSeatIsoOK}, nil)
	var caps string
	if err := db.QueryRow(`SELECT caps FROM node_caps WHERE instance_id='inst-si'`).Scan(&caps); err != nil || caps != "update_check,seat_iso_ok" {
		t.Fatalf("caps stored %q %v", caps, err)
	}
	if r, c, since, ok := state(); !ok || r != "ok" || c != "" || since != 0 || accepts(out) != CapSeatIsoOK {
		t.Fatalf("ok: %q %q %d %v accepts %q", r, c, since, ok, accepts(out))
	}
	out = exchange(testNow+600, []string{CapSeatIsoDegraded}, []string{"read_node", "firewall_off"})
	if r, c, since, _ := state(); r != "degraded" || c != "read_node,firewall_off" || since != testNow+600 || accepts(out) != CapSeatIsoDegraded {
		t.Fatalf("degraded: %q %q %d accepts %q", r, c, since, accepts(out))
	}
	exchange(testNow+1200, []string{CapSeatIsoDegraded}, []string{"read_node"})
	if r, c, since, _ := state(); r != "degraded" || c != "read_node" || since != testNow+600 {
		t.Fatalf("same episode: %q %q %d", r, c, since)
	}
	exchange(testNow+1800, []string{CapSeatIsoOK}, nil)
	if r, _, since, _ := state(); r != "ok" || since != 0 {
		t.Fatalf("ok again: %q %d", r, since)
	}
	exchange(testNow+2400, []string{CapSeatIsoDegraded}, nil)
	if r, c, since, _ := state(); r != "degraded" || c != "" || since != testNow+2400 {
		t.Fatalf("regression: %q %q %d", r, c, since)
	}
	out = exchange(testNow+3000, []string{CapUpdateCheck}, nil)
	if _, _, _, ok := state(); ok || accepts(out) != "" {
		t.Fatalf("older node keeps a row (accepts %q)", accepts(out))
	}
}
