package nodeconfig

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/nodeplace"
)

// The optional request key "latency" parses strictly; a malformed one is
// dropped without failing the request.
func TestParseLatencyKey(t *testing.T) {
	base := func(lat string) map[string]any {
		var v any
		if err := json.Unmarshal([]byte(lat), &v); err != nil {
			t.Fatal(err)
		}
		return map[string]any{"schema_version": 1, "instance_id": "inst-a", "applied_rev": 0, "caps": []any{CapLatencyProbe}, "latency": v}
	}
	req, err := Parse(base(`[{"probe":"c-de-1","median_ms":38,"samples":5}]`))
	if err != nil || len(req.Latency) != 1 || req.Latency[0] != (nodeplace.RTT{ProbeID: "c-de-1", MedianMs: 38, Samples: 5}) || !hasCap(req.Caps, CapLatencyProbe) {
		t.Fatalf("good: %+v %v", req, err)
	}
	for _, bad := range []string{`[{"probe":"c-de-1","median_ms":99999,"samples":5}]`, `[{"probe":"c-de-1","median_ms":3,"samples":500}]`, `{"c-de-1":3}`} {
		req, err := Parse(base(bad))
		if err != nil || req.Latency != nil {
			t.Fatalf("%s: %+v %v", bad, req, err)
		}
	}
}

// Cap gating: only a node that declares latency_probe gets the probe
// points and "accepts", and only its reports are stored. Older nodes
// (no cap) see exactly the reply they always saw.
func TestLatencyCapGating(t *testing.T) {
	path := t.TempDir() + "/lat.db"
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
	report := []nodeplace.RTT{{ProbeID: "c-de-1", MedianMs: 180, Samples: 5}, {ProbeID: "r-de-1", MedianMs: 182, Samples: 4}}
	exchange := func(at int64, caps []string, lat []nodeplace.RTT) map[string]any {
		t.Helper()
		var out map[string]any
		if err := store.WithConn(func(c *identity.Conn) error {
			var e error
			out, e = s.Exchange(c, &Request{InstanceID: "inst-lat", Caps: caps, Latency: lat}, at)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	stored := func() int {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM node_latency WHERE instance_id='inst-lat'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// No cap: report ignored, no new reply keys.
	out := exchange(testNow, []string{CapUpdateCheck}, report)
	if _, ok := out["latency_probes"]; ok || out["accepts"] != nil || stored() != 0 {
		t.Fatalf("no cap: %v stored %d", out, stored())
	}
	out = exchange(testNow, nil, report)
	if len(out) != 2 || stored() != 0 {
		t.Fatalf("older node reply keys: %v", out)
	}
	// Cap: probe points and accepts; the report is stored.
	out = exchange(testNow+60, []string{CapLatencyProbe}, report)
	acc, _ := out["accepts"].([]any)
	if len(acc) != 1 || acc[0] != CapLatencyProbe {
		t.Fatalf("accepts %v", out["accepts"])
	}
	probes, _ := out["latency_probes"].([]any)
	var ids []string
	for _, p := range probes {
		m := p.(map[string]any)
		if len(m) != 3 || m["host"] == "" || m["port"].(int) <= 0 {
			t.Fatalf("probe %v", m)
		}
		ids = append(ids, m["id"].(string))
	}
	if strings.Join(ids, ",") != "c-de-1,r-de-1" {
		t.Fatalf("probe ids %v", ids)
	}
	if stored() != 2 {
		t.Fatalf("stored %d", stored())
	}
	got := nodeplace.LatencyOf(t.Context(), db, "inst-lat", testNow+60)
	if len(got) != 2 || got[0].MedianMs != 180 || got[1].Samples != 4 {
		t.Fatalf("read back %+v", got)
	}
	// A newer report replaces the medians; the location is never touched.
	exchange(testNow+120, []string{CapLatencyProbe}, []nodeplace.RTT{{ProbeID: "c-de-1", MedianMs: 40, Samples: 5}})
	if got := nodeplace.LatencyOf(t.Context(), db, "inst-lat", testNow+120); got[0].MedianMs != 40 {
		t.Fatalf("not replaced %+v", got)
	}
	if nodeplace.Located(t.Context(), db, "inst-lat") {
		t.Fatal("a location was set from latency")
	}
}
