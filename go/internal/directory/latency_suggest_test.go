package directory

import (
	"context"
	"math"
	"testing"

	"openwises/platform/internal/nodeplace"
)

func TestTimezoneCandidates(t *testing.T) {
	has := func(cs []nodeplace.City, id string) bool {
		for _, c := range cs {
			if c.ID == id {
				return true
			}
		}
		return false
	}
	if cs, amb := TimezoneCandidates("Asia/Hong_Kong"); amb || len(cs) != 1 || cs[0].ID != "hk-hong-kong" {
		t.Fatalf("Hong Kong: %v %v", cs, amb)
	}
	if cs, amb := TimezoneCandidates("Asia/Bangkok"); !amb || !has(cs, "vn-hanoi") || !has(cs, "th-bangkok") || has(cs, "sg-singapore") {
		t.Fatalf("shared Bangkok zone: %d %v", len(cs), amb)
	}
	if cs, amb := TimezoneCandidates("Asia/Shanghai"); !amb || !has(cs, "cn-beijing") || has(cs, "hk-hong-kong") {
		t.Fatalf("one zone, many cities: %d %v", len(cs), amb)
	}
	for _, tz := range []string{"", "Mars/Olympus", "not a zone"} {
		if cs, amb := TimezoneCandidates(tz); !amb || len(cs) != len(nodeplace.Cities()) {
			t.Fatalf("%q: %d %v", tz, len(cs), amb)
		}
	}
}

// -18 rule 2: an ambiguous zone gets the latency suggestion, an
// unambiguous one keeps its time zone city, and nothing is ever saved.
func TestLatencySuggestionOnlyForAmbiguousZones(t *testing.T) {
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	uid, db := "owner-uid", fa.DB()
	km, _ := nodeplace.DistanceKm("de-frankfurt", "es-las-palmas")
	ms := int64(math.Round(nodeplace.ExpectedRTTms(km)))
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS instance_directory_links(instance_id TEXT PRIMARY KEY,site_id TEXT NOT NULL,owner_id TEXT NOT NULL,operation TEXT NOT NULL)`,
		nodeplace.LatencySchema,
		`INSERT INTO instance_directory_links VALUES('inst-ldn','site-ldn','owner-uid','op'),('inst-hk','site-hk','owner-uid','op'),('inst-sh','site-sh','owner-uid','op')`,
		`INSERT INTO node_locale_hints(instance_id,tz,locale,source,updated) VALUES('inst-ldn','Europe/London','en-GB','report',1),('inst-hk','Asia/Hong_Kong','zh-HK','report',1),('inst-sh','Asia/Shanghai','zh-CN','report',1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, iid := range []string{"inst-ldn", "inst-hk"} {
		for _, p := range []string{"c-de-1", "r-de-1"} {
			if _, err := db.Exec(`INSERT INTO node_latency VALUES(?,?,?,5,?)`, iid, p, ms, fa.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	for site, host := range map[string]string{"site-ldn": "ldn.example.com", "site-hk": "hk.example.com", "site-sh": "sh.example.com"} {
		if err := d.Deployed(site, uid, host, "XX"); err != nil {
			t.Fatal(err)
		}
	}
	if s, ok := LatencySuggestion(db, "inst-ldn", fa.Now()); !ok || s.CityID != "es-las-palmas" || s.Confidence != nodeplace.ConfidenceHigh {
		t.Fatalf("ambiguous zone: %+v %v", s, ok)
	}
	if s, ok := LatencySuggestion(db, "inst-hk", fa.Now()); ok {
		t.Fatalf("unambiguous zone overridden: %+v", s)
	}
	if _, ok := LatencySuggestion(db, "inst-sh", fa.Now()); ok {
		t.Fatal("no latency data, still a suggestion")
	}
	mine, err := d.MineLocated(uid)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]any{"site-ldn": {"es-las-palmas", true}, "site-hk": {"hk-hong-kong", false}, "site-sh": {"cn-shanghai", false}}
	for _, r := range mine {
		w := want[r.ID]
		if r.CityID != w[0] || r.LocationLatency != w[1] || !r.LocationAuto || r.Country != "ZZ" {
			t.Errorf("%s: %+v", r.ID, r)
		}
	}
	// Never auto-set: no stored city, the public rows stay 未设位置.
	ctx := context.Background()
	for _, iid := range []string{"inst-ldn", "inst-hk", "inst-sh"} {
		if nodeplace.Located(ctx, db, iid) {
			t.Fatalf("%s located by a suggestion", iid)
		}
	}
	rows, err := d.Public()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.CityID != "" || r.LocationAuto || r.LocationLatency {
			t.Fatalf("suggestion on a public row: %+v", r)
		}
	}
	// Once the owner picks a city, no suggestion at all.
	if err := d.PreferenceCity(uid, "site-ldn", true, "gb-london"); err != nil {
		t.Fatal(err)
	}
	mine, _ = d.MineLocated(uid)
	for _, r := range mine {
		if r.ID == "site-ldn" && (r.CityID != "gb-london" || r.LocationAuto || r.LocationLatency) {
			t.Fatalf("owner city: %+v", r)
		}
	}
}
