package nodeplace

import (
	"context"
	"database/sql"
	"testing"

	_ "modernc.org/sqlite"
)

func TestLabelFormat(t *testing.T) {
	hanoi, ok := Lookup("vn-hanoi")
	if !ok {
		t.Fatal("vn-hanoi missing")
	}
	p := PlaceOfCity(hanoi)
	for lang, want := range map[string]string{"zh": "VN 河内 #3", "en": "VN Hanoi #3", "de": "VN Hanoi #3", "vi": "VN Hanoi #3"} {
		if got := Label(lang, p, 3); got != want {
			t.Errorf("Label(%s) = %q, want %q", lang, got, want)
		}
	}
	if got := Label("zh", p, 0); got != "VN 河内" {
		t.Errorf("no number = %q", got)
	}
	none := Place{}
	if got := Label("zh", none, 7); got != "未设位置 #7" {
		t.Errorf("zh none = %q", got)
	}
	if got := Label("en", none, 7); got != "No location #7" {
		t.Errorf("en none = %q", got)
	}
	if got := Label("de", none, 7); got == "No location #7" || got == "" {
		t.Errorf("de none = %q, want the catalog translation", got)
	}
	if none.Set() || FromListing("ZZ", "", "").Set() {
		t.Error("an empty place is not set")
	}
}

func TestLookupIsStrict(t *testing.T) {
	for _, bad := range []string{"", "Hanoi", "河内", "VN-HANOI", "vn-hanoi ", "vn-atlantis", "vn hanoi", "<x>", "vn-hanoi;drop"} {
		if _, ok := Lookup(bad); ok {
			t.Errorf("Lookup(%q) accepted", bad)
		}
	}
	seen := map[string]bool{}
	for _, c := range Cities() {
		if seen[c.ID] || !idRe.MatchString(c.ID) || c.Zh == "" || c.En == "" || len(c.Country) != 2 || c.Continent == "" {
			t.Errorf("bad row %+v", c)
		}
		seen[c.ID] = true
	}
}

func TestMatchExistingListings(t *testing.T) {
	for _, tc := range []struct{ cc, city, en, want string }{
		{"VN", "河内", "Hanoi", "vn-hanoi"}, {"vn", "", "Hà Nội", "vn-hanoi"}, {"VN", "河内市", "", "vn-hanoi"},
		{"VN", "", "Saigon", "vn-ho-chi-minh-city"}, {"US", "", "San Jose", "us-san-jose"}, {"CR", "", "San José", "cr-san-jose"},
	} {
		c, ok := Match(tc.cc, tc.city, tc.en)
		if !ok || c.ID != tc.want {
			t.Errorf("Match(%q,%q,%q) = %v %v, want %s", tc.cc, tc.city, tc.en, c.ID, ok, tc.want)
		}
	}
	// No guessing: another country, an unknown town, a country only.
	for _, tc := range [][3]string{{"TH", "河内", "Hanoi"}, {"VN", "某村", "Some Village"}, {"VN", "", ""}} {
		if c, ok := Match(tc[0], tc[1], tc[2]); ok {
			t.Errorf("Match(%v) = %s", tc, c.ID)
		}
	}
	if p := FromListing("VN", "某村", "Some Village"); p.CityID != "" || !p.Legacy || !p.Set() {
		t.Errorf("legacy = %+v", p)
	}
}

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, s := range append(Schema,
		`CREATE TABLE partner_sites(id TEXT PRIMARY KEY,domain TEXT,country TEXT,city TEXT,city_en TEXT,enabled INTEGER DEFAULT 1,updated INTEGER)`,
		`CREATE TABLE instance_directory_links(instance_id TEXT PRIMARY KEY,site_id TEXT)`,
		`CREATE TABLE instance_connector_delivery(instance_id TEXT PRIMARY KEY,hostname TEXT)`) {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestSetAndClearCity(t *testing.T) {
	db, ctx := openDB(t), context.Background()
	db.Exec(`INSERT INTO partner_sites(id,domain,country,city,city_en) VALUES('s1','a.example','ZZ','','')`)
	db.Exec(`INSERT INTO instance_directory_links VALUES('i1','s1')`)
	if Located(ctx, db, "i1") || PlaceOf(ctx, db, "i1").Set() {
		t.Fatal("unlocated node located")
	}
	if _, err := SetCity(ctx, db, "i1", "Hanoi", "admin", 1); err != ErrUnknownCity {
		t.Fatalf("free text accepted: %v", err)
	}
	if _, err := SetCity(ctx, db, "i1", "vn-hanoi", "admin", 2); err != nil {
		t.Fatal(err)
	}
	var cc, city, en string
	db.QueryRow(`SELECT country,city,city_en FROM partner_sites WHERE id='s1'`).Scan(&cc, &city, &en)
	if cc != "VN" || city != "河内" || en != "Hanoi" || !Located(ctx, db, "i1") {
		t.Fatalf("listing = %s %s %s", cc, city, en)
	}
	if err := ClearCity(ctx, db, "i1", 3); err != nil {
		t.Fatal(err)
	}
	db.QueryRow(`SELECT country,city,city_en FROM partner_sites WHERE id='s1'`).Scan(&cc, &city, &en)
	if cc != "ZZ" || city != "" || Located(ctx, db, "i1") {
		t.Fatalf("after clear = %s %s", cc, city)
	}
}

func TestTestFlag(t *testing.T) {
	db, ctx := openDB(t), context.Background()
	if ch, err := SetTest(ctx, db, "i1", true, "admin", "lab", 1); err != nil || !ch {
		t.Fatal(ch, err)
	}
	if ch, _ := SetTest(ctx, db, "i1", true, "admin", "lab", 2); ch {
		t.Error("second set changed")
	}
	if !IsTest(ctx, db, "i1") || !TestNodes(ctx, db)["i1"] || IsTest(ctx, db, "i2") {
		t.Error("flag not read")
	}
	if ch, _ := SetTest(ctx, db, "i1", false, "owner", "", 3); !ch || IsTest(ctx, db, "i1") {
		t.Error("clear failed")
	}
}

func TestHintFiresOnceAndChangesNothing(t *testing.T) {
	db, ctx := openDB(t), context.Background()
	db.Exec(`INSERT INTO partner_sites(id,domain,country,city,city_en) VALUES('s1','a.example','ZZ','','')`)
	db.Exec(`INSERT INTO instance_directory_links VALUES('i1','s1')`)
	if _, err := SetCity(ctx, db, "i1", "vn-hanoi", "owner", 1); err != nil {
		t.Fatal(err)
	}
	near := map[string][]LatencySample{"i1": {{VantageContinent: "NA", RTTms: 4}, {VantageContinent: "NA", RTTms: 6}, {VantageContinent: "NA", RTTms: 5}, {VantageContinent: "AS", RTTms: 1}}}
	for pass := 0; pass < 3; pass++ {
		n, err := HintPass(ctx, db, near, int64(10+pass))
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{true: 1, false: 0}[pass == 0]; n != want {
			t.Fatalf("pass %d raised %d", pass, n)
		}
	}
	h := Hints(ctx, db)["i1"]
	if h.CityID != "vn-hanoi" || h.Since != 10 || h.Detail != "near:NA:5" {
		t.Fatalf("hint = %+v", h)
	}
	if c, _ := CityOf(ctx, db, "i1"); c.ID != "vn-hanoi" {
		t.Fatal("the hint changed the location")
	}
	// Same continent, too few samples, or slow: nothing.
	for _, s := range [][]LatencySample{{{VantageContinent: "AS", RTTms: 1}, {VantageContinent: "AS", RTTms: 1}, {VantageContinent: "AS", RTTms: 1}}, {{VantageContinent: "NA", RTTms: 1}, {VantageContinent: "NA", RTTms: 1}}, {{VantageContinent: "EU", RTTms: 200}, {VantageContinent: "EU", RTTms: 210}, {VantageContinent: "EU", RTTms: 190}}} {
		if _, bad := Contradicts(cityFor("vn-hanoi"), s); bad {
			t.Errorf("Contradicts(%v)", s)
		}
	}
	if _, err := HintPass(ctx, db, map[string][]LatencySample{}, 20); err != nil || len(Hints(ctx, db)) != 0 {
		t.Fatal("hint not dropped when it no longer holds")
	}
	saved := LatencySource
	LatencySource = nil
	defer func() { LatencySource = saved }()
	if n, _ := HintPass(ctx, db, nil, 30); n != 0 {
		t.Fatal("no source raised a hint")
	}
}

func cityFor(id string) City {
	c, _ := Lookup(id)
	return c
}

// -18 migration: a listing that names a city gets its id; one that names
// none is reported (never guessed); an unset one is neither; a stored id
// is kept; a second run changes nothing.
func TestMigrateListings(t *testing.T) {
	db, ctx := openDB(t), context.Background()
	for _, q := range []string{
		`INSERT INTO partner_sites(id,domain,country,city,city_en) VALUES('s1','a','VN','河内','Hanoi'),('s2','b','VN','',''),('s3','c','ZZ','',''),('s4','d','US','','Ashburn, VA'),('s5','e','JP','东京','Tokyo')`,
		`INSERT INTO instance_directory_links VALUES('i1','s1'),('i2','s2'),('i3','s3'),('i4','s4'),('i5','s5')`,
		`INSERT INTO node_locations VALUES('i5','jp-osaka','owner:u',1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	n, bad, err := MigrateListings(ctx, db, 9)
	if err != nil || n != 1 || len(bad) != 2 || bad[0].InstanceID != "i2" || bad[1].InstanceID != "i4" {
		t.Fatalf("migrate = %d %+v %v", n, bad, err)
	}
	if c, _ := CityOf(ctx, db, "i1"); c.ID != "vn-hanoi" {
		t.Fatal("i1 not mapped")
	}
	if c, _ := CityOf(ctx, db, "i5"); c.ID != "jp-osaka" {
		t.Fatal("stored id overwritten")
	}
	if n, _, _ := MigrateListings(ctx, db, 10); n != 0 {
		t.Fatal("second run stored again")
	}
	if r := Report(ctx, db); len(r) != 2 || r[1].CityEn != "Ashburn, VA" {
		t.Fatalf("report %+v", r)
	}
}
