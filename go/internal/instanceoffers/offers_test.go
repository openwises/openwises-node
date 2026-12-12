package instanceoffers

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func good() map[string]any {
	return map[string]any{"id": int64(2), "plan_id": int64(2), "name": "1 Seat", "name_zh": "1席位", "name_en": "1 Seat",
		"ai_category": "Claude · Codex", "seats": int64(1), "price_minor": int64(2250), "currency": "USD",
		"period": "month", "enabled": true}
}

func body(offers ...any) map[string]any {
	if offers == nil {
		offers = []any{}
	}
	return map[string]any{"schema_version": int64(1), "instance_id": "b11d4ebe-ef24-48e0-8c3b-bff7a53ee174", "offers": offers}
}

func TestParseAcceptsContract(t *testing.T) {
	rep, err := Parse(body(good()))
	if err != nil {
		t.Fatal(err)
	}
	o := rep.Offers[0]
	if o.ID != 2 || o.PlanID != 2 || o.Seats != 1 || o.PriceMinor != 2250 || o.Currency != "USD" || o.Period != "month" || !o.Enabled || o.NameZh != "1席位" {
		t.Fatalf("%+v", o)
	}
	if rep, err := Parse(body()); err != nil || len(rep.Offers) != 0 {
		t.Fatalf("empty set: %v %v", rep, err)
	}
	// Free plans and json.Number values are fine; empty optional names too.
	g := good()
	g["price_minor"] = json.Number("0")
	g["name_zh"], g["name_en"], g["ai_category"] = "", "", ""
	g["period"] = "year"
	g["currency"] = "VND"
	if _, err := Parse(body(g)); err != nil {
		t.Fatal(err)
	}
}

// sold_out is optional and only valid as true on a disabled offer.
func TestParseSoldOut(t *testing.T) {
	g := good()
	g["enabled"], g["sold_out"] = false, true
	rep, err := Parse(body(g))
	if err != nil || !rep.Offers[0].SoldOut || rep.Offers[0].Enabled {
		t.Fatalf("%+v %v", rep, err)
	}
	raw, _ := json.Marshal(rep.Offers)
	if !strings.Contains(string(raw), `"sold_out":true`) {
		t.Fatalf("stored form lost sold_out: %s", raw)
	}
	if rep, _ := Parse(body(good())); rep == nil || rep.Offers[0].SoldOut {
		t.Fatal("plain offer sold out")
	} else if raw, _ := json.Marshal(rep.Offers); strings.Contains(string(raw), "sold_out") {
		t.Fatalf("stored form adds sold_out: %s", raw)
	}
	for name, v := range map[string][2]any{"false": {false, false}, "enabled": {true, true}, "string": {false, "true"}} {
		g := good()
		g["enabled"], g["sold_out"] = v[0], v[1]
		if _, err := Parse(body(g)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	long := strings.Repeat("x", MaxNameRunes+1)
	cases := map[string]func(o map[string]any){
		"negative price":   func(o map[string]any) { o["price_minor"] = int64(-1) },
		"huge price":       func(o map[string]any) { o["price_minor"] = MaxPriceMinor + 1 },
		"float price":      func(o map[string]any) { o["price_minor"] = 22.5 },
		"string price":     func(o map[string]any) { o["price_minor"] = "2250" },
		"zero seats":       func(o map[string]any) { o["seats"] = int64(0) },
		"too many seats":   func(o map[string]any) { o["seats"] = int64(MaxSeats + 1) },
		"lower currency":   func(o map[string]any) { o["currency"] = "usd" },
		"unknown currency": func(o map[string]any) { o["currency"] = "ABC" },
		"week period":      func(o map[string]any) { o["period"] = "week" },
		"empty name":       func(o map[string]any) { o["name"] = "" },
		"long name":        func(o map[string]any) { o["name"] = long },
		"long zh":          func(o map[string]any) { o["name_zh"] = long },
		"long category":    func(o map[string]any) { o["ai_category"] = strings.Repeat("c", MaxCatRunes+1) },
		"control char":     func(o map[string]any) { o["name"] = "a\nb" },
		"padded name":      func(o map[string]any) { o["name"] = " 1 Seat" },
		"bad utf8":         func(o map[string]any) { o["name"] = string([]byte{0xff}) },
		"zero id":          func(o map[string]any) { o["id"] = int64(0) },
		"zero plan id":     func(o map[string]any) { o["plan_id"] = int64(0) },
		"string enabled":   func(o map[string]any) { o["enabled"] = "1" },
		"extra key":        func(o map[string]any) { o["email"] = "user@example.com" },
		"missing key":      func(o map[string]any) { delete(o, "period") },
	}
	for name, mutate := range cases {
		o := good()
		mutate(o)
		if _, err := Parse(body(o)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, b := range map[string]map[string]any{
		"schema 2":     {"schema_version": int64(2), "instance_id": "i", "offers": []any{}},
		"no offers":    {"schema_version": int64(1), "instance_id": "i"},
		"null offers":  {"schema_version": int64(1), "instance_id": "i", "offers": nil},
		"extra top":    {"schema_version": int64(1), "instance_id": "i", "offers": []any{}, "users": []any{}},
		"empty id":     {"schema_version": int64(1), "instance_id": "", "offers": []any{}},
		"long id":      {"schema_version": int64(1), "instance_id": strings.Repeat("i", 201), "offers": []any{}},
		"non-ascii id": {"schema_version": int64(1), "instance_id": "实例", "offers": []any{}},
	} {
		if _, err := Parse(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	dup := good()
	if _, err := Parse(body(good(), dup)); err == nil {
		t.Error("duplicate offer id accepted")
	}
	var many []any
	for i := 0; i <= MaxOffers; i++ {
		o := good()
		o["id"] = int64(i + 1)
		many = append(many, o)
	}
	if _, err := Parse(body(many...)); err == nil {
		t.Error("more than MaxOffers accepted")
	}
}

type dbExec struct{ db *sql.DB }

func (d dbExec) Exec(q string, args ...any) (int64, error) {
	r, err := d.db.Exec(q, args...)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

func TestSaveReplacesSnapshot(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+t.TempDir()+"/a.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got := LoadAll(db); len(got) != 0 {
		t.Fatal("missing table must read as no offers")
	}
	for _, s := range Schema {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := Parse(body(good()))
	if err := Save(dbExec{db}, a, "owner", "dev", 100); err != nil {
		t.Fatal(err)
	}
	g := good()
	g["id"], g["price_minor"] = int64(7), int64(9900)
	b, _ := Parse(body(g, good()))
	if err := Save(dbExec{db}, b, "owner", "dev", 200); err != nil {
		t.Fatal(err)
	}
	snap := LoadAll(db)["b11d4ebe-ef24-48e0-8c3b-bff7a53ee174"]
	if snap.ReportedAt != 200 || len(snap.Offers) != 2 || snap.Offers[0].ID != 7 {
		t.Fatalf("%+v", snap)
	}
	var rows int
	_ = db.QueryRow(`SELECT count(*) FROM instance_public_offers`).Scan(&rows)
	if rows != 1 {
		t.Fatalf("rows %d, want one snapshot per instance", rows)
	}
	empty, _ := Parse(body())
	if err := Save(dbExec{db}, empty, "owner", "dev", 300); err != nil {
		t.Fatal(err)
	}
	if snap := LoadAll(db)["b11d4ebe-ef24-48e0-8c3b-bff7a53ee174"]; len(snap.Offers) != 0 || snap.ReportedAt != 300 {
		t.Fatalf("clear: %+v", snap)
	}
}

func TestParseSeatReport(t *testing.T) {
	base := func(seats any) map[string]any {
		b := map[string]any{"schema_version": int64(1), "instance_id": "inst-1", "offers": []any{}}
		if seats != nil {
			b["seats"] = seats
		}
		return b
	}
	rep, err := Parse(base(map[string]any{"used": int64(3), "cap": int64(6), "verified": true, "plans": map[string]any{"5": int64(1)}}))
	if err != nil || rep.Seats == nil || rep.Seats.Cap != 6 || rep.Seats.Plans["5"] != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	if rep, err := Parse(base(nil)); err != nil || rep.Seats != nil {
		t.Fatalf("without seats: %v", err)
	}
	for _, bad := range []map[string]any{
		{"used": int64(-1), "cap": int64(6), "verified": true, "plans": map[string]any{}},
		{"used": int64(1), "cap": int64(6), "verified": true, "plans": map[string]any{"x": int64(1)}},
		{"used": int64(1), "cap": int64(6), "verified": true, "plans": map[string]any{}, "email": "a"},
		{"used": int64(1), "cap": int64(6), "plans": map[string]any{}},
	} {
		if _, err := Parse(base(bad)); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

func TestSaveSeatReportAndDirectoryRow(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+t.TempDir()+"/a.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range append(Schema,
		`CREATE TABLE partner_sites(id TEXT PRIMARY KEY,domain TEXT,seats_used INTEGER DEFAULT 0,seats_cap INTEGER DEFAULT 0,seats_verified INTEGER DEFAULT 0,seats_reported_at INTEGER DEFAULT 0)`,
		`CREATE TABLE instance_directory_links(instance_id TEXT PRIMARY KEY,site_id TEXT)`,
		`INSERT INTO partner_sites(id,domain) VALUES('site-1','n1.example.com'),('site-2','n2.example.com')`,
		`INSERT INTO instance_directory_links VALUES('b11d4ebe-ef24-48e0-8c3b-bff7a53ee174','site-1')`) {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	b := body(good())
	b["seats"] = map[string]any{"used": int64(3), "cap": int64(6), "verified": true, "plans": map[string]any{"1": int64(1)}}
	rep, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(dbExec{db}, rep, "owner", "dev", 100); err != nil {
		t.Fatal(err)
	}
	var used, capn, at int64
	_ = db.QueryRow(`SELECT seats_used,seats_cap,seats_reported_at FROM partner_sites WHERE id='site-1'`).Scan(&used, &capn, &at)
	if used != 3 || capn != 6 || at != 100 {
		t.Fatalf("directory row: %d %d %d", used, capn, at)
	}
	var other int64
	_ = db.QueryRow(`SELECT seats_cap FROM partner_sites WHERE id='site-2'`).Scan(&other)
	var raw string
	_ = db.QueryRow(`SELECT seats FROM instance_seat_reports`).Scan(&raw)
	if other != 0 || !strings.Contains(raw, `"plans":{"1":1}`) {
		t.Fatalf("other row %d, report %s", other, raw)
	}
	// A report without seats (older agent) clears the seat report.
	plain, _ := Parse(body(good()))
	if err := Save(dbExec{db}, plain, "owner", "dev", 200); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = db.QueryRow(`SELECT count(*) FROM instance_seat_reports`).Scan(&n)
	if n != 0 {
		t.Fatal("seat report kept")
	}
}
