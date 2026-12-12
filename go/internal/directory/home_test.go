package directory

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestEffectiveSeats pins the shared seat math: cap flooring,
// the used-count floor during a cap shrink, and the unset case.
func TestEffectiveSeats(t *testing.T) {
	cases := []struct {
		row        SiteRow
		total, rem int64
		has        bool
	}{
		{SiteRow{}, 0, 0, false},
		{SiteRow{SeatsTotal: 6, SeatsUsed: 2}, 6, 4, true},
		{SiteRow{SeatsTotal: 6, SeatsUsed: 6}, 6, 0, true},
		{SiteRow{SeatsTotal: 6, SeatsUsed: 9}, 6, 0, true},
		{SiteRow{SeatsTotal: 10, SeatsUsed: 2, SeatsCap: 6}, 6, 4, true},
		{SiteRow{SeatsTotal: 10, SeatsUsed: 8, SeatsCap: 6}, 8, 0, true},
		{SiteRow{SeatsTotal: 3, SeatsUsed: 1, SeatsCap: 6}, 3, 2, true},
	}
	for i, c := range cases {
		total, rem, has := EffectiveSeats(c.row)
		if total != c.total || rem != c.rem || has != c.has {
			t.Errorf("case %d: EffectiveSeats(%+v) = %d, %d, %t; want %d, %d, %t",
				i, c.row, total, rem, has, c.total, c.rem, c.has)
		}
	}
}

// TestHomeSummary checks the homepage payload against the same
// rules /network/ renders by: unlocated nodes are hidden, the
// counters and groups come from the public rows, status comes from
// the instance heartbeat (2-day window), and only online nodes with a
// plan or a seat inventory enter the sharer pool.
func TestHomeSummary(t *testing.T) {
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	now := fa.Now()
	uid := "owner-uid"
	if err := d.Deployed("site-vn", uid, "NodeVN.Example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	city, cityEn, plan := "河内", "Hanoi", "Claude Max"
	if err := d.UpdateListing("nodevn.example.com", ListingUpdate{City: &city, CityEn: &cityEn, Plan: &plan}); err != nil {
		t.Fatal(err)
	}
	total := int64(6)
	if err := d.UpdateListing("nodevn.example.com", ListingUpdate{SeatsTotal: &total}); err != nil {
		t.Fatal(err)
	}
	if err := d.ReportSeats("nodevn.example.com", 2, 6, true); err != nil {
		t.Fatal(err)
	}
	// A second node in the same city: place-count title suffix, no
	// plan, no seats; its last heartbeat is 3 days old (offline).
	// It is matched through the derived site id, not a link row.
	if err := d.Deployed(SiteIDFor("inst-vn2"), uid, "NodeVN2.Example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateListing("nodevn2.example.com", ListingUpdate{City: &city}); err != nil {
		t.Fatal(err)
	}
	// A third node with seats that never sent a heartbeat: shown,
	// never online, not a sharer.
	if err := d.Deployed("site-jp", uid, "NodeJP.Example.com", "JP"); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateListing("nodejp.example.com", ListingUpdate{SeatsTotal: &total}); err != nil {
		t.Fatal(err)
	}
	// Unlocated ZZ node: hidden everywhere, counts towards nothing.
	if err := d.Deployed("site-zz", uid, "NodeZZ.Example.com", "XX"); err != nil {
		t.Fatal(err)
	}
	seedHeartbeats(t, fa, map[string]string{"inst-vn": "site-vn"}, map[string][]int64{
		"inst-vn":  {now - 9000, now - 120}, // newest registration wins
		"inst-vn2": {now - 3*86400},
	})

	sum, err := d.HomeSummary()
	if err != nil {
		t.Fatal(err)
	}
	if sum.Online != 1 || sum.Countries != 2 || sum.Cities != 1 || sum.SeatsOpen != 4 {
		// seatsOpen counts buyable seats: the offline JP node adds none.
		t.Errorf("counters = online %d, countries %d, cities %d, seatsOpen %d; want 1, 2, 1, 4",
			sum.Online, sum.Countries, sum.Cities, sum.SeatsOpen)
	}
	if len(sum.Groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(sum.Groups))
	}
	g := sum.Groups[1]
	if g.Continent != "AS" || g.Country != "VN" || g.CountryZh != "越南" || g.CountryEn != "Vietnam" {
		t.Errorf("group = %q/%q (%q/%q)", g.Continent, g.Country, g.CountryZh, g.CountryEn)
	}
	if len(g.Nodes) != 2 {
		t.Fatalf("nodes = %d, want 2", len(g.Nodes))
	}
	n := g.Nodes[0]
	if n.Domain != "nodevn.example.com" || n.State != "available" || !n.Online || n.LastSeen != now-120 || n.Avatar == "" {
		t.Errorf("node 0 = %+v", n)
	}
	if !strings.HasPrefix(n.TitleZh, "河内 #") || !strings.HasPrefix(n.TitleEn, "Hanoi #") {
		t.Errorf("titles = %q / %q, want the same-city #XXXX suffix", n.TitleZh, n.TitleEn)
	}
	if n.CityZh != "河内" || n.CityEn != "Hanoi" {
		t.Errorf("cities = %q / %q", n.CityZh, n.CityEn)
	}
	if !n.SeatsHas || n.SeatsTotal != 6 || n.SeatsRemaining != 4 || !n.SeatsOpen {
		t.Errorf("seats = has %t total %d remaining %d open %t", n.SeatsHas, n.SeatsTotal, n.SeatsRemaining, n.SeatsOpen)
	}
	n2 := g.Nodes[1]
	if n2.State != "unavailable" || n2.Online || n2.LastSeen != now-3*86400 || n2.LastSeenDate != "2023-11-11" || n2.SeatsHas {
		t.Errorf("node 1 = %+v", n2)
	}
	jp := sum.Groups[0].Nodes[0]
	if sum.Groups[0].Country != "JP" || jp.State != "unavailable" || jp.Online || jp.LastSeen != 0 || jp.LastSeenDate != "" || jp.SeatsOpen || jp.SeatsRemaining != 0 {
		t.Errorf("jp = %+v", jp)
	}
	if len(sum.Sharers) != 1 || sum.Sharers[0].Domain != "nodevn.example.com" || sum.Sharers[0].Plan != "Claude Max" || sum.SharersEmpty {
		t.Errorf("sharers = %+v (empty %t)", sum.Sharers, sum.SharersEmpty)
	}
	// A plan-less online node with seats is a sharer too.
	empty := ""
	if err := d.UpdateListing("nodevn.example.com", ListingUpdate{Plan: &empty}); err != nil {
		t.Fatal(err)
	}
	if sum, _ = d.HomeSummary(); len(sum.Sharers) != 1 || sum.SharersEmpty {
		t.Errorf("seat-only sharer = %+v", sum.Sharers)
	}
	// Heartbeat older than 2 days: offline, no sharers, flag set.
	fa.now = now + 2*86400
	sum, err = d.HomeSummary()
	if err != nil {
		t.Fatal(err)
	}
	if sum.Online != 0 || len(sum.Sharers) != 0 || !sum.SharersEmpty {
		t.Errorf("stale: online %d sharers %d empty %t", sum.Online, len(sum.Sharers), sum.SharersEmpty)
	}
	raw, _ := json.Marshal(sum)
	if !strings.Contains(string(raw), `"sharers":[],"sharersEmpty":true`) {
		t.Errorf("json: %s", raw)
	}
}

// TestHomeSummaryNoLicensingTables: without the hub tables every node
// is offline (never online) and the payload still renders.
func TestHomeSummaryNoLicensingTables(t *testing.T) {
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Deployed("site-vn", "owner-uid", "NodeVN.Example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	sum, err := d.HomeSummary()
	if err != nil {
		t.Fatal(err)
	}
	if sum.Online != 0 || sum.Groups[0].Nodes[0].State != "unavailable" || !sum.SharersEmpty {
		t.Errorf("summary = %+v", sum)
	}
}

// seedHeartbeats creates the hub's instance_registrations and
// instance_directory_links tables (the columns the directory reads)
// and records heartbeats per instance.
func seedHeartbeats(t *testing.T, fa *fakeAccounts, links map[string]string, beats map[string][]int64) {
	t.Helper()
	db := fa.DB()
	for _, ddl := range []string{
		`CREATE TABLE IF NOT EXISTS instance_registrations(issuer TEXT, site_id TEXT, instance_id TEXT, device_id TEXT, last_issued_at INTEGER)`,
		`CREATE TABLE IF NOT EXISTS instance_directory_links(instance_id TEXT PRIMARY KEY, site_id TEXT UNIQUE NOT NULL, owner_id TEXT NOT NULL, operation TEXT NOT NULL)`,
	} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatal(err)
		}
	}
	for iid, sid := range links {
		if _, err := db.Exec(`INSERT INTO instance_directory_links VALUES(?,?,?,?)`, iid, sid, "owner-uid", "op"); err != nil {
			t.Fatal(err)
		}
	}
	for iid, list := range beats {
		for i, hb := range list {
			if _, err := db.Exec(`INSERT INTO instance_registrations VALUES('iss','central',?,?,?)`, iid, iid+"-dev-"+string(rune('a'+i)), hb); err != nil {
				t.Fatal(err)
			}
		}
	}
}
