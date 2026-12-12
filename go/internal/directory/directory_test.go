package directory

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

type fakeAccounts struct {
	db     *sql.DB
	now    int64
	owners map[string]bool
}

func (f *fakeAccounts) DB() *sql.DB { return f.db }
func (f *fakeAccounts) Now() int64  { return f.now }
func (f *fakeAccounts) AccountExists(uid string) bool {
	return f.owners[uid]
}

func newFakeAccounts(t *testing.T, now int64) *fakeAccounts {
	t.Helper()
	path := filepath.Join(t.TempDir(), "accounts.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &fakeAccounts{db: db, now: now, owners: map[string]bool{"owner-uid": true}}
}

func loadGolden(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func goldenString(t *testing.T, g map[string]json.RawMessage, key string) string {
	t.Helper()
	var s string
	if err := json.Unmarshal(g[key], &s); err != nil {
		t.Fatalf("golden %s: %v", key, err)
	}
	return s
}

// UPDATE_DIRECTORY_GOLDEN=1 writes the rendered values that differ to
// testdata/golden.update.json (merge it into golden.json, then review
// the diff) instead of failing.
var tipIDRE = regexp.MustCompile(`owtip[0-9a-z]+`)

var updateGolden = os.Getenv("UPDATE_DIRECTORY_GOLDEN") == "1"

func checkGolden(t *testing.T, g map[string]json.RawMessage, key, got string) {
	t.Helper()
	want := goldenString(t, g, key)
	// ? tip ids come from a process-wide counter: compare them as one id.
	got = tipIDRE.ReplaceAllString(got, "owtip0")
	if got == tipIDRE.ReplaceAllString(want, "owtip0") {
		return
	}
	if updateGolden {
		updates := map[string]string{}
		if raw, err := os.ReadFile("testdata/golden.update.json"); err == nil {
			_ = json.Unmarshal(raw, &updates)
		}
		updates[key] = got
		raw, _ := json.Marshal(updates)
		if err := os.WriteFile("testdata/golden.update.json", raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Errorf("%s mismatch\ngot:  %s\nwant: %s", key, got, want)
}

func goldenInt(t *testing.T, g map[string]json.RawMessage, key string) int64 {
	t.Helper()
	var n int64
	if err := json.Unmarshal(g[key], &n); err != nil {
		t.Fatalf("golden %s: %v", key, err)
	}
	return n
}

// TestGoldenRender replays the Python a0e6dd2 reference scenario
// (gen: /tmp generator against regional_directory.py) byte for byte.
func TestGoldenRender(t *testing.T) {
	g := loadGolden(t)
	now := goldenInt(t, g, "now")
	// Relative times (「上次在线 N 天前」) follow the golden clock, not the
	// calendar (the goldens drifted daily before 2026-12-04).
	oldNow := cardNow
	cardNow = func() int64 { return now }
	t.Cleanup(func() { cardNow = oldNow })
	fa := newFakeAccounts(t, now)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	uid := "owner-uid"
	// Heartbeats (owner 2026-11-11): node2 online, node3 last seen 5
	// days ago (offline), store never online.
	seedHeartbeats(t, fa, map[string]string{"inst-1": "site-1", "inst-2": "site-2", "inst-3": "site-3"},
		map[string][]int64{"inst-2": {now - 60}, "inst-3": {now - 5*86400}})
	render := func(lang string, opts RenderOpts) string {
		opts.IncludeLanguage = true
		out, err := d.Render(lang, opts)
		if err != nil {
			t.Fatal(err)
		}
		// the workbench intro line (2026-11-14) is pinned by TestNetworkIntro
		return networkIntroRE.ReplaceAllString(out, "")
	}
	checkGolden(t, g, "render_empty_zh", render("zh", RenderOpts{}))
	checkGolden(t, g, "render_empty_en", render("en", RenderOpts{}))
	if got := CountryOptions("VN", false); got != goldenString(t, g, "country_options_vn") {
		t.Errorf("country_options_vn mismatch\ngot:  %s\nwant: %s", got, goldenString(t, g, "country_options_vn"))
	}
	if got := CountryOptions("", false); got != goldenString(t, g, "country_options_none") {
		t.Errorf("country_options_none mismatch")
	}
	if err := d.Deployed("site-1", uid, "Store.Example.com", "us"); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, g, "render_us_zh", render("zh", RenderOpts{Country: "US"}))
	checkGolden(t, g, "render_all_zh_one", render("zh", RenderOpts{}))
	checkGolden(t, g, "render_cn_empty_zh", render("zh", RenderOpts{Country: "CN"}))
	if err := d.Deployed("site-2", uid, "Node2.Example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	city, cityEn, plan := "嘉林", "Gia Lam", "旗舰节点"
	featured := true
	if err := d.UpdateListing("node2.example.com", ListingUpdate{City: &city, CityEn: &cityEn, Plan: &plan, Featured: &featured}); err != nil {
		t.Fatal(err)
	}
	if err := d.Deployed("site-3", uid, "Node3.Example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	city3, cityEn3 := "河内", "Hanoi"
	if err := d.UpdateListing("node3.example.com", ListingUpdate{City: &city3, CityEn: &cityEn3}); err != nil {
		t.Fatal(err)
	}
	if err := d.Deployed("site-4", uid, "Node4.Example.com", "XX"); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, g, "render_all_zh", render("zh", RenderOpts{}))
	checkGolden(t, g, "render_all_en", render("en", RenderOpts{}))
	checkGolden(t, g, "render_vn_zh", render("zh", RenderOpts{Country: "VN"}))
	checkGolden(t, g, "render_vn_en", render("en", RenderOpts{Country: "VN"}))
	for i := 0; i < 2; i++ {
		if _, err := d.RecordVisit("node2.example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.RecordLike("node2.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordVisit("store.example.com"); err != nil {
		t.Fatal(err)
	}
	liked := map[string]bool{"node2.example.com": true}
	checkGolden(t, g, "page_zh", render("zh", RenderOpts{CSRF: "CSRFTOK", Liked: liked}))
	checkGolden(t, g, "page_en", render("en", RenderOpts{CSRF: "CSRFTOK", Liked: liked}))
	checkGolden(t, g, "render_search_gialam", render("en", RenderOpts{Q: "Gia Lam"}))
	checkGolden(t, g, "render_search_jialin", render("zh", RenderOpts{Q: "嘉林"}))
	checkGolden(t, g, "render_search_none", render("zh", RenderOpts{Q: "zzzz"}))

	// Public rows: exact fields except joined_at, compared by UTC date.
	var wantRows []map[string]any
	if err := json.Unmarshal(g["public_rows"], &wantRows); err != nil {
		t.Fatal(err)
	}
	rows, err := d.Public()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(wantRows) {
		t.Fatalf("public rows %d, want %d", len(rows), len(wantRows))
	}
	for i, want := range wantRows {
		got := rows[i]
		if got.Domain != want["domain"] || got.Country != want["country"] || got.City != want["city"] ||
			got.CityEn != want["city_en"] || got.Plan != want["plan"] || got.Featured != int64(want["featured"].(float64)) {
			t.Errorf("public row %d mismatch: %+v vs %v", i, got, want)
		}
		wantDate := time.Unix(int64(want["joined_at"].(float64)), 0).UTC().Format("2006-01-02")
		gotDate := time.Unix(got.JoinedAt, 0).UTC().Format("2006-01-02")
		if wantDate != gotDate {
			t.Errorf("public row %d joined date %s, want %s", i, gotDate, wantDate)
		}
	}
	stats, err := d.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats["node2.example.com"] != [2]int64{2, 1} || stats["store.example.com"] != [2]int64{1, 0} {
		t.Errorf("stats mismatch: %v", stats)
	}

	// Seats extension (af4faae): totals plus reports drive the
	// remaining-seat fragment and the whole-card link.
	total6, total3 := int64(6), int64(3)
	if err := d.UpdateListing("node3.example.com", ListingUpdate{SeatsTotal: &total6}); err != nil {
		t.Fatal(err)
	}
	if err := d.ReportSeats("node3.example.com", 2, 6, true); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateListing("node2.example.com", ListingUpdate{SeatsTotal: &total3}); err != nil {
		t.Fatal(err)
	}
	if err := d.ReportSeats("node2.example.com", 1, 3, true); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, g, "render_seats_zh", render("zh", RenderOpts{CSRF: "CSRFTOK", Liked: liked}))
	checkGolden(t, g, "render_seats_en", render("en", RenderOpts{CSRF: "CSRFTOK", Liked: liked}))
	if err := d.ReportSeats("node3.example.com", 6, 6, true); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, g, "render_seats_full_zh", render("zh", RenderOpts{CSRF: "CSRFTOK", Liked: liked}))
}

// TestGoldenStatus replays the render_status cases (fixed NOW=1000000).
func TestGoldenStatus(t *testing.T) {
	g := loadGolden(t)
	const NOW = 1000000
	i64 := func(v int64) *int64 { return &v }
	bo := func(v bool) *bool { return &v }
	cases := map[string]*Evidence{
		"none":         nil,
		"fresh_ok":     {Domain: "node2.example.com", HeartbeatAt: i64(NOW - 100), CheckedAt: i64(NOW - 30), ServiceOK: bo(true)},
		"fresh_fail":   {Domain: "node2.example.com", HeartbeatAt: i64(NOW - 100), CheckedAt: i64(NOW - 30), ServiceOK: bo(false)},
		"stale":        {Domain: "node2.example.com", HeartbeatAt: i64(NOW - 400), CheckedAt: i64(NOW - 30), ServiceOK: bo(true)},
		"other_domain": {Domain: "x.example.com", HeartbeatAt: i64(NOW - 100), CheckedAt: i64(NOW - 30), ServiceOK: bo(true)},
		"future":       {Domain: "node2.example.com", HeartbeatAt: i64(NOW + 5), CheckedAt: i64(NOW - 30), ServiceOK: bo(true)},
	}
	for name, ev := range cases {
		for _, en := range []bool{false, true} {
			lang := "zh"
			if en {
				lang = "en"
			}
			key := "status_" + name + "_" + lang
			if got := RenderStatus(ev, "node2.example.com", NOW, en); got != goldenString(t, g, key) {
				t.Errorf("%s mismatch\ngot:  %s\nwant: %s", key, got, goldenString(t, g, key))
			}
		}
	}
}

// TestDirectoryBehavior mirrors the Python DirectoryTests semantics.
func TestDirectoryBehavior(t *testing.T) {
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	uid := "owner-uid"
	for _, v := range []string{"127.0.0.1", "[::1]", "https://example.com/admin", "user:pass@example.com", "<script>.com", "a.local", "a..com"} {
		if _, err := DomainOf(v); err == nil {
			t.Errorf("domain %q accepted, want error", v)
		}
	}
	if code, err := CountryCode("XX"); err != nil || code != "ZZ" {
		t.Errorf("country XX = %q, %v", code, err)
	}
	if _, err := CountryCode("192.168.1.1"); err == nil {
		t.Error("country IP accepted")
	}
	if err := d.Deployed("site-1", uid, "Store.Example.com", "us"); err != nil {
		t.Fatal(err)
	}
	if err := d.Deployed("site-1", "other", "store.example.com", "US"); err == nil {
		t.Error("foreign redeploy accepted")
	}
	if err := d.Preference("other", "site-1", false, "US"); err == nil {
		t.Error("foreign preference accepted")
	}
	if err := d.Preference(uid, "site-1", true, "AQ"); err == nil {
		t.Error("unlisted country AQ accepted")
	}
	if err := d.Preference(uid, "site-1", true, "ZZ"); err == nil {
		t.Error("ZZ preference accepted")
	}
	if err := d.Preference(uid, "site-1", false, "CA"); err != nil {
		t.Fatal(err)
	}
	if err := d.Deployed("site-1", uid, "Store.Example.com", "us"); err != nil {
		t.Fatal(err)
	}
	rows, err := d.Public()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Error("disabled site still public after redeploy")
	}
	mine, err := d.Mine(uid)
	if err != nil || len(mine) != 1 || mine[0].Country != "CA" {
		t.Errorf("mine after disable: %+v %v", mine, err)
	}
	// ZZ without city is listed under 位置未设置 (Kris 11-22) until located.
	if err := d.Deployed("site-zz", uid, "Node.Example.com", "XX"); err != nil {
		t.Fatal(err)
	}
	body, err := d.Render("zh", RenderOpts{IncludeLanguage: true})
	if err != nil {
		t.Fatal(err)
	}
	if i, j := strings.Index(body, `id="location-not-set"`), strings.Index(body, "node.example.com"); i < 0 || j < i {
		t.Error("unlocated ZZ node not listed under 位置未设置")
	}
	city := "Hanoi"
	if err := d.UpdateListing("node.example.com", ListingUpdate{City: &city}); err != nil {
		t.Fatal(err)
	}
	body, err = d.Render("zh", RenderOpts{IncludeLanguage: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "node.example.com") || strings.Contains(body, "location-not-set") {
		t.Error("located ZZ node not listed, or placeholder leaked")
	}
	if FlagEmoji("VN") != "🇻🇳" || FlagEmoji("ZZ") != "" || FlagEmoji("AQ") != "" {
		t.Error("flag emoji mismatch")
	}
	if HostnameCountry("nvn"+strings.Repeat("ab", 16)+".nodes.example.com") != "VN" {
		t.Error("hostname country VN mismatch")
	}
	if HostnameCountry("nxx"+strings.Repeat("ab", 16)+".nodes.example.com") != "ZZ" {
		t.Error("hostname country XX should fall back to ZZ")
	}
	if HostnameCountry("plain.example.com") != "ZZ" {
		t.Error("hostname country plain should be ZZ")
	}
}

// TestFeaturedNavArrows pins the 2026-11-05 ruling: the featured
// carousel arrows render only when there is more than one pick. A
// single pick shows the strip with no arrows (and no placeholder).
func TestFeaturedNavArrows(t *testing.T) {
	g := loadGolden(t)
	now := goldenInt(t, g, "now")
	fa := newFakeAccounts(t, now)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	uid := "owner-uid"
	// Only online nodes are featured (owner 2026-11-11).
	seedHeartbeats(t, fa, map[string]string{"inst-1": "site-1", "inst-2": "site-2"},
		map[string][]int64{"inst-1": {now - 60}, "inst-2": {now - 60}})
	render := func() string {
		out, err := d.Render("zh", RenderOpts{IncludeLanguage: true})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	city := "Hanoi"
	cityEn := "Hanoi"
	featured := true
	if err := d.Deployed("site-1", uid, "One.Example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateListing("one.example.com", ListingUpdate{City: &city, CityEn: &cityEn, Featured: &featured}); err != nil {
		t.Fatal(err)
	}
	got := render()
	if !strings.Contains(got, "featured-track") {
		t.Error("single pick: featured strip missing")
	}
	if strings.Contains(got, "feat-btn") || strings.Contains(got, "featured-nav") {
		t.Error("single pick: carousel arrows must not render")
	}
	if err := d.Deployed("site-2", uid, "Two.Example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateListing("two.example.com", ListingUpdate{City: &city, CityEn: &cityEn, Featured: &featured}); err != nil {
		t.Fatal(err)
	}
	got = render()
	if !strings.Contains(got, "feat-btn") {
		t.Error("two picks: carousel arrows must render")
	}
}

var networkIntroRE = regexp.MustCompile(`<p class="network-intro muted" style="margin:0 0 20px">[^<]*<span class="ow-tip">`)

func TestNetworkIntro(t *testing.T) {
	fa := newFakeAccounts(t, time.Now().Unix())
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	for lang, want := range map[string]string{"zh": "开箱即用的 AI 工作台", "en": "ready-to-use AI workbench"} {
		out, err := d.Render(lang, RenderOpts{IncludeLanguage: true})
		if err != nil {
			t.Fatal(err)
		}
		if !networkIntroRE.MatchString(out) || !strings.Contains(out, want) {
			t.Errorf("%s: no workbench intro", lang)
		}
	}
}
