package directory

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"openwises/platform/internal/nodeplace"
)

// placeWorld: two online VN nodes (#3 in Hanoi, #4 in Ho Chi Minh City)
// with the owner's nickname 「Hanoi office」 on #3.
func placeWorld(t *testing.T) (*Directory, *fakeAccounts) {
	t.Helper()
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	now := fa.Now()
	for site, host := range map[string]string{"site-3": "n3.example.com", "site-4": "n4.example.com"} {
		if err := d.Deployed(site, "owner-uid", host, "XX"); err != nil {
			t.Fatal(err)
		}
	}
	seedHeartbeats(t, fa, map[string]string{"inst-3": "site-3", "inst-4": "site-4"}, map[string][]int64{"inst-3": {now - 60}, "inst-4": {now - 60}})
	db := fa.DB()
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS node_numbers(instance_id TEXT PRIMARY KEY,node_no INTEGER NOT NULL UNIQUE,assigned_at INTEGER NOT NULL)`,
		`INSERT INTO node_numbers VALUES('inst-3',3,1),('inst-4',4,1)`,
		`CREATE TABLE IF NOT EXISTS node_owner_labels(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,label TEXT NOT NULL,updated INTEGER NOT NULL)`,
		`INSERT INTO node_owner_labels VALUES('inst-3','owner-uid','Hanoi office',1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	for iid, city := range map[string]string{"inst-3": "vn-hanoi", "inst-4": "vn-ho-chi-minh-city"} {
		if _, err := nodeplace.SetCity(ctx, db, iid, city, "owner:owner-uid", now); err != nil {
			t.Fatal(err)
		}
	}
	return d, fa
}

func homeJSON(t *testing.T, d *Directory) (HomeSummary, string) {
	t.Helper()
	sum, err := d.HomeSummary()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(sum)
	return sum, string(raw)
}

// -18 rule 1: the public name is 「VN 河内 #3」 everywhere public, and the
// owner's nickname never shows there.
func TestPublicNameAndNoNickname(t *testing.T) {
	d, _ := placeWorld(t)
	zh, err := d.Render("zh", RenderOpts{})
	if err != nil {
		t.Fatal(err)
	}
	en, _ := d.Render("en", RenderOpts{})
	if !strings.Contains(zh, `aria-label="VN 河内 #3"`) || !strings.Contains(en, `aria-label="VN Hanoi #3"`) ||
		!strings.Contains(zh, `>河内<span class="nc-no">#3</span>`) {
		t.Fatal("card does not carry the public name")
	}
	if l := d.NodeLabels(false)["n3.example.com"]; l != "VN 河内 #3" {
		t.Fatalf("NodeLabels zh = %q", l)
	}
	if l := d.NodeLabels(true)["n4.example.com"]; l != "VN Ho Chi Minh City #4" {
		t.Fatalf("NodeLabels en = %q", l)
	}
	if r, ok := rowByDomain(d, "n3.example.com"); !ok || RowLabel(r, "de") != "VN Hanoi #3" {
		t.Fatalf("de label = %q", RowLabel(r, "de"))
	}
	title, page, found, err := d.NodePage("zh", "n3.example.com")
	if err != nil || !found || title != "VN 河内 #3" {
		t.Fatalf("node page title %q %v %v", title, found, err)
	}
	_, home := homeJSON(t, d)
	if !strings.Contains(home, `"titleZh":"河内 #3"`) || !strings.Contains(home, `"titleEn":"Hanoi #3"`) {
		t.Fatalf("homepage titles: %s", home)
	}
	for where, body := range map[string]string{"network zh": zh, "network en": en, "node page": page, "home": home} {
		if strings.Contains(body, "Hanoi office") {
			t.Errorf("%s shows the owner's nickname", where)
		}
	}
}

func rowByDomain(d *Directory, host string) (SiteRow, bool) {
	rows, _ := d.Public()
	d.numberRows(rows)
	for _, r := range rows {
		if r.Domain == host {
			return r, true
		}
	}
	return SiteRow{}, false
}

// -18 rule 3: a node without a location is 「未设位置 #4」, only in 全部, in no
// region / continent / country filter and not on the homepage.
func TestNoLocationExcludedFromFilters(t *testing.T) {
	d, fa := placeWorld(t)
	if err := nodeplace.ClearCity(context.Background(), fa.DB(), "inst-4", fa.Now()); err != nil {
		t.Fatal(err)
	}
	all, _ := d.Render("zh", RenderOpts{})
	i := strings.Index(all, `id="location-not-set"`)
	if i < 0 || !strings.Contains(all[i:], `aria-label="未设位置 #4"`) {
		t.Fatal("unlocated node not under 位置未设置 in 全部")
	}
	en, _ := d.Render("en", RenderOpts{})
	if !strings.Contains(en, `aria-label="No location #4"`) {
		t.Fatal("en name")
	}
	for _, opts := range []RenderOpts{{Continent: "AS"}, {Continent: "OT"}, {Country: "VN"}, {Region: "as"}} {
		if out, _ := d.Render("zh", opts); strings.Contains(out, "#4") {
			t.Errorf("%+v lists the unlocated node", opts)
		}
	}
	sum, home := homeJSON(t, d)
	if strings.Contains(home, "n4.example.com") || sum.Online != 1 {
		t.Fatalf("homepage counts the unlocated node: online %d", sum.Online)
	}
}

// -18 rule 5: a test node leaves /network, the homepage (board and
// counts), the node page and every public name map; clearing the flag
// brings it back.
func TestTestNodeHidden(t *testing.T) {
	d, fa := placeWorld(t)
	before, _ := homeJSON(t, d)
	ctx := context.Background()
	if _, err := nodeplace.SetTest(ctx, fa.DB(), "inst-4", true, "admin-plane:a", "lab", fa.Now()); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"zh", "en"} {
		if out, _ := d.Render(lang, RenderOpts{}); strings.Contains(out, `#4"`) || !strings.Contains(out, `#3"`) {
			t.Errorf("/network %s still lists the test node", lang)
		}
	}
	after, home := homeJSON(t, d)
	if strings.Contains(home, "n4.example.com") || after.Online != before.Online-1 || after.SeatsOpen > before.SeatsOpen {
		t.Fatalf("homepage counts the test node: online %d -> %d", before.Online, after.Online)
	}
	if _, _, found, _ := d.NodePage("zh", "n4.example.com"); found {
		t.Fatal("test node page is public")
	}
	if _, ok := d.NodeLabels(false)["n4.example.com"]; ok {
		t.Fatal("test node in the public names")
	}
	if rows, _, _ := d.Listed(); len(rows) != 1 {
		t.Fatalf("Listed = %d rows", len(rows))
	}
	if _, err := nodeplace.SetTest(ctx, fa.DB(), "inst-4", false, "owner:owner-uid", "", fa.Now()); err != nil {
		t.Fatal(err)
	}
	if out, _ := d.Render("zh", RenderOpts{}); !strings.Contains(out, `aria-label="VN 胡志明市 #4"`) {
		t.Fatal("cleared test node not back")
	}
}

// Every city of the list is in a listed country with the same continent.
func TestCityListMatchesCountries(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range nodeplace.Cities() {
		info, ok := Countries[c.Country]
		if !ok || info.Continent != c.Continent {
			t.Errorf("%s: country %s continent %s (directory %v %v)", c.ID, c.Country, c.Continent, info.Continent, ok)
		}
		seen[c.Country] = true
	}
	for cc := range Countries {
		if !seen[cc] {
			t.Errorf("country %s has no city", cc)
		}
	}
}
