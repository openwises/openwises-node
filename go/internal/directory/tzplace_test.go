package directory

import (
	"strings"
	"testing"
)

// -18: a node without a location is 未设位置 on the public list even with a
// time zone hint (the hint only preselects the owner's picker), and the
// owner's city of the list replaces it; free text is refused.
func TestTimezoneOnlySuggestsLocation(t *testing.T) {
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	uid := "owner-uid"
	db := fa.DB()
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS instance_directory_links(instance_id TEXT PRIMARY KEY,site_id TEXT NOT NULL,owner_id TEXT NOT NULL,operation TEXT NOT NULL)`,
		`INSERT INTO instance_directory_links VALUES('inst-sh','site-sh','owner-uid','op'),('inst-none','site-none','owner-uid','op')`,
		`INSERT INTO node_locale_hints(instance_id,tz,locale,source,updated) VALUES('inst-sh','Asia/Shanghai','zh-CN','report',1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for site, host := range map[string]string{"site-sh": "sh.example.com", "site-none": "none.example.com"} {
		if err := d.Deployed(site, uid, host, "XX"); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := d.Public()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]SiteRow{}
	for _, r := range rows {
		got[r.Domain] = r
	}
	if r := got["sh.example.com"]; r.Country != "ZZ" || r.City != "" || r.LocationAuto || r.CityID != "" {
		t.Fatalf("time zone place on a public row: %+v", r)
	}
	if r := got["none.example.com"]; r.Country != "ZZ" || r.City != "" || r.LocationAuto {
		t.Fatalf("no hint: %+v", r)
	}
	body, err := d.Render("zh", RenderOpts{})
	if err != nil {
		t.Fatal(err)
	}
	i, j := strings.Index(body, `id="location-not-set"`), strings.Index(body, "none.example.com")
	if i < 0 || j < i {
		t.Fatal("hint-less node not listed under 位置未设置")
	}
	if k := strings.Index(body, "sh.example.com"); k < i {
		t.Fatal("hinted node not under 位置未设置")
	}
	mine, err := d.MineLocated(uid)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range mine {
		if r.ID == "site-sh" && (r.CityID != "cn-shanghai" || !r.LocationAuto || r.Country != "ZZ") {
			t.Fatalf("suggestion: %+v", r)
		}
	}
	if err := d.PreferenceCity(uid, "site-sh", true, "杭州"); err != ErrCityRequired {
		t.Fatalf("free text accepted: %v", err)
	}
	// The owner sets the place: no longer automatic.
	if err := d.PreferenceCity(uid, "site-sh", true, "cn-hangzhou"); err != nil {
		t.Fatal(err)
	}
	if mine, err = d.MineLocated(uid); err != nil {
		t.Fatal(err)
	}
	for _, r := range mine {
		if r.ID == "site-sh" && (r.City != "杭州" || r.LocationAuto || r.CityID != "cn-hangzhou") {
			t.Fatalf("owner location: %+v", r)
		}
		if r.ID == "site-none" && r.LocationAuto {
			t.Fatalf("hint-less auto: %+v", r)
		}
	}
	if _, ok := LocaleHintPlace(db, "inst-none"); ok {
		t.Fatal("place for a node without a hint")
	}
}
