package directory

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// tabsFixture: two online VN nodes and one offline US node (real), plus
// 「预告」 places in JP, DE, GB and FR (6 in Europe counting two cities
// each in DE and FR), Kris 11-22.
func tabsFixture(t *testing.T, extraVN int) *Directory {
	t.Helper()
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	now := fa.Now()
	links := map[string]string{}
	beats := map[string][]int64{}
	add := func(site, domain, country string, online bool) {
		if err := d.Deployed(site, "owner-uid", domain, country); err != nil {
			t.Fatal(err)
		}
		inst := "inst-" + site
		links[inst] = site
		if online {
			beats[inst] = []int64{now - 60}
		} else {
			beats[inst] = []int64{now - 5*86400}
		}
	}
	add("s1", "a.example.com", "VN", true)
	add("s2", "b.example.com", "VN", true)
	add("s3", "c.example.com", "US", false)
	for i := 0; i < extraVN; i++ {
		add(fmt.Sprintf("x%02d", i), fmt.Sprintf("n%02d.example.com", i), "VN", true)
	}
	seedHeartbeats(t, fa, links, beats)
	for _, stmt := range PlaceholderSchema {
		if _, err := fa.DB().Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for i, p := range [][3]string{{"东京", "Tokyo", "JP"}, {"法兰克福", "Frankfurt", "DE"}, {"柏林", "Berlin", "DE"}, {"伦敦", "London", "GB"}, {"巴黎", "Paris", "FR"}, {"马赛", "Marseille", "FR"}, {"阿姆斯特丹", "Amsterdam", "NL"}} {
		if _, err := fa.DB().Exec(`INSERT INTO network_placeholders(id,city,city_en,country,ai,position,enabled,created,updated) VALUES(?,?,?,?,'',?,1,1,1)`,
			fmt.Sprintf("p%d", i+1), p[0], p[1], p[2], i+1); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func mustRender(t *testing.T, d *Directory, lang string, opts RenderOpts) string {
	t.Helper()
	out, err := d.Render(lang, opts)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var tabRE = regexp.MustCompile(`<a class="continent-tab( active)?" role="tab" aria-selected="(true|false)" href="([^"]*)" title="([^"]*)" aria-label="[^"]*">([^<]*) <span class="chip-count">(\d+)</span></a>`)

type tabInfo struct {
	active                  bool
	href, tip, label, count string
}

func tabsOf(page string) []tabInfo {
	var out []tabInfo
	for _, m := range tabRE.FindAllStringSubmatch(page, -1) {
		out = append(out, tabInfo{m[1] != "", m[3], m[4], m[5], m[6]})
	}
	return out
}

// Tabs: 「全部」 first and selected by default; badge = real + 预告;
// honest two-part tooltip; 其他地区 hidden when empty.
func TestNetworkTabsCountsAndDefault(t *testing.T) {
	d := tabsFixture(t, 0)
	page := mustRender(t, d, "zh", RenderOpts{})
	tabs := tabsOf(page)
	if len(tabs) == 0 || tabs[0].label != "全部" || !tabs[0].active || !strings.Contains(tabs[0].href, "region=all") {
		t.Fatalf("first tab = %+v, want 全部 active with region=all", tabs)
	}
	want := map[string][2]string{
		"全部":  {"10", "2 在线 · 1 离线 · 7 即将开放"},
		"亚洲":  {"3", "2 在线 · 1 即将开放"},
		"北美洲": {"1", "0 在线 · 1 离线 · 0 即将开放"},
		"欧洲":  {"6", "0 在线 · 6 即将开放"},
	}
	seen := map[string]bool{}
	for i, tb := range tabs {
		seen[tb.label] = true
		if i > 0 && tb.active {
			t.Errorf("tab %s active on the default view", tb.label)
		}
		if w, ok := want[tb.label]; ok && (tb.count != w[0] || tb.tip != w[1]) {
			t.Errorf("tab %s = %s %q, want %s %q", tb.label, tb.count, tb.tip, w[0], w[1])
		}
	}
	if seen["其他地区"] {
		t.Error("其他地区 tab shown while empty")
	}
	en := tabsOf(mustRender(t, d, "en", RenderOpts{Region: "all"}))
	if en[0].label != "All" || !en[0].active {
		t.Errorf("en first tab = %+v", en[0])
	}
	for _, tb := range en {
		if tb.label == "Europe" && tb.tip != "0 online · 6 coming soon" {
			t.Errorf("en Europe tip %q", tb.tip)
		}
	}
	// The 全部 view: real nodes first, then every 预告 place.
	vn, soon := strings.Index(page, `data-group="c-VN"`), strings.Index(page, `data-group="soon"`)
	if vn < 0 || soon < vn || strings.Count(page, `data-placeholder="`) != 7 {
		t.Errorf("全部 order/content wrong: vn=%d soon=%d placeholders=%d", vn, soon, strings.Count(page, `data-placeholder="`))
	}
	// A continent tab: Europe is marked active, 全部 is not.
	eu := tabsOf(mustRender(t, d, "zh", RenderOpts{Continent: "EU"}))
	for _, tb := range eu {
		if tb.active != (tb.label == "欧洲") {
			t.Errorf("continent EU: tab %s active=%t", tb.label, tb.active)
		}
	}
	// region=EU works like continent=EU.
	if got := mustRender(t, d, "zh", RenderOpts{Region: "eu"}); !strings.Contains(got, `欧洲 · 6 个即将开放`) {
		t.Error("region=eu did not select Europe")
	}
}

// -18: a node without a location is in no region tab (其他地区 included);
// it is listed under 位置未设置 in 全部 only.
func TestNetworkUnlocatedOnlyInAll(t *testing.T) {
	d := tabsFixture(t, 0)
	if err := d.Deployed("s9", "owner-uid", "z.example.com", "ZZ"); err != nil {
		t.Fatal(err)
	}
	for _, tb := range tabsOf(mustRender(t, d, "zh", RenderOpts{})) {
		if tb.label == "其他地区" {
			t.Errorf("其他地区 tab counts the unlocated node: %+v", tb)
		}
	}
	if page := mustRender(t, d, "zh", RenderOpts{}); !strings.Contains(page, `id="location-not-set"`) {
		t.Error("全部 lacks the 位置未设置 group")
	}
	for _, opts := range []RenderOpts{{Continent: "OT"}, {Continent: "AS"}, {Country: "VN"}} {
		if page := mustRender(t, d, "zh", opts); strings.Contains(page, `id="location-not-set"`) || strings.Contains(page, "z.example.com") {
			t.Errorf("%+v lists the unlocated node", opts)
		}
	}
}

// Empty-box rule: a region with only 预告 places shows them under
// 「欧洲 · 6 个即将开放」 without 「这个地区还没有节点」; the box is shown only
// when there is nothing at all.
func TestNetworkEmptyBoxOnlyWhenNothing(t *testing.T) {
	d := tabsFixture(t, 0)
	eu := mustRender(t, d, "zh", RenderOpts{Continent: "EU"})
	if strings.Contains(eu, "这个地区还没有节点") || !strings.Contains(eu, `<h2 class="continent-title">欧洲 · 6 个即将开放<span class="ow-tip">`) || strings.Count(eu, `data-placeholder="`) != 6 {
		t.Errorf("Europe view wrong:\n%s", eu)
	}
	if strings.Contains(eu, `class="node-group placeholder-section" data-group="soon" id="coming-soon"><h3`) {
		t.Error("placeholder-only view repeats a 即将开放 sub-heading")
	}
	euEn := mustRender(t, d, "en", RenderOpts{Continent: "EU"})
	if strings.Contains(euEn, "No nodes in this region yet") || !strings.Contains(euEn, "Europe · 6 coming soon") {
		t.Error("en Europe view wrong")
	}
	af := mustRender(t, d, "zh", RenderOpts{Continent: "AF"})
	if !strings.Contains(af, "这个地区还没有节点") {
		t.Error("Africa (nothing at all) lacks the empty box")
	}
	// A country with only a 预告 place: its cards, no empty box.
	jp := mustRender(t, d, "zh", RenderOpts{Country: "JP"})
	if strings.Contains(jp, "这个地区还没有节点") || !strings.Contains(jp, "日本 · 1 个即将开放") || strings.Count(jp, `data-placeholder="`) != 1 {
		t.Errorf("Japan view wrong")
	}
	// 预告 places are not nodes: hidden under an availability filter.
	if avail := mustRender(t, d, "zh", RenderOpts{Continent: "EU", Filters: map[string]bool{"avail": true}}); strings.Contains(avail, `data-placeholder="`) || !strings.Contains(avail, "没有符合当前筛选的节点") {
		t.Error("availability filter still lists 预告 places")
	}
}

// Paging: limit/offset after the filters; total counts everything the
// view lists; the fragment continues the section the page already has.
func TestNetworkPaging(t *testing.T) {
	d := tabsFixture(t, 30) // 32 VN + 1 US real, 7 预告 = 40 cards in 全部
	page := mustRender(t, d, "zh", RenderOpts{})
	cards := func(s string) int { return strings.Count(s, `<div class="node-card nc`) }
	if n := cards(page[strings.Index(page, "data-page-list"):]); n != PageSize {
		t.Fatalf("first page has %d cards, want %d", n, PageSize)
	}
	if !strings.Contains(page, `data-shown="24" data-total="40"`) || !strings.Contains(page, "已显示 24 / 共 40") ||
		!strings.Contains(page, `href="/network/?lang=zh&amp;region=all&amp;show=48">加载更多</a>`) {
		t.Errorf("load-more block wrong")
	}
	frag := mustRender(t, d, "zh", RenderOpts{Fragment: true, Offset: 24, Limit: 24})
	if !strings.HasPrefix(frag, `<div data-page-fragment data-shown="40" data-total="40">`) || cards(frag) != 16 {
		t.Errorf("fragment: %d cards, head %.80s", cards(frag), frag)
	}
	if !strings.Contains(frag, `<section class="node-group" data-group="c-VN" data-continued><div class="node-grid">`) {
		t.Error("fragment does not continue the VN section without a heading")
	}
	if strings.Contains(frag, "continent-tabs") || strings.Contains(frag, "featured-track") {
		t.Error("fragment carries page chrome")
	}
	// show=48 (no-JS) renders all 40 at once and no load-more.
	if all := mustRender(t, d, "zh", RenderOpts{Show: 48}); strings.Contains(all, "data-load-more") || cards(all[strings.Index(all, "data-page-list"):]) != 40 {
		t.Error("show=48 did not list everything")
	}
	// Filters run before paging: only the 32 online VN nodes, no 预告.
	av := mustRender(t, d, "zh", RenderOpts{Filters: map[string]bool{"avail": true}})
	if !strings.Contains(av, `data-total="32"`) || !strings.Contains(av, "avail=1&amp;show=48") {
		t.Error("avail filter total/paging wrong")
	}
	afrag := mustRender(t, d, "zh", RenderOpts{Filters: map[string]bool{"avail": true}, Fragment: true, Offset: 24, Limit: 24})
	if !strings.Contains(afrag, `data-shown="32" data-total="32"`) || cards(afrag) != 8 || strings.Contains(afrag, "node-offline") {
		t.Error("filtered fragment wrong")
	}
	// Continent tabs page the same way (Asia: 32 real + 1 预告).
	as := mustRender(t, d, "en", RenderOpts{Continent: "AS"})
	if !strings.Contains(as, `data-shown="24" data-total="33"`) || !strings.Contains(as, "Showing 24 of 33") || !strings.Contains(as, "continent=AS&amp;show=48") {
		t.Error("Asia paging wrong")
	}
	// Past the end: an empty fragment, never an error.
	if f := mustRender(t, d, "zh", RenderOpts{Fragment: true, Offset: 400, Limit: 24}); f != `<div data-page-fragment data-shown="400" data-total="40"></div>` {
		t.Errorf("past-the-end fragment %q", f)
	}
}

// Never "n/a" on the list: the latency fact is hidden until measured.
func TestNetworkNoNA(t *testing.T) {
	d := tabsFixture(t, 0)
	for _, lang := range []string{"zh", "en"} {
		for _, o := range []RenderOpts{{}, {Continent: "AS"}, {Continent: "EU"}, {Country: "VN"}, {Fragment: true, Offset: 1, Limit: 24}} {
			page := mustRender(t, d, lang, o)
			if strings.Contains(page, "n/a") {
				t.Errorf("%s %+v shows n/a", lang, o)
			}
			if strings.Contains(page, `<span class="node-lat">`) {
				t.Errorf("%s %+v shows an unmeasured latency fact", lang, o)
			}
		}
	}
}

// home.json headline counts stay real-only: 预告 places never count.
func TestHomeSummaryIgnoresPlaceholders(t *testing.T) {
	d := tabsFixture(t, 0)
	s, err := d.HomeSummary()
	if err != nil {
		t.Fatal(err)
	}
	if s.Online != 2 || s.Countries != 2 || s.Cities != 0 {
		t.Errorf("home counts = online %d countries %d cities %d, want 2/2/0 (real nodes only)", s.Online, s.Countries, s.Cities)
	}
	// Places appear only on the 节点实况 widget tabs (-15w), never in the
	// counters, the groups or the sharer pool.
	s.Board = HomeBoard{}
	raw, _ := json.Marshal(s)
	for _, w := range []string{"Tokyo", "东京", "Frankfurt", "p1"} {
		if strings.Contains(string(raw), w) {
			t.Errorf("home.json mentions placeholder %q outside the board", w)
		}
	}
}

// 精选 cards: ★ ribbon, no grey pill, no plans or buy buttons.
func TestFeaturedCardRibbon(t *testing.T) {
	d := tabsFixture(t, 0)
	feat := true
	if err := d.UpdateListing("a.example.com", ListingUpdate{Featured: &feat}); err != nil {
		t.Fatal(err)
	}
	for lang, label := range map[string]string{"zh": "精选", "en": "Featured"} {
		page := mustRender(t, d, lang, RenderOpts{})
		track := page[strings.Index(page, `id="featured-track"`):strings.Index(page, `class="directory-search"`)]
		if !strings.Contains(track, `featured-card`) || !strings.Contains(track, `<span class="feat-ribbon"><span aria-hidden="true">★ </span>`+label+`</span>`) {
			t.Errorf("%s featured card lacks the ribbon", lang)
		}
		if strings.Contains(track, `<span class="badge">`+label) || strings.Contains(track, "购买") || strings.Contains(track, "badge-plan") {
			t.Errorf("%s featured card shows a pill, plan or buy button", lang)
		}
	}
}
