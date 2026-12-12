package directory

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/owui"
	"openwises/platform/internal/sitekit"
)

// CardHTML ports card_html (8c3ebe9: bare place title, one latency
// wording only, seat fragment inside the data row). badges is
// pre-composed by the caller; the directory itself passes none: cards
// never show plans or buy buttons (owner 2026-11-11), those live on the
// node detail page (/network/node/<host>), as does the joined date.
func CardHTML(row SiteRow, statusHTML, badges string, stats map[string][2]int64, csrf string, liked map[string]bool, filters map[string]bool, country, continent string, en bool, featured bool, placeCount int) string {
	return cardHTML(row, statusHTML, badges, stats, csrf, liked, filters, country, continent, en, featured, NodeLive{Online: true}, false, placeCount)
}

// cardHTML is CardHTML with the heartbeat state. The compact node card
// (Kris 2026-11-29, mock approved by the coordinator): row 1 the country
// chip, 「城市 #no」, a small ⌂ 「我的」 tag on the signed-in 使用者's own
// node (-15n: aria-current, a 1 px accent border, no glow) and the
// status dot; row 2 country · latency (「未测」 until this browser
// measured it; humane units, good/fair/slow colours); row 3 one seat
// badge; a small footer with the like icon button and the views count.
// The whole card links to the node page (same tab); no plans, no buy
// buttons. 精选 cards add the warm border and the ★ badge.
func cardHTML(row SiteRow, statusHTML, badges string, stats map[string][2]int64, csrf string, liked map[string]bool, filters map[string]bool, country, continent string, en bool, featured bool, live NodeLive, mine bool, placeCount int) string {
	offline := !live.Online
	if en && strings.TrimSpace(row.CityEn) != "" {
		row.City = strings.TrimSpace(row.CityEn)
	}
	title := CardTitle(row, en, placeCount)
	// Legacy status markup may carry its own explanatory paragraph; the
	// card keeps only the state itself.
	if noteAt := strings.LastIndex(statusHTML, `<p class="small muted">`); noteAt != -1 {
		if tail := statusHTML[noteAt:]; strings.Contains(tail, "Visitor latency") || strings.Contains(tail, "访客延迟") {
			statusHTML = statusHTML[:noteAt]
		}
	}
	pill, statusRest := "", statusHTML
	if strings.HasPrefix(statusHTML, `<div class="node-state"`) {
		if cut := strings.Index(statusHTML, "</div>"); cut != -1 {
			pill = statusHTML[:cut+6]
			statusRest = statusHTML[cut+6:]
		}
	}
	// The card shows the state word only (「离线」); the last heartbeat
	// stays in the pill title.
	if i := strings.Index(pill, "<span>"); i != -1 {
		if j := strings.Index(pill[i:], "</span>"); j != -1 {
			if k := strings.Index(pill[i+6:i+j], " · "); k != -1 {
				pill = pill[:i+6+k] + pill[i+j:]
			}
		}
	}
	info := CountryInfoOf(row.Country)
	cname := info.Zh
	if en {
		cname = info.En
	}
	// 「河内 #3」: the number in a quieter weight.
	titleHTML := esc(title)
	if i := strings.LastIndex(title, " #"); i > 0 {
		titleHTML = esc(title[:i]) + `<span class="nc-no">` + esc(title[i+1:]) + `</span>`
	} else if row.NodeNo > 0 {
		titleHTML += `<span class="nc-no">#` + strconv.FormatInt(row.NodeNo, 10) + `</span>`
	}
	// A sharer-chosen city is a name, never translated (i18n_leak skips it too).
	if RowPlace(row).Set() {
		titleHTML = `<span translate="no">` + titleHTML + `</span>`
	}
	st := stats[row.Domain]
	visits, likes := st[0], st[1]
	ret := ""
	if country != "" {
		ret += `<input type="hidden" name="country" value="` + esc(country) + `">`
	}
	if continent != "" {
		ret += `<input type="hidden" name="continent" value="` + esc(continent) + `">`
	}
	for _, k := range []string{"avail", "loc", "plan"} {
		if filters[k] {
			ret += `<input type="hidden" name="` + k + `" value="1">`
		}
	}
	hearts := `<svg class="nc-heart-o" viewBox="0 0 24 24" aria-hidden="true"><path d="M20.8 4.6a5.5 5.5 0 0 0-7.8 0L12 5.7l-1-1.1a5.5 5.5 0 0 0-7.8 7.8l1 1.1L12 21l7.8-7.5 1-1.1a5.5 5.5 0 0 0 0-7.8z"/></svg>`
	var likeHTML string
	if liked[row.Domain] {
		likeHTML = `<span class="like-btn liked" title="` + likedLabel(en) + `">` + hearts + `<span class="like-count">` + strconv.FormatInt(likes, 10) + `</span></span>`
	} else {
		likeHTML = `<form class="like-form" method="post" action="/network/like/` + likeKey(row) + `"><input type="hidden" name="csrf" value="` + esc(csrf) + `">` + ret + `<button class="like-btn" type="submit" aria-pressed="false" aria-label="` + likeActionLabel(en) + `">` + hearts + `<span class="like-count">` + strconv.FormatInt(likes, 10) + `</span></button></form>`
	}
	eye := `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg>`
	viewsLabel := "浏览"
	if en {
		viewsLabel = "Views"
	}
	promotionAttrs := ""
	if row.Promoted {
		label := "推广"
		if en {
			label = "Promoted"
		}
		badges += `<span class="badge promotion-badge">` + label + `</span>`
		promotionAttrs = ` data-promotion-seconds="` + strconv.FormatInt(row.PromotionValidFor, 10) + `"`
	}
	ribbon := ""
	if featured && !row.Promoted {
		label := "精选"
		if en {
			label = "Featured"
		}
		ribbon = `<span class="feat-ribbon"><span aria-hidden="true">★ </span>` + label + `</span>`
	}
	class := "node-card nc"
	if featured {
		class += " featured-card"
	}
	if offline {
		class += " node-offline"
	}
	mineHTML := ""
	if mine {
		label := "我的"
		if en {
			label = "Mine"
		}
		mineHTML = `<span class="nc-mine"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/></svg>` + label + `</span>`
		class += " my-node"
		promotionAttrs += ` aria-current="true"`
	}
	href := esc(RowURL(row, en))
	visitLink := `<a class="node-visit-link" href="` + href + `" aria-label="` + esc(RowLabel(row, map[bool]string{true: "en", false: "zh"}[en])) + `"></a>`
	meta := `<div class="nc-meta">`
	if RowPlace(row).Set() && row.Country != "ZZ" {
		meta += `<span class="nc-country">` + esc(cname) + `</span><span class="nc-sep" aria-hidden="true"> · </span>`
	}
	// An offline card shows as much as an online one (Kris 2026-11-29):
	// last seen in words instead of latency, 「暂停服务」 + 「共 N 席」 and
	// the joined date instead of the seats-left badge.
	lang := map[bool]string{true: "en", false: "zh"}[en]
	seatRow := cardSeatBadge(row, en)
	if offline {
		seen := "从未上线"
		if en {
			seen = "Never online"
		}
		if live.LastSeen > 0 {
			seen = "上次在线 " + owui.Ago(live.LastSeen, cardNow(), lang)
			if en {
				seen = "Last online " + owui.Ago(live.LastSeen, cardNow(), lang)
			}
		}
		meta += `<span class="nc-seen">` + esc(seen) + `</span>` + statusRest + `</div>`
		paused := "暂停服务"
		if en {
			paused = "Out of service"
		}
		seatRow = `<div class="nc-badges"><span class="node-seats nc-seat none">` + paused + `</span>`
		if total := cardSeatsTotal(row); total > 0 {
			seatRow += `<span class="nc-seat none">` + esc(owui.SeatsTotal(total, lang)) + `</span>`
		}
		if row.JoinedAt > 0 {
			joined := "加入 "
			if en {
				joined = "Joined "
			}
			seatRow += `<span class="nc-joined">` + joined + owui.Date(row.JoinedAt) + `</span>`
		}
		seatRow += `</div>`
	} else {
		meta += latencyFact(en) + statusRest + `</div>`
	}
	return `<div class="` + class + `"` + promotionAttrs + `>` + ribbon +
		`<div class="nc-r1">` + CountryBadge(row.Country) + `<span class="node-title nc-title">` + titleHTML + `</span>` + mineHTML + badges + pill +
		`<span class="node-probe" ` + probeAttr(row) + ` hidden></span></div>` + meta + seatRow +
		`<div class="nc-foot">` + likeHTML + `<span class="stat-views" title="` + viewsLabel + `">` + eye + `<span class="visit-count">` + strconv.FormatInt(visits, 10) + `</span></span></div>` + visitLink + `</div>`
}

// cardNow is the clock of the 「上次在线 …前」 line (tests override it).
var cardNow = func() int64 { return time.Now().Unix() }

// cardSeatsTotal is a node's seat count for the offline card (0 = unknown).
func cardSeatsTotal(row SiteRow) int64 {
	switch {
	case row.UseKnown && row.UseCap > 0:
		return row.UseCap
	case row.SeatsTotal > 0:
		return row.SeatsTotal
	}
	return 0
}

// likeKey is the /network/like/ target of a card: the node number
// (-15x), or the host of a legacy listing without one.
func likeKey(row SiteRow) string {
	if row.NodeNo > 0 {
		return strconv.FormatInt(row.NodeNo, 10)
	}
	return esc(row.Domain)
}

// RenderOpts carries Directory.render's parameters. Language is the
// explicit replacement for Python's locale contextvar: "en" or "zh".
type RenderOpts struct {
	Country         string
	Continent       string
	Filters         map[string]bool
	IncludeLanguage bool
	CSRF            string
	Liked           map[string]bool
	Show            int
	Q               string
	// No IP or geolocation chooses anything (-15n: the CF-IPCountry
	// GeoCountry input is gone). SavedContinent and SavedCountry (the
	// openwises_net_loc cookie) no longer choose the tab either: the
	// default is the portal's (account tab > subscribed node > 全部).
	SavedContinent string
	SavedCountry   string
	// Region is the ?region= tab: "all" (全部) or a continent key.
	Region string
	// Offset and Limit page the list after every filter, search and
	// sort (Limit 0 = Show); Offset applies to Fragment renders only.
	Offset, Limit int
	// Fragment returns only the page's card sections (paging.js).
	Fragment bool
	// DefaultTab shows the 「☆ 设为默认」 control after the tabs (Kris
	// 11-23). DefaultRegion is the signed-in account's saved tab ("" =
	// 全部); SignedIn makes the control post to the account, signed-out
	// visitors keep it in localStorage (network-default-tab.js).
	DefaultTab    bool
	DefaultRegion string
	SignedIn      bool
	// Highlight is the domain of the signed-in 使用者's subscribed node
	// when the portal chose the default view from it (-15n): that card
	// gets the my-node outline, aria-current and 「你的节点」.
	Highlight string
}

// MyNodeStyle marks the signed-in 使用者's own node card (-15n; emitted
// only when RenderOpts.Highlight is set).
const MyNodeStyle = `.my-node-badge{background:var(--openwises-primary,#0f766e);color:#fff}`

// DefaultTabPath takes the 「设为默认」 form (portal).
const DefaultTabPath = "/network/default-tab"

// NormalizeRegion is the stored form of a default tab: a known
// continent key, or "" for 全部 / anything else.
func NormalizeRegion(v string) string {
	if r := strings.ToUpper(strings.TrimSpace(v)); r != "" && ContinentKnown(r) {
		return r
	}
	return ""
}

// defaultTabHTML is the small 「☆ 设为默认」 / 「★ 默认」 control for
// the active tab (key "" = 全部).
func defaultTabHTML(key, saved, lang, csrf string, signedIn, en bool) string {
	set, on, tip := "☆ 设为默认", "★ 默认", "打开全球节点列表时先显示这个分组"
	if en {
		set, on, tip = "☆ Set as default", "★ Default", "Open the Global Nodes List on this tab"
	}
	isOn := key == saved
	label, dis, pressed := set, "", "false"
	if isOn {
		label, dis, pressed = on, " disabled", "true"
	}
	region := key
	if region == "" {
		region = RegionAll
	}
	si := "0"
	if signedIn {
		si = "1"
	}
	return `<form class="tab-default" method="post" action="` + DefaultTabPath + `" data-tab-default data-region="` + esc(region) + `" data-signed-in="` + si + `">` +
		`<input type="hidden" name="csrf" value="` + esc(csrf) + `"><input type="hidden" name="region" value="` + esc(region) + `"><input type="hidden" name="lang" value="` + esc(lang) + `">` +
		`<button type="submit" class="tab-default-btn" title="` + esc(tip) + `" aria-pressed="` + pressed + `" data-label-set="` + esc(set) + `" data-label-on="` + esc(on) + `"` + dis + `>` + esc(label) + `</button></form>`
}

func casefold(s string) string { return strings.ToLower(s) }

func contOf(code string) string { return CountryInfoOf(code).Continent }

func nameOf(code string, en bool) string {
	info := CountryInfoOf(code)
	if en {
		return info.En
	}
	return info.Zh
}

func contName(key string, en bool) string {
	zh, enName, _ := ContinentName(key)
	if en {
		return enName
	}
	return zh
}

func countLabel(n int, en bool) string {
	if en {
		if n == 1 {
			return "1 node"
		}
		return strconv.Itoa(n) + " nodes"
	}
	return strconv.Itoa(n) + " 个节点"
}

// PageSize is the default number of cards per /network/ page (Kris
// 11-22: server-side paging, 24 cards, infinite scroll in the browser).
const PageSize = 24

// RegionAll is the 「全部」 tab (?region=all).
const RegionAll = "all"

// AllURL is the 「全部」 tab link.
func AllURL(lang string, filters map[string]bool) string {
	return NetworkURL("", lang, "", filters) + "&region=" + RegionAll
}

// tabTip is the honest two-part tab text (Kris 11-22): 「0 在线 · 6 即将开放」;
// offline real nodes are named, never counted as online.
func tabTip(online, offline, soon int, en bool) string {
	if en {
		parts := []string{strconv.Itoa(online) + " online"}
		if offline > 0 {
			parts = append(parts, strconv.Itoa(offline)+" offline")
		}
		return strings.Join(append(parts, strconv.Itoa(soon)+" coming soon"), " · ")
	}
	parts := []string{strconv.Itoa(online) + " 在线"}
	if offline > 0 {
		parts = append(parts, strconv.Itoa(offline)+" 离线")
	}
	return strings.Join(append(parts, strconv.Itoa(soon)+" 即将开放"), " · ")
}

func soonLabel(n int, en bool) string {
	if en {
		return strconv.Itoa(n) + " coming soon"
	}
	return strconv.Itoa(n) + " 个即将开放"
}

// listGroup is one headed section of the paged list.
type listGroup struct {
	key, class, id, head string
	cards                []string
}

// pageGroups writes the cards [off, off+lim) of groups: a group whose
// first card falls before off continues the section the browser already
// shows (data-continued, no heading). It returns the end position.
func pageGroups(b *strings.Builder, groups []listGroup, off, lim int) int {
	pos, total := 0, 0
	for _, g := range groups {
		total += len(g.cards)
	}
	for _, g := range groups {
		n := len(g.cards)
		lo, hi := off-pos, off+lim-pos
		if lo < 0 {
			lo = 0
		}
		if hi > n {
			hi = n
		}
		if lo < hi {
			b.WriteString(`<section class="node-group` + g.class + `" data-group="` + esc(g.key) + `"`)
			if lo == 0 {
				if g.id != "" {
					b.WriteString(` id="` + g.id + `"`)
				}
				b.WriteString(`>` + g.head)
			} else {
				b.WriteString(` data-continued>`)
			}
			b.WriteString(`<div class="node-grid">` + strings.Join(g.cards[lo:hi], "") + `</div></section>`)
		}
		pos += n
	}
	end := off + lim
	if end > total {
		end = total
	}
	if end < off {
		end = off
	}
	return end
}

// Render ports Directory.render: search resolution, the 「全部」 and
// continent tabs, country chips, advanced filters, featured picks and
// the grouped listing, paged after every filter, search and sort
// (opts.Offset/opts.Limit; opts.Fragment returns only the page's cards
// for the browser's infinite scroll).
func (d *Directory) Render(lang string, opts RenderOpts) (string, error) {
	country := ""
	if opts.Country != "" {
		c, err := CountryCode(opts.Country)
		if err != nil {
			return "", err
		}
		country = c
	}
	continent := ""
	if opts.Continent != "" {
		continent = strings.ToUpper(opts.Continent)
		if _, _, ok := ContinentName(continent); !ok {
			continent = ""
		}
	}
	if continent == "" && opts.Region != "" && !strings.EqualFold(opts.Region, RegionAll) {
		if r := strings.ToUpper(opts.Region); ContinentKnown(r) {
			continent = r
		}
	}
	q := truncRunes(opts.Q, 60)
	en := lang == "en"
	show := opts.Show
	if show <= 0 {
		show = PageSize
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = show
	}
	offset := opts.Offset
	if offset < 0 || !opts.Fragment {
		// The full page always starts at the first card; the browser
		// fetches later pages as fragments.
		offset = 0
	}
	filters := opts.Filters
	if filters == nil {
		filters = map[string]bool{}
	}
	liked := opts.Liked
	if liked == nil {
		liked = map[string]bool{}
	}
	rows, err := d.Public()
	if err != nil {
		return "", err
	}
	// Online status by instance heartbeat (owner 2026-11-11); the old
	// directory_signals evidence no longer drives the card state.
	live := d.Liveness()
	// Kris 11-22: a node whose location is still unset (country ZZ, no
	// city, no time zone hint) is listed too, in its own 「位置未设置」
	// group (全部 and 其他地区 only).
	d.applySeatsLeft(rows)
	d.numberRows(rows)
	// Never-online nodes are hidden on the public list (B2) once the
	// assembly turns it on; fixtures without heartbeats keep them.
	if d.HideNeverOnline {
		kept := rows[:0]
		for _, x := range rows {
			if live[x.Domain].LastSeen > 0 {
				kept = append(kept, x)
			}
		}
		rows = kept
	}
	var body strings.Builder
	if opts.IncludeLanguage {
		body.WriteString(LanguageSwitch(country, continent, filters, lang))
	}
	body.WriteString(`<h1 class="sr-only">` + uiText(lang, "全球节点列表") + `</h1>`)
	toggled := make([]SiteRow, 0, len(rows))
	for _, x := range rows {
		if filters["loc"] && x.Country == "ZZ" && strings.TrimSpace(x.City) == "" {
			continue
		}
		if filters["plan"] && strings.TrimSpace(x.Plan) == "" {
			continue
		}
		if filters["avail"] && !live[x.Domain].Online {
			continue
		}
		toggled = append(toggled, x)
	}
	rows = toggled
	var unlocated []SiteRow
	{
		kept := rows[:0:0]
		for _, x := range rows {
			if Unlocated(x.Country, x.City) {
				unlocated = append(unlocated, x)
				continue
			}
			kept = append(kept, x)
		}
		rows = kept
	}
	stats, err := d.Stats()
	if err != nil {
		return "", err
	}

	resolveSearch := func(text string) (string, string, string, bool) {
		qn := casefold(strings.TrimSpace(text))
		if qn == "" {
			return "", "", "", false
		}
		present := map[string]int{}
		var presentOrder []string
		for _, x := range rows {
			if _, ok := present[x.Country]; !ok {
				presentOrder = append(presentOrder, x.Country)
			}
			present[x.Country]++
		}
		var exact []string
		for _, c := range presentOrder {
			info := CountryInfoOf(c)
			if casefold(c) == qn || casefold(info.Zh) == qn || casefold(info.En) == qn {
				exact = append(exact, c)
			}
		}
		if len(exact) == 0 {
			for _, c := range presentOrder {
				info := CountryInfoOf(c)
				if strings.Contains(casefold(info.Zh), qn) || strings.Contains(casefold(info.En), qn) {
					exact = append(exact, c)
				}
			}
		}
		if len(exact) > 0 {
			sort.SliceStable(exact, func(i, j int) bool {
				a, b := exact[i], exact[j]
				if present[a] != present[b] {
					return present[a] > present[b]
				}
				if casefold(nameOf(a, en)) != casefold(nameOf(b, en)) {
					return casefold(nameOf(a, en)) < casefold(nameOf(b, en))
				}
				return a < b
			})
			code := exact[0]
			return contOf(code), code, "", true
		}
		cities := map[string][]SiteRow{}
		var cityOrder []string
		for _, x := range rows {
			city := strings.TrimSpace(x.City)
			if city == "" {
				continue
			}
			if strings.Contains(casefold(city), qn) || strings.Contains(casefold(x.CityEn), qn) {
				if _, ok := cities[city]; !ok {
					cityOrder = append(cityOrder, city)
				}
				cities[city] = append(cities[city], x)
			}
		}
		if len(cities) > 0 {
			sort.SliceStable(cityOrder, func(i, j int) bool {
				a, b := cityOrder[i], cityOrder[j]
				if len(cities[a]) != len(cities[b]) {
					return len(cities[a]) > len(cities[b])
				}
				return casefold(a) < casefold(b)
			})
			city := cityOrder[0]
			byCountry := map[string]int{}
			var bcOrder []string
			for _, x := range cities[city] {
				if _, ok := byCountry[x.Country]; !ok {
					bcOrder = append(bcOrder, x.Country)
				}
				byCountry[x.Country]++
			}
			sort.SliceStable(bcOrder, func(i, j int) bool {
				a, b := bcOrder[i], bcOrder[j]
				if byCountry[a] != byCountry[b] {
					return byCountry[a] > byCountry[b]
				}
				return a < b
			})
			code := bcOrder[0]
			return contOf(code), code, city, true
		}
		return "", "", "", false
	}

	selected, locatedCity, active := "", "", ""
	searchMissed := false
	if q != "" {
		if a, s, city, ok := resolveSearch(q); ok {
			active, selected, locatedCity = a, s, city
		} else {
			searchMissed = true
		}
	}
	// 「全部」 is the default tab (Kris 11-22): no continent, country or
	// matched search means every node worldwide (?region=all).
	allView := false
	if active == "" {
		switch {
		case continent != "":
			active = continent
			selected = country
		case country != "":
			active = contOf(country)
			selected = country
		default:
			allView = true
		}
	}
	anyToggle := filters["avail"] || filters["loc"] || filters["plan"]
	// 「预告」 places are not nodes: never in a search or under an
	// availability/location/plan filter.
	var places []Placeholder
	if q == "" && !anyToggle {
		places = Placeholders(d.a.DB(), true)
	}
	var scope []SiteRow
	for _, x := range rows {
		if allView || contOf(x.Country) == active {
			scope = append(scope, x)
		}
	}
	scopeCount := map[string]int{}
	var presentCountries []string
	seenCountry := map[string]bool{}
	for _, x := range scope {
		scopeCount[x.Country]++
		if !seenCountry[x.Country] {
			seenCountry[x.Country] = true
			presentCountries = append(presentCountries, x.Country)
		}
	}
	sort.SliceStable(presentCountries, func(i, j int) bool {
		a, b := presentCountries[i], presentCountries[j]
		if scopeCount[a] != scopeCount[b] {
			return scopeCount[a] > scopeCount[b]
		}
		if (a == "ZZ") != (b == "ZZ") {
			return b == "ZZ"
		}
		if casefold(nameOf(a, en)) != casefold(nameOf(b, en)) {
			return casefold(nameOf(a, en)) < casefold(nameOf(b, en))
		}
		return a < b
	})

	langValue := "zh"
	if en {
		langValue = "en"
	}
	var search strings.Builder
	search.WriteString(`<form class="directory-search" method="get" action="/network/" role="search"><input type="hidden" name="lang" value="` + langValue + `">`)
	for _, k := range []string{"avail", "loc", "plan"} {
		if filters[k] {
			search.WriteString(`<input type="hidden" name="` + k + `" value="1">`)
		}
	}
	placeholder := "搜索国家或城市，如：越南 / 河内"
	aria := "搜索国家或城市"
	btn := "搜索"
	if en {
		placeholder = "Search country or city, e.g. Vietnam / Hanoi"
		aria = "Search country or city"
		btn = "Search"
	}
	search.WriteString(`<input class="directory-search-input" type="search" name="q" value="` + esc(q) + `" placeholder="` + placeholder + `" aria-label="` + aria + `"><button class="directory-search-btn" type="submit">` + btn + `</button></form>`)
	if searchMissed {
		if en {
			search.WriteString(`<p class="search-miss muted">No country or city matches “` + esc(q) + `”.</p>`)
		} else {
			search.WriteString(`<p class="search-miss muted">未找到与「` + esc(q) + `」匹配的国家或城市。</p>`)
		}
	}

	var chips strings.Builder
	byContinentLabel := "按大洲"
	if en {
		byContinentLabel = "By Continent"
	}
	// Tabs (Kris 11-22): 「全部」 first; each badge counts real nodes plus
	// 「预告」 places, the tooltip says which is which; 「其他地区」 only
	// when it holds something.
	tab := func(label, href string, isActive bool, online, offline, soon int) {
		activeClass, selectedAttr := "", "false"
		if isActive {
			activeClass = " active"
			selectedAttr = "true"
		}
		tip := tabTip(online, offline, soon, en)
		sep := "，"
		if en {
			sep = ", "
		}
		chips.WriteString(`<a class="continent-tab` + activeClass + `" role="tab" aria-selected="` + selectedAttr + `" href="` + esc(href) + `" title="` + esc(tip) + `" aria-label="` + esc(label+sep+tip) + `">` + esc(label) + ` <span class="chip-count">` + strconv.Itoa(online+offline+soon) + `</span></a>`)
	}
	liveSplit := func(list []SiteRow) (int, int) {
		on := 0
		for _, x := range list {
			if live[x.Domain].Online {
				on++
			}
		}
		return on, len(list) - on
	}
	chips.WriteString(`<nav class="continent-tabs" role="tablist" aria-label="` + byContinentLabel + `">`)
	{
		on, off := liveSplit(append(append([]SiteRow{}, rows...), unlocated...))
		tab(map[bool]string{true: "All", false: "全部"}[en], AllURL(lang, filters), allView, on, off, len(places))
	}
	for _, c := range Continents {
		var real []SiteRow
		for _, x := range rows {
			if contOf(x.Country) == c.Key {
				real = append(real, x)
			}
		}
		// -18: unlocated nodes are in no region tab (全部 only).
		soon := 0
		for _, p := range places {
			if contOf(p.Country) == c.Key {
				soon++
			}
		}
		if c.Key == "OT" && len(real)+soon == 0 && active != "OT" {
			continue
		}
		on, off := liveSplit(real)
		tab(contName(c.Key, en), NetworkURL("", lang, c.Key, filters), !allView && active == c.Key, on, off, soon)
	}
	byCountryLabel := "按国家 | 地区"
	if en {
		byCountryLabel = "By Country | Region"
	}
	chips.WriteString(`</nav>`)
	// The default-tab control sits inline at the end of the country
	// chip row (it used to sit alone on its own line under the continent
	// tabs at phone width).
	defaultTab := ""
	if opts.DefaultTab && !opts.Fragment {
		key := ""
		if !allView {
			key = active
		}
		defaultTab = (defaultTabHTML(key, NormalizeRegion(opts.DefaultRegion), langValue, opts.CSRF, opts.SignedIn, en) +
			`<style>.openwises-directory-page .tab-default{margin:0 0 0 4px;flex:0 0 auto}.openwises-directory-page .tab-default-btn{font:inherit;font-size:var(--openwises-font-small,13px);background:none;border:0;padding:2px 4px;color:var(--openwises-link,#0871b2);cursor:pointer;min-height:0;width:auto;box-shadow:none}.openwises-directory-page .tab-default-btn:disabled{color:var(--openwises-muted,#355970);cursor:default}</style><script src="/network/default-tab.js" defer></script>`)
	}
	// 「★ 默认」 sits right after the active tab, inside the tab row (an
	// orphan line under the country chips at phone width before).
	if defaultTab != "" {
		cur := chips.String()
		if j := strings.Index(cur, `class="continent-tab active"`); j >= 0 {
			if k := strings.Index(cur[j:], `</a>`); k >= 0 {
				at := j + k + len(`</a>`)
				chips.Reset()
				chips.WriteString(cur[:at] + defaultTab + cur[at:])
				defaultTab = ""
			}
		}
	}
	chips.WriteString(`<div class="chip-row"><span class="chip-label">` + byCountryLabel + `</span>`)
	allClass := ""
	if selected == "" {
		allClass = " active"
	}
	allHref := NetworkURL("", lang, active, filters)
	if allView {
		allHref = AllURL(lang, filters)
	}
	chips.WriteString(`<a class="chip` + allClass + `" href="` + esc(allHref) + `">` + uiText(lang, "全部地区") + `</a>`)
	for _, code := range presentCountries {
		label := ""
		if code == "ZZ" {
			if en {
				label = "Other regions"
			} else {
				label = "其他地区"
			}
		} else {
			label = esc(nameOf(code, en))
		}
		chipClass := ""
		if selected == code {
			chipClass = " active"
		}
		chips.WriteString(`<a class="chip` + chipClass + `" href="` + esc(NetworkURL(code, lang, contOf(code), filters)) + `">` + label + ` <span class="chip-count">` + strconv.Itoa(scopeCount[code]) + `</span></a>`)
	}
	advLabel := "高级过滤"
	if en {
		advLabel = "Advanced Filters"
	}
	chips.WriteString(defaultTab + `</div><div class="chip-row advanced-row"><span class="chip-label">` + advLabel + `</span>`)
	for _, f := range []struct{ key, enLabel, zhLabel string }{
		{"avail", "Available Only", "只看可用"},
		{"loc", "With Location", "有位置"},
		{"plan", "With Plan", "有套餐"},
	} {
		on := filters[f.key]
		flipped := map[string]bool{}
		for k, v := range filters {
			flipped[k] = v
		}
		flipped[f.key] = !on
		chipClass := ""
		if on {
			chipClass = " active"
		}
		label := f.zhLabel
		if en {
			label = f.enLabel
		}
		href := NetworkURL(selected, lang, active, flipped)
		if allView {
			href = AllURL(lang, flipped)
		}
		chips.WriteString(`<a class="chip` + chipClass + `" href="` + esc(href) + `">` + label + `</a>`)
	}
	chips.WriteString(`</div>`)

	var shown []SiteRow
	for _, x := range scope {
		if selected != "" && x.Country != selected {
			continue
		}
		if locatedCity != "" && strings.TrimSpace(x.City) != locatedCity {
			continue
		}
		shown = append(shown, x)
	}
	shownCounts := placeCounts(shown)
	allCounts := placeCounts(rows)

	// Cards carry no plan badges or buy links (owner 2026-11-11): plans
	// and 「购买」 are on the node detail page only.
	renderCard := func(row SiteRow, counts map[[2]string]int) string {
		stHTML := live[row.Domain].statusPill(en)
		mine := opts.Highlight != "" && strings.EqualFold(row.Domain, opts.Highlight)
		return cardHTML(row, stHTML, "", stats, opts.CSRF, liked, filters, selected, active, en, false, live[row.Domain], mine,
			counts[[2]string{row.Country, strings.TrimSpace(row.City)}])
	}

	// The paged list (Kris 11-22): real nodes in region order, then
	// 「位置未设置」, then the 「即将开放」 places; paging runs after every
	// filter, search and sort, so a continent tab pages the same way.
	var groups []listGroup
	realTotal := 0
	{
		for _, cg := range countryGroups(shown, en) {
			code := cg.code
			g := listGroup{key: "c-" + code}
			for _, row := range cg.rows {
				g.cards = append(g.cards, renderCard(row, shownCounts))
			}
			countryTitle := esc(nameOf(code, en))
			if code == "ZZ" {
				countryTitle = map[bool]string{true: "Other regions", false: "其他地区"}[en]
			}
			g.head = `<h3 class="country-title">` + countryTitle + `<span class="section-count">` + esc(countLabel(len(g.cards), en)) + `</span></h3>`
			realTotal += len(g.cards)
			groups = append(groups, g)
		}
	}
	if len(unlocated) > 0 && allView && selected == "" && locatedCity == "" && q == "" {
		sortUnlocated(unlocated)
		g := listGroup{key: "unset", id: "location-not-set"}
		for _, row := range unlocated {
			g.cards = append(g.cards, renderCard(row, shownCounts))
		}
		g.head = `<h3 class="country-title">` + map[bool]string{true: "Location not set", false: "位置未设置"}[en] + `<span class="section-count">` + esc(countLabel(len(g.cards), en)) + `</span></h3>`
		realTotal += len(g.cards)
		groups = append(groups, g)
	}
	soonNote := map[bool]string{true: "Nodes are being prepared here; people on the notify list hear first.", false: "这些地区正在准备节点，开放后会通知加入通知清单的用户。"}[en]
	var soonCards []string
	for _, p := range places {
		switch {
		case allView:
		case selected != "":
			if p.Country != selected {
				continue
			}
		case contOf(p.Country) != active:
			continue
		}
		soonCards = append(soonCards, placeholderCard(p, en))
	}
	if len(soonCards) > 0 {
		g := listGroup{key: "soon", class: " placeholder-section", id: "coming-soon", cards: soonCards}
		if realTotal > 0 {
			tip := sitekit.HelpTip(langValue, map[bool]string{true: "These places have no node yet. They are listed so you can be told when seats open; they are not counted anywhere.", false: "这些地区还没有节点，列出来是为了在开放时通知你，不计入任何统计。"}[en]+" "+soonNote)
			// 「即将开放 · 26」 with the help as a small icon (2026-11-29).
			g.head = `<h3 class="country-title soon-title">` + map[bool]string{true: "Coming soon", false: "即将开放"}[en] + ` · ` + strconv.Itoa(len(soonCards)) + tip + `</h3>` // c91: the note sits behind the ?
		}
		groups = append(groups, g)
	}
	total := realTotal + len(soonCards)

	pageQS := func() string {
		qs := "lang=" + langValue
		if allView {
			qs += "&region=" + RegionAll
		}
		if selected != "" {
			qs += "&country=" + esc(selected)
		}
		if active != "" {
			qs += "&continent=" + esc(active)
		}
		if q != "" {
			qs += "&q=" + esc(quoteStrict(q))
		}
		for _, k := range []string{"avail", "loc", "plan"} {
			if filters[k] {
				qs += "&" + k + "=1"
			}
		}
		return qs
	}
	shownLine := func(n, m int) string {
		if en {
			return "Showing " + strconv.Itoa(n) + " of " + strconv.Itoa(m)
		}
		return "已显示 " + strconv.Itoa(n) + " / 共 " + strconv.Itoa(m)
	}
	if opts.Fragment {
		var frag strings.Builder
		end := pageGroups(&frag, groups, offset, limit)
		return `<div data-page-fragment data-shown="` + strconv.Itoa(end) + `" data-total="` + strconv.Itoa(total) + `">` + frag.String() + `</div>`, nil
	}

	// Featured picks (admin-pushed slot), af4faae placement: built
	// here and emitted at the very top of the page, above the search
	// box. Shown on every browsing view; hidden only while text
	// searching or when an advanced filter is on.
	strip := ""
	if q == "" && !anyToggle {
		var picks []SiteRow
		for _, r := range rows {
			// Offline nodes are never featured (owner 2026-11-11).
			if r.Featured != 0 && live[r.Domain].Online {
				picks = append(picks, r)
			}
		}
		if len(picks) > 0 {
			sort.SliceStable(picks, func(i, j int) bool {
				if picks[i].Promoted != picks[j].Promoted {
					return picks[i].Promoted
				}
				if picks[i].Promoted && picks[i].PromotionOrdinal != picks[j].PromotionOrdinal {
					return picks[i].PromotionOrdinal < picks[j].PromotionOrdinal
				}
				return picks[i].Domain < picks[j].Domain
			})
			title := "精选节点"
			sub := "推广展示已明确标注"
			if en {
				title = "Featured nodes"
				sub = "Promoted placements are labeled"
			}
			// Carousel arrows only make sense with more than one
			// pick; a single pick renders no nav at all (Kris
			// 2026-11-05: arrows overlapped the head text and are
			// meaningless when there is nothing to page through).
			nav := ""
			if len(picks) > 1 {
				nav = `<span class="featured-nav"><button type="button" class="feat-btn" data-dir="-1" aria-label="` + carouselLabel(en, false) + `">‹</button><button type="button" class="feat-btn" data-dir="1" aria-label="` + carouselLabel(en, true) + `">›</button></span>`
			}
			strip += `<div class="featured-head"><h2 class="featured-title">` + title + `</h2><span class="featured-sub">` + sub + `</span>` + nav + `</div><div class="featured-track" id="featured-track">`
			for _, row := range picks {
				stHTML := live[row.Domain].statusPill(en)
				strip += CardHTML(row, stHTML, "", stats, opts.CSRF, liked, filters, selected, active, en, true,
					allCounts[[2]string{row.Country, strings.TrimSpace(row.City)}])
			}
			strip += `</div>`
		}
	}
	intro, introTip := "每个节点都是开箱即用的 AI 工作台，按月固定价。", "用 OpenWises 桌面端打开云端工作区，工具已装好。选一个在线节点，进入节点页查看套餐。"
	tipLang := "zh"
	if en {
		intro, introTip, tipLang = "Every node is a ready-to-use AI workbench at a fixed monthly price.", "Open its cloud workspace in the OpenWises desktop app; the tools are preinstalled. Pick an online node and open its page to see the plans.", "en"
	}
	body.WriteString(sitekit.HelpTipStyle + `<p class="network-intro muted" style="margin:0 0 20px">` + esc(intro) + ` ` + strings.Replace(sitekit.HelpTipMore(tipLang, introTip, "/help/start"), ` target="_blank" rel="noopener"`, "", 1) + `</p>`)
	body.WriteString(strip + search.String() + chips.String() + `<style>` + StatusStyle + LiveStyle + CompactCardStyle + FeaturedCardStyle + `.promotion-badge{background:var(--openwises-primary,#0f766e);color:#fff}.network-latency-results[hidden],.network-geographic-results[hidden]{display:none!important}.openwises-directory-page .chip-row.advanced-row{padding-bottom:0}.openwises-directory-page .node-sort-controls{margin:0}.openwises-directory-page .continent-tab.active .chip-count{background:var(--openwises-primary-text,#15384a);color:#fff}.openwises-directory-page .chip-label{white-space:nowrap}.openwises-directory-page .node-sort-controls .chip{font-family:inherit;line-height:inherit;height:auto;min-height:0;width:auto;cursor:pointer;box-shadow:none}.openwises-directory-page .network-help{margin:12px 0 32px}.openwises-directory-page .node-cc{display:inline-block;margin-right:6px;padding:0 6px;border:1px solid var(--openwises-line,#e8e2d9);border-radius:6px;font-size:var(--openwises-font-small);line-height:1.5;font-weight:600;color:var(--openwises-muted-soft);vertical-align:middle}.openwises-directory-page .empty-note{font-size:var(--openwises-font-small)}</style><script src="/network/status.js" defer></script><script src="/network/paging.js" defer></script>`)
	if opts.Highlight != "" {
		body.WriteString(`<style>` + MyNodeStyle + `</style>`)
	}
	sortLabel, defaultLabel, latencyLabel, refreshLabel, note := "排序", "地区顺序", "本页访客延迟", "重新测量", "延迟仅代表此浏览器最近 60 秒的实测；未测、检测失败和离线节点排后。"
	if en {
		sortLabel, defaultLabel, latencyLabel, refreshLabel, note = "Sort", "Region order", "Visitor latency on this page", "Measure again", "Latency uses this browser's measurements from the last 60 seconds; unmeasured, unreachable and offline nodes follow measured online nodes."
	}
	// Sort row uses the same label and chip sizes as 「高级过滤」; the
	// latency note is small helper text like 「推广展示已明确标注」.
	body.WriteString(`<div class="chip-row advanced-row node-sort-controls"><span class="chip-label" id="node-sort-label">` + sortLabel + `</span><select class="chip" data-node-sort aria-labelledby="node-sort-label"><option value="default">` + defaultLabel + `</option><option value="latency">` + latencyLabel + `</option></select><button type="button" class="chip" data-latency-refresh>` + refreshLabel + `</button><span class="sr-only" role="status" aria-live="polite" data-latency-sort-status></span>` + sitekit.HelpTip(map[bool]string{true: "en", false: "zh"}[en], note) + `</div><div class="network-geographic-results" data-latency-groups>`)

	viewName := map[bool]string{true: "All", false: "全部"}[en]
	if !allView {
		viewName = contName(active, en)
	}
	switch {
	case realTotal > 0:
		count := countLabel(realTotal, en)
		if len(soonCards) > 0 {
			count += " · " + soonLabel(len(soonCards), en)
		}
		body.WriteString(`<h2 class="continent-title">` + esc(viewName) + `<span class="section-count">` + esc(count) + `</span></h2>`)
	case len(soonCards) > 0:
		// Only 「预告」 places here (Kris 11-22): the cards follow the
		// heading directly, no empty-region box.
		name := viewName
		if selected != "" {
			name = nameOf(selected, en)
		}
		body.WriteString(sitekit.HelpTipStyle + `<h2 class="continent-title">` + esc(name+" · "+soonLabel(len(soonCards), en)) + sitekit.HelpTip(langValue, soonNote) + `</h2>`) // c91
	default:
		// An empty region gets the normal section heading scale.
		body.WriteString(`<h3 class="country-title">` + esc(viewName) + `<span class="section-count">` + esc(countLabel(0, en)) + `</span></h3>`)
	}
	if len(soonCards) > 0 {
		body.WriteString(`<style>` + PlaceholderStyle + `</style>` + sitekit.HelpTipStyle)
	}
	body.WriteString(`<div class="node-page-list" data-page-list>`)
	end := pageGroups(&body, groups, 0, limit)
	body.WriteString(`</div>`)
	if realTotal == 0 {
		var recs []SiteRow
		if selected != "" {
			var pool []SiteRow
			for _, x := range scope {
				if x.Country != selected {
					pool = append(pool, x)
				}
			}
			sort.SliceStable(pool, func(i, j int) bool {
				ai := !live[pool[i].Domain].Online
				aj := !live[pool[j].Domain].Online
				if ai != aj {
					return !ai
				}
				return pool[i].Domain < pool[j].Domain
			})
			if len(pool) > 6 {
				pool = pool[:6]
			}
			recs = pool
		}
		switch {
		case len(recs) > 0:
			note := "「" + nameOf(selected, en) + "」暂无可展示的节点，下面是邻近地区的可用节点："
			nearTitle := "邻近地区可用节点"
			if en {
				note = nameOf(selected, en) + " has no nodes to show yet. Available nodes in nearby regions:"
				nearTitle = "Available nodes nearby"
			}
			if len(soonCards) > 0 {
				note = map[bool]string{true: "Available nodes in nearby regions:", false: "邻近地区的可用节点："}[en]
			}
			body.WriteString(`<p class="empty-note muted">` + note + `</p><h3 class="nearby-title">` + nearTitle + `</h3><div class="node-grid">`)
			for _, row := range recs {
				body.WriteString(renderCard(row, shownCounts))
			}
			body.WriteString(`</div>`)
		case len(soonCards) > 0:
			// Placeholders only: no empty box (Kris 11-22).
		case !anyToggle:
			msg := "这个地区还没有节点"
			if en {
				msg = "No nodes in this region yet"
			}
			body.WriteString(`<p class="empty-note muted">` + msg + `</p>`)
		default:
			msg := "没有符合当前筛选的节点。"
			if en {
				msg = "No nodes match the selected filters."
			}
			body.WriteString(`<p class="empty-note muted">` + msg + `</p>`)
		}
	}
	body.WriteString(`</div><div class="node-grid network-latency-results" data-latency-results hidden></div>`)
	if end < total {
		// No-JS / accessibility fallback: 「加载更多」 reloads with more
		// cards (?show=N); paging.js fetches the next page instead and
		// keeps ?show= in the address bar, so links and Back work.
		loadLabel := "加载更多"
		if en {
			loadLabel = "Load more"
		}
		body.WriteString(`<div class="load-more" data-load-more data-shown="` + strconv.Itoa(end) + `" data-total="` + strconv.Itoa(total) + `" data-page-size="` + strconv.Itoa(PageSize) + `"><a class="button outline" data-load-more-link href="` + esc("/network/?"+pageQS()+"&show="+strconv.Itoa(end+PageSize)) + `">` + loadLabel + `</a><p class="small muted" data-page-status aria-live="polite">` + shownLine(end, total) + `</p></div>`)
	}
	return body.String(), nil
}

// quoteStrict mirrors urllib.parse.quote(s, safe=”): percent-encode
// every byte outside the unreserved set.
func quoteStrict(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '_' || c == '.' || c == '-' || c == '~':
			b.WriteByte(c)
		default:
			b.WriteString("%")
			const hexd = "0123456789ABCDEF"
			b.WriteByte(hexd[c>>4])
			b.WriteByte(hexd[c&15])
		}
	}
	return b.String()
}

// Localized directory labels (#35, #38).
func likedLabel(en bool) string {
	if en {
		return "Liked"
	}
	return "已点赞"
}

func likeActionLabel(en bool) string {
	if en {
		return "Like this node"
	}
	return "为此节点点赞"
}

func carouselLabel(en, next bool) string {
	switch {
	case en && next:
		return "Next"
	case en:
		return "Previous"
	case next:
		return "下一项"
	default:
		return "上一项"
	}
}
