package directory

// placeholders.go — 「预告」 places on /network (Kris 2026-11-21, option A):
// regions the network plans to open, marked 「预告 · 即将上线」/"Coming soon":
// no online status, latency, seat counts, prices or buy button, likes or
// views; the card opens the 「到货通知」 signup. They sort after real nodes
// and never count in stats or revenue.
// Administrators edit the list (portal: /admin/directory/placeholders).

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"openwises/platform/internal/nodeconfig"
)

// PlaceholderSchema is the additive DDL (customer plane).
var PlaceholderSchema = []string{
	`CREATE TABLE IF NOT EXISTS network_placeholders(id TEXT PRIMARY KEY,city TEXT NOT NULL DEFAULT '',city_en TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL,ai TEXT NOT NULL DEFAULT '',position INTEGER NOT NULL DEFAULT 0,enabled INTEGER NOT NULL DEFAULT 1,created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS seat_watch(id TEXT PRIMARY KEY,uid TEXT NOT NULL,scope TEXT NOT NULL,lang TEXT NOT NULL DEFAULT 'zh',token TEXT NOT NULL,
    created INTEGER NOT NULL,last_mailed INTEGER NOT NULL DEFAULT 0,UNIQUE(uid,scope))`,
	`CREATE INDEX IF NOT EXISTS seat_watch_scope ON seat_watch(scope)`,
	`CREATE TABLE IF NOT EXISTS seat_watch_open(key TEXT PRIMARY KEY,open INTEGER NOT NULL,changed INTEGER NOT NULL)`,
}

// Placeholder is one 「预告」 place.
type Placeholder struct {
	ID, City, CityEn, Country, AI string
	Position                      int64
	Enabled                       bool
}

// Placeholders reads the list (enabled only when onlyEnabled), in order.
func Placeholders(db *sql.DB, onlyEnabled bool) []Placeholder {
	q := `SELECT id,city,city_en,country,ai,position,enabled FROM network_placeholders`
	if onlyEnabled {
		q += ` WHERE enabled=1`
	}
	rows, err := db.Query(q + ` ORDER BY position,country,city,id`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Placeholder
	for rows.Next() {
		var p Placeholder
		var en int64
		if rows.Scan(&p.ID, &p.City, &p.CityEn, &p.Country, &p.AI, &p.Position, &en) == nil {
			p.Enabled = en == 1
			out = append(out, p)
		}
	}
	return out
}

// PlaceholderName is the place in one language (country when the city is
// missing or written only in the other language).
func PlaceholderName(p Placeholder, en bool) string {
	city := strings.TrimSpace(p.City)
	if en {
		city = strings.TrimSpace(p.CityEn)
	}
	info := CountryInfoOf(p.Country)
	cname := info.Zh
	if en {
		cname = info.En
	}
	if city == "" {
		return cname
	}
	return city
}

// PlaceholderCode is the 「P01」 people can refer to (Kris 11-22): from the
// list position, never a real node number (those are 「#3」).
func PlaceholderCode(p Placeholder) string {
	if p.Position <= 0 {
		return "P"
	}
	return fmt.Sprintf("P%02d", p.Position)
}

// WatchURL is the notify page of a placeholder (or of a region/country).
func WatchURL(lang string, kv ...string) string {
	q := url.Values{"lang": {lang}}
	for i := 0; i+1 < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	return "/network/watch?" + q.Encode()
}

// placeholderCard renders one compact 「预告」 card: no status, latency,
// seats or price; the whole card opens the notify page.
func placeholderCard(p Placeholder, en bool) string {
	lang := map[bool]string{true: "en", false: "zh"}[en]
	// Kris 11-22 honesty rules: no status, latency, seat counts, prices or
	// buy button. 2026-11-29 card anatomy: chip, name and 「即将开放」;
	// country · planned agent; the 「开放时通知我」 text link at the foot.
	soon, notify, agentLabel := "即将开放", "开放时通知我", "计划提供 "
	if en {
		soon, notify, agentLabel = "Opening soon", "Notify me when it opens", "Planned: "
	}
	name := PlaceholderName(p, en)
	info := CountryInfoOf(p.Country)
	cname := info.Zh
	if en {
		cname = info.En
	}
	meta := `<span class="nc-country">` + esc(cname) + `</span>`
	if p.AI != "" {
		meta += `<span class="nc-sep" aria-hidden="true"> · </span><span class="node-ai">` + esc(agentLabel+p.AI) + `</span>`
	}
	href := esc(WatchURL(lang, "place", p.ID))
	// The P-code stays out of user-facing text (Kris 2026-11-29); it is in
	// the card's title for admins.
	return `<div class="node-card nc node-placeholder" data-placeholder="` + esc(p.ID) + `" title="` + esc(PlaceholderCode(p)) + `"><div class="nc-r1">` + CountryBadge(p.Country) +
		`<span class="node-title nc-title">` + esc(name) + `</span><span class="node-soon">` + soon + `</span></div>` +
		`<div class="nc-meta">` + meta + `</div>` +
		`<div class="nc-foot"><span class="node-full ow-link">` + notify + ` →</span></div>` +
		`<a class="node-visit-link" href="` + href + `" aria-label="` + esc(name+" · "+notify) + `"></a></div>`
}

// PlaceholderStyle is the card look (muted; tokens only).
const PlaceholderStyle = `.node-placeholder .node-ai{white-space:nowrap}.soon-title .ow-tip{margin-left:6px;vertical-align:middle;transform:scale(.85)}
.placeholder-section h3{margin:24px 0 8px}`

// The 「即将开放」 cards are part of the paged /network/ list (Render:
// after the real nodes, in 全部 and in their continent's tab).

// ContinentKnown reports whether key is a continent code.
func ContinentKnown(key string) bool { _, _, ok := ContinentName(key); return ok }

// ContinentLabel is the continent's name in one language.
func ContinentLabel(key string, en bool) string { return contName(key, en) }

// ContinentOf is the continent of a country code.
func ContinentOf(country string) string { return contOf(country) }

// NodeNumbersByDomain maps listed domains (lower case) to permanent node
// numbers, through the connector hostname and the directory link.
func (d *Directory) NodeNumbersByDomain() map[string]int64 {
	out := map[string]int64{}
	db := d.a.DB()
	for _, q := range []string{
		`SELECT lower(c.hostname),n.node_no FROM instance_connector_delivery c JOIN node_numbers n ON n.instance_id=c.instance_id`,
		`SELECT lower(p.domain),n.node_no FROM instance_directory_links l JOIN partner_sites p ON p.id=l.site_id JOIN node_numbers n ON n.instance_id=l.instance_id`,
	} {
		rows, err := db.Query(q)
		if err != nil {
			continue
		}
		for rows.Next() {
			var dom string
			var no int64
			if rows.Scan(&dom, &no) == nil && dom != "" {
				out[dom] = no
			}
		}
		rows.Close()
	}
	return out
}

// numberRows sets NodeNo on rows. A listed node with a linked instance
// but no number yet gets one now (-15x: every public link is
// /n/<no>-<slug>, so a listed node must have its number).
func (d *Directory) numberRows(rows []SiteRow) {
	nums := d.NodeNumbersByDomain()
	var linked map[string]string
	for i := range rows {
		dom := strings.ToLower(rows[i].Domain)
		rows[i].NodeNo = nums[dom]
		if rows[i].NodeNo > 0 {
			continue
		}
		if linked == nil {
			linked = d.InstanceByDomain()
		}
		if iid := linked[dom]; iid != "" {
			if n, err := nodeconfig.NodeNumber(context.Background(), d.a.DB(), iid, d.a.Now()); err == nil {
				rows[i].NodeNo, nums[dom] = n, n
			}
		}
	}
}

// NodeNoHTML is the small grey 「#123」.
func NodeNoHTML(no int64) string {
	if no <= 0 {
		return ""
	}
	return ` <span class="node-no">#` + strconv.FormatInt(no, 10) + `</span>`
}
