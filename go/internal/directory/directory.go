// Package directory ports website/regional_directory.py,
// website/directory_status.py, website/directory_status_ui.py and
// website/instance_directory.py (Python baseline: Gitea main a0e6dd2).
//
// The Python request-local language (locale_ui contextvar) is an
// explicit parameter throughout, following the sitekit precedent.
package directory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"modernc.org/sqlite"

	"openwises/platform/internal/bans"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodeplace"
	"openwises/platform/internal/sitekit"
)

// AccountsPort is the slice of the portal accounts store the directory
// uses (Python: Accounts.db / Accounts.now / Accounts.account).
type AccountsPort interface {
	DB() *sql.DB
	Now() int64
	AccountExists(uid string) bool
}

// SiteRow is one partner_sites projection. Public rows carry exactly the
// fields Python's Directory.public selects; AllSites/Mine fill the rest.
type SiteRow struct {
	// NodeNo is the node's permanent number (0 = not known yet).
	NodeNo                                             int64
	ID                                                 string
	Owner                                              string
	Domain                                             string
	Country                                            string
	City                                               string
	CityEn                                             string
	Plan                                               string
	Featured                                           int64
	Promoted                                           bool
	PromotionOrdinal, PromotionEnds, PromotionValidFor int64
	Enabled                                            int64
	Deployed                                           int64
	JoinedAt                                           int64

	// Seat inventory (main 8c3ebe9): Public selects total/used/cap;
	// AllSites also selects verified. ReportedAt is written by
	// ReportSeats and never selected by the Python queries.
	SeatsTotal    int64
	SeatsUsed     int64
	SeatsCap      int64
	SeatsVerified int64
	SeatsReported int64

	// Left is the node's one 「剩余 N 席」 figure (applySeatsLeft; never
	// selected from the database). LeftSet false: fall back to
	// EffectiveSeats. LeftKnown false: no seat inventory to show.
	Left               int64
	LeftSet, LeftKnown bool

	// Use is 「已用 U / 共 C 席」 (Kris 11-22): Used = the node's active
	// users, Cap = min(4 × Claude Max, sum of capped plan seats). Set by
	// applySellable; UseKnown false = not computed. NoSale: nothing can
	// be bought on the centre now.
	UseUsed, UseCap int64
	// UseReserved: seats a pending gift holds (batch 4).
	UseReserved      int64
	UseKnown, NoSale bool

	// LocationAuto: Country / City come from the node's time zone hint
	// (tzplace.go), not from the owner. -18: only a suggestion on the
	// owner's location form (MineLocated), never on a public row.
	LocationAuto bool
	// LocationLatency: the LocationAuto city is the latency suggestion
	// (latency_suggest.go), not the time zone city.
	LocationLatency bool

	// CityID is the node's city of the canonical list (-18 nodeplace;
	// "" = none: a legacy listing text or no location at all).
	CityID string

	// DisplayName is never selected by the Python directory queries; it
	// exists so card titles can honor an owner display name when a
	// caller supplies one (Python card_title reads row['display_name']).
	DisplayName string
}

// Continents in display order (Python CONTINENTS).
var Continents = []struct {
	Key, Zh, En string
}{
	{"AS", "亚洲", "Asia"},
	{"NA", "北美洲", "North America"},
	{"EU", "欧洲", "Europe"},
	{"SA", "南美洲", "South America"},
	{"OC", "大洋洲", "Oceania"},
	{"AF", "非洲", "Africa"},
	{"OT", "其他地区", "Other regions"},
}

// ContinentName returns the (zh, en) names for a continent key.
func ContinentName(key string) (string, string, bool) {
	for _, c := range Continents {
		if c.Key == key {
			return c.Zh, c.En, true
		}
	}
	return "", "", false
}

// CountryInfoOf ports country_info: ZZ and unlisted-code fallbacks.
func CountryInfoOf(code string) CountryInfo {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "ZZ" {
		return CountryInfo{"OT", "位置未设置", "Location not set"}
	}
	if info, ok := Countries[code]; ok {
		return info
	}
	return CountryInfo{"OT", code, code}
}

// CountryBadge is the small two-letter country badge of a node card
// ("" for ZZ / unlisted codes): the only country mark on a card.
func CountryBadge(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if _, ok := Countries[code]; !ok {
		return ""
	}
	return `<span class="node-cc" aria-hidden="true">` + code + `</span>`
}

// FlagEmoji ports flag_emoji: no flag for ZZ or unlisted codes.
func FlagEmoji(code string) string {
	if _, ok := Countries[code]; !ok {
		return ""
	}
	out := ""
	for _, ch := range code {
		out += string(rune(0x1F1E6 + (ch - 65)))
	}
	return out
}

// CountryOptions ports country_options: grouped <option> markup in
// continent display order, members sorted by display name.
func CountryOptions(selected string, en bool) string {
	var b strings.Builder
	nameOf := func(info CountryInfo) string {
		if en {
			return info.En
		}
		return info.Zh
	}
	for _, cont := range Continents {
		var members []string
		for code, info := range Countries {
			if info.Continent == cont.Key {
				members = append(members, code)
			}
		}
		if len(members) == 0 {
			continue
		}
		sort.SliceStable(members, func(i, j int) bool {
			return nameOf(Countries[members[i]]) < nameOf(Countries[members[j]])
		})
		label := cont.Zh
		if en {
			label = cont.En
		}
		b.WriteString(`<optgroup label="` + esc(label) + `">`)
		for _, code := range members {
			b.WriteString(`<option value="` + code + `"`)
			if code == selected {
				b.WriteString(" selected")
			}
			b.WriteString(`>` + esc(nameOf(Countries[code])) + `</option>`)
		}
		b.WriteString(`</optgroup>`)
	}
	return b.String()
}

// RowPlace is the -18 place of a listing row (nodeplace): its city of the
// list, else the legacy listing texts, else none (未设位置).
func RowPlace(row SiteRow) nodeplace.Place {
	if c, ok := nodeplace.Lookup(row.CityID); ok {
		return nodeplace.PlaceOfCity(c)
	}
	return nodeplace.FromListing(row.Country, row.City, row.CityEn)
}

// RowLabel is the public name of a listed node in lang:
// 「VN 河内 #3」 / "VN Hanoi #3" / 「未设位置 #3」 (nodeplace.Label).
func RowLabel(row SiteRow, lang string) string {
	return nodeplace.Label(lang, RowPlace(row), row.NodeNo)
}

// rowName is the place part of RowLabel without the country code (the
// card shows the code as a badge and the number next to it); a legacy
// listing with a country only names the country.
func rowName(row SiteRow, en bool) string {
	lang := map[bool]string{true: "en", false: "zh"}[en]
	p := RowPlace(row)
	if n := p.Name(lang); n != "" {
		return n
	}
	info := CountryInfoOf(row.Country)
	if en {
		return info.En
	}
	return info.Zh
}

// CardTitle ports card_title (a0e6dd2: bare place name, no suffix). -18:
// a numbered node is named by its place only (the number is shown next to
// it, nodeplace); the hash suffix stays for legacy rows without a number.
func CardTitle(row SiteRow, en bool, placeCount int) string {
	if name := strings.TrimSpace(row.DisplayName); name != "" {
		return name
	}
	if row.NodeNo > 0 {
		return rowName(row, en)
	}
	place := strings.TrimSpace(row.City)
	if place == "" {
		info := CountryInfoOf(row.Country)
		if en {
			place = info.En
		} else {
			place = info.Zh
		}
	}
	title := place
	if placeCount > 1 {
		key := row.ID
		if key == "" {
			key = row.Domain
		}
		sum := sha256.Sum256([]byte(key))
		title += " #" + strings.ToUpper(hex.EncodeToString(sum[:])[:4])
	}
	return title
}

// Avatars is the stable cartoon-avatar set (Python AVATARS).
var Avatars = []string{"🐶", "🐱", "🐰", "🦊", "🐼", "🐨", "🐸", "🦉", "🐷", "🦁"}

// CardAvatar ports card_avatar.
func CardAvatar(row SiteRow) string {
	key := row.ID
	if key == "" {
		key = row.Domain
	}
	sum := sha256.Sum256([]byte(key))
	return Avatars[int(sum[0])%len(Avatars)]
}

func placeCounts(rows []SiteRow) map[[2]string]int {
	counts := map[[2]string]int{}
	for _, x := range rows {
		k := [2]string{x.Country, strings.TrimSpace(x.City)}
		counts[k]++
	}
	return counts
}

// MonoClass ports mono_class.
func MonoClass(domain string) string {
	sum := 0
	for _, b := range []byte(domain) {
		sum += int(b)
	}
	return fmt.Sprintf("mono-c%d", sum%6)
}

// CardGradient ports card_gradient.
func CardGradient(domain string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(domain)))
	hue := (int(sum[0])<<8 | int(sum[1])) % 360
	return fmt.Sprintf("--node-h1:%d;--node-h2:%d;--node-h3:%d;--node-angle:%ddeg",
		hue, (hue+65+int(sum[2])%70)%360, (hue+190+int(sum[3])%50)%360, 110+int(sum[4])%55)
}

// --- escaping: Python html.escape(s, quote=True) byte semantics. ---

var htmlEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"'", "&#x27;",
)

func esc(s string) string { return htmlEscaper.Replace(s) }

// quotePlus mirrors urllib.parse.quote_plus (urlencode's quoting).
func quotePlus(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '_' || c == '.' || c == '-' || c == '~':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// NetworkURL ports network_url. language "" means the current language,
// which callers pass explicitly here.
func NetworkURL(country, language, continent string, filters map[string]bool) string {
	lang := "zh"
	if language == "en" {
		lang = "en"
	}
	params := [][2]string{{"lang", lang}}
	if continent != "" {
		params = append(params, [2]string{"continent", continent})
	}
	if country != "" {
		params = append(params, [2]string{"country", country})
	}
	for _, k := range []string{"avail", "loc", "plan"} {
		if filters[k] {
			params = append(params, [2]string{k, "1"})
		}
	}
	parts := make([]string, 0, len(params))
	for _, p := range params {
		parts = append(parts, quotePlus(p[0])+"="+quotePlus(p[1]))
	}
	return "/network/?" + strings.Join(parts, "&")
}

// LanguageSwitch ports language_switch.
func LanguageSwitch(country, continent string, filters map[string]bool, lang string) string {
	var links []string
	for _, item := range []struct{ code, label string }{{"zh", "中文"}, {"en", "English"}} {
		current := ""
		if lang == item.code {
			current = ` aria-current="page"`
		}
		langAttr := "en"
		if item.code == "zh" {
			langAttr = "zh-CN"
		}
		links = append(links, `<a lang="`+langAttr+`" href="`+esc(NetworkURL(country, item.code, continent, filters))+`"`+current+`>`+item.label+`</a>`)
	}
	summaryLabel := "语言"
	summaryText := "中文"
	if lang == "en" {
		summaryLabel = "Language"
		summaryText = "EN"
	}
	return `<details class="site-language-menu network-language-switch"><summary aria-label="` + summaryLabel + `">` + summaryText + `</summary><span class="site-language-list">` + strings.Join(links, "") + `</span></details>`
}

var sharedLocalizer *sitekit.Localizer

func uiText(lang, value string) string {
	if sharedLocalizer == nil {
		loc, err := sitekit.NewLocalizer()
		if err == nil {
			sharedLocalizer = loc
		} else {
			sharedLocalizer = &sitekit.Localizer{}
		}
	}
	return sharedLocalizer.T(lang, value)
}

// Directory ports regional_directory.Directory.
type Directory struct {
	// HideNeverOnline drops nodes that never sent a heartbeat from the
	// public list (set by the live assembly).
	HideNeverOnline bool
	a               AccountsPort
	signals         *Signals

	// publicOverride replaces Public for adapters (InstallerDirectory).
	publicOverride func() ([]SiteRow, error)
	promotionGate  func(domain, owner string, now int64) bool
}

// NewDirectory creates the directory tables exactly as Python's
// Directory.__init__ does (idempotent).
func NewDirectory(accounts AccountsPort) (*Directory, error) {
	d := &Directory{a: accounts}
	db := accounts.DB()
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS partner_sites(
    id TEXT PRIMARY KEY,owner TEXT NOT NULL,domain TEXT UNIQUE NOT NULL,
    country TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,
    deployed INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS partner_owner ON partner_sites(owner)`,
		LocaleHintSchema[0],
		nodeplace.Schema[0], nodeplace.Schema[1],
		`CREATE TABLE IF NOT EXISTS directory_stats(
    domain TEXT PRIMARY KEY,visits INTEGER NOT NULL DEFAULT 0,likes INTEGER NOT NULL DEFAULT 0)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return nil, err
		}
	}
	cols, err := tableColumns(db, "partner_sites")
	if err != nil {
		return nil, err
	}
	for _, add := range []struct{ col, decl string }{
		{"city", "TEXT NOT NULL DEFAULT ''"},
		{"city_en", "TEXT NOT NULL DEFAULT ''"},
		{"plan", "TEXT NOT NULL DEFAULT ''"},
		{"featured", "INTEGER NOT NULL DEFAULT 0"},
		{"joined_at", "INTEGER NOT NULL DEFAULT 0"},
		{"seats_total", "INTEGER NOT NULL DEFAULT 0"},
		{"seats_used", "INTEGER NOT NULL DEFAULT 0"},
		{"seats_cap", "INTEGER NOT NULL DEFAULT 0"},
		{"seats_verified", "INTEGER NOT NULL DEFAULT 0"},
		{"seats_reported_at", "INTEGER NOT NULL DEFAULT 0"},
	} {
		if !cols[add.col] {
			if _, err := db.Exec("ALTER TABLE partner_sites ADD COLUMN " + add.col + " " + add.decl); err != nil {
				return nil, err
			}
		}
	}
	if err := initializePromotions(db); err != nil {
		return nil, err
	}
	d.signals = NewSignals(accounts)
	if err := d.ensureSeatCatalogTable(db); err != nil {
		return nil, err
	}
	return d, nil
}

func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

// Signals exposes the verified-ingestion signal store backing renders.
func (d *Directory) Signals() *Signals { return d.signals }

func (d *Directory) write(fn func(tx *sql.Tx) error) error {
	db := d.a.DB()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

var domainLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// DomainOf ports Directory.domain.
func DomainOf(value string) (string, error) {
	v := strings.TrimSpace(value)
	v = strings.TrimRight(v, ".")
	ascii, err := idna.ToASCII(v)
	if err != nil {
		return "", errors.New("Invalid operating domain.")
	}
	v = strings.ToLower(ascii)
	if net.ParseIP(v) != nil {
		return "", errors.New("An operating domain is required; IP addresses are not published.")
	}
	if len(v) > 253 || !strings.Contains(v, ".") {
		return "", errors.New("Invalid operating domain.")
	}
	for _, label := range strings.Split(v, ".") {
		if !domainLabelRe.MatchString(label) {
			return "", errors.New("Invalid operating domain.")
		}
	}
	for _, suffix := range []string{".local", ".internal", ".localhost", ".invalid", ".test"} {
		if strings.HasSuffix(v, suffix) {
			return "", errors.New("A public operating domain is required.")
		}
	}
	return v, nil
}

// CountryCode ports Directory.country.
func CountryCode(value string) (string, error) {
	v := strings.ToUpper(value)
	if v == "XX" || v == "T1" || v == "" {
		return "ZZ", nil
	}
	if matched, _ := regexp.MatchString(`^[A-Z]{2}$`, v); !matched {
		return "", errors.New("Use a two-letter country/region code.")
	}
	return v, nil
}

// Deployed ports Directory.deployed (trusted internal call only).
func (d *Directory) Deployed(siteID, owner, domain, country string) error {
	domain, err := DomainOf(domain)
	if err != nil {
		return err
	}
	country, err = CountryCode(country)
	if err != nil {
		return err
	}
	if !d.a.AccountExists(owner) {
		return errors.New("Unknown site owner.")
	}
	now := d.a.Now()
	return d.write(func(tx *sql.Tx) error {
		var priorOwner string
		err := tx.QueryRow(`SELECT owner FROM partner_sites WHERE id=?`, siteID).Scan(&priorOwner)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		if err == nil && priorOwner != owner {
			return errors.New("Site ownership mismatch.")
		}
		_, err = tx.Exec(`INSERT INTO partner_sites(id,owner,domain,country,enabled,deployed,updated,joined_at)
    VALUES(?,?,?,?,1,1,?,?) ON CONFLICT(id) DO UPDATE SET
    domain=excluded.domain,deployed=1,updated=excluded.updated,
    joined_at=CASE WHEN partner_sites.joined_at=0 THEN excluded.joined_at ELSE partner_sites.joined_at END`,
			siteID, owner, domain, country, now, now)
		return err
	})
}

// Preference ports Directory.preference.
func (d *Directory) Preference(owner, siteID string, enabled bool, country string) error {
	country, err := CountryCode(country)
	if err != nil {
		return err
	}
	if _, ok := Countries[country]; !ok {
		return errors.New("Choose a country or region from the list.")
	}
	enabledInt := int64(0)
	if enabled {
		enabledInt = 1
	}
	return d.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE partner_sites SET enabled=?,country=?,updated=? WHERE id=? AND owner=?`,
			enabledInt, country, d.a.Now(), siteID, owner)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("Site not found for this account.")
		}
		return nil
	})
}

// Mine ports Directory.mine.
func (d *Directory) Mine(owner string) ([]SiteRow, error) {
	rows, err := d.a.DB().Query(`SELECT id,domain,country,enabled FROM partner_sites WHERE owner=? ORDER BY domain`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteRow
	for rows.Next() {
		var r SiteRow
		if err := rows.Scan(&r.ID, &r.Domain, &r.Country, &r.Enabled); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Public ports Directory.public.
func (d *Directory) Public() ([]SiteRow, error) {
	if d.publicOverride != nil {
		return d.publicOverride()
	}
	return d.public()
}

func (d *Directory) public() ([]SiteRow, error) {
	// -14b: a banned sharer's nodes leave every public listing (the one
	// exception to "full nodes still show", violators only).
	hidden := bans.HiddenOwners(context.Background(), d.a.DB())
	// -15a: a withdrawn node (deployed=0 after a sustained tunnel outage,
	// e.g. a sleeping Mac) that is still bound stays listed, greyed as
	// offline (BoundSites); removed / unbound nodes disappear.
	bound := d.BoundSites()
	rows, err := d.a.DB().Query(`SELECT id,domain,country,city,city_en,plan,featured,joined_at,seats_total,seats_used,seats_cap,owner,deployed FROM partner_sites WHERE enabled=1 ORDER BY country,domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteRow
	for rows.Next() {
		var r SiteRow
		var owner, id string
		var deployed int64
		if err := rows.Scan(&id, &r.Domain, &r.Country, &r.City, &r.CityEn, &r.Plan, &r.Featured, &r.JoinedAt, &r.SeatsTotal, &r.SeatsUsed, &r.SeatsCap, &owner, &deployed); err != nil {
			return nil, err
		}
		if hidden[owner] || deployed != 1 && bound[id] != owner {
			continue
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// -18: each row's place from the canonical city list (never the
	// time zone hint), and 「测试节点」 leave every public list.
	out = d.applyCanonicalLocation(out, true)
	d.applySellable(out)
	d.applyPromotions(out)
	return out, nil
}

// BoundSites maps the directory site id of every node that is still bound
// (active licence binding of the linked owner, entitlement not over, not
// removed) to that owner. Such a node stays on the public lists while it
// is offline or withdrawn; it is never purchasable then (offline: no
// seats left, checkout refuses). A plane without the licensing tables
// reads as none bound.
func (d *Directory) BoundSites() map[string]string {
	out := map[string]string{}
	rows, err := d.a.DB().Query(`SELECT l.site_id,l.owner_id FROM instance_directory_links l
 JOIN license_authority_bindings b ON b.instance_id=l.instance_id AND b.owner_id=l.owner_id
 WHERE b.status='active' AND (b.entitlement_end=0 OR b.entitlement_end>?)
 AND l.instance_id NOT IN (SELECT instance_id FROM node_removals)`, d.a.Now())
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var site, owner string
		if rows.Scan(&site, &owner) == nil {
			out[site] = owner
		}
	}
	return out
}

// applySellable makes a card's seat figure what can actually be bought
// (owner 2026-11-12): for a node with a capped plan, the seats left on
// its capped offers (cap − sold − held, nodeconfig capacity.go: the same
// number as the detail page); other nodes keep the upstream report.
func (d *Directory) applySellable(rows []SiteRow) {
	offers, owners := d.offersByDomain()
	linked := d.InstanceByDomain()
	ctx, now := context.Background(), d.a.Now()
	for i := range rows {
		iid := owners[rows[i].Domain]
		if iid == "" {
			// A node whose own plans are all paused reports no offers;
			// the iron rule still needs its instance (Kris 11-22).
			iid = linked[rows[i].Domain]
		}
		if iid == "" {
			continue
		}
		d.applyUse(&rows[i], iid)
		// Iron rule (Kris 11-22): a full node or one with nothing on sale
		// stays on /network; it just shows no seats to buy.
		if d.NotForSale(iid) {
			rows[i].SeatsTotal, rows[i].SeatsUsed, rows[i].SeatsCap = 0, 0, 0
			rows[i].NoSale = true
			continue
		}
		left, capped := int64(0), false
		for _, o := range offers[rows[i].Domain] {
			av, err := nodeconfig.OfferAvailability(ctx, d.a.DB(), iid, nodeconfig.Offer{PlanID: o.PlanID, Name: o.Name, Category: o.AICategory, Seats: o.Seats}, now)
			if err != nil || !av.Limited || av.Max <= 0 {
				continue
			}
			capped = true
			left += av.Remaining
		}
		if capped {
			rows[i].SeatsTotal, rows[i].SeatsUsed, rows[i].SeatsCap = left, 0, 0
		}
	}
}

// applyUse fills the used / capacity figure of one listed node from the
// one capacity function (nodeconfig.NodeSeatCapacity, batch 4): capacity
// is the Claude limit (4 per Max, 8 per Ultra, or the platform override),
// lowered to the sum of its capped plans when that is smaller; used is
// nodeconfig.CapacityUsed (never the owner's own or a test account's,
// 2026-11-28; an accepted gift is in it) and never above capacity;
// reserved is a pending gift. Needs a fresh seat report.
func (d *Directory) applyUse(row *SiteRow, instance string) {
	ctx, now := context.Background(), d.a.Now()
	rep, err := nodeconfig.LoadSeatReport(ctx, d.a.DB(), instance, now)
	if err != nil || rep == nil {
		return
	}
	c, err := nodeconfig.NodeSeatCapacity(ctx, d.a.DB(), instance, now)
	if err != nil {
		return
	}
	row.UseUsed, row.UseCap, row.UseReserved, row.UseKnown = min(c.Used, c.Limit), c.Limit, c.Reserved, true
}

// InstanceByDomain maps each listed domain to its node instance through
// the directory links (independent of reported offers).
func (d *Directory) InstanceByDomain() map[string]string {
	out := map[string]string{}
	rows, err := d.a.DB().Query(`SELECT l.instance_id,p.domain FROM instance_directory_links l JOIN partner_sites p ON p.id=l.site_id`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid, domain string
		if rows.Scan(&iid, &domain) == nil {
			out[strings.ToLower(domain)] = iid
			out[domain] = iid
		}
	}
	return out
}

// NotForSale reports whether nothing of instance can be bought on the
// centre: every centre-managed plan is off sale, or the node is a pilot on
// sale-hold (nodeinstall/salehold.go). Such a node is still listed.
func (d *Directory) NotForSale(instance string) bool {
	if instance == "" {
		return false
	}
	db := d.a.DB()
	var held int
	if db.QueryRow(`SELECT count(*) FROM node_sale_hold WHERE instance_id=? AND released_at=0`, instance).Scan(&held) == nil && held > 0 {
		return true
	}
	var total, enabled int
	if db.QueryRow(`SELECT count(*),COALESCE(SUM(CASE WHEN enabled=1 THEN 1 ELSE 0 END),0) FROM node_plans WHERE instance_id=?`, instance).Scan(&total, &enabled) != nil {
		return false
	}
	return total > 0 && enabled == 0
}

// AllSites ports Directory.all_sites.
func (d *Directory) AllSites() ([]SiteRow, error) {
	rows, err := d.a.DB().Query(`SELECT id,owner,domain,country,city,city_en,plan,featured,enabled,deployed,seats_total,seats_used,seats_cap,seats_verified FROM partner_sites ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteRow
	for rows.Next() {
		var r SiteRow
		if err := rows.Scan(&r.ID, &r.Owner, &r.Domain, &r.Country, &r.City, &r.CityEn, &r.Plan, &r.Featured, &r.Enabled, &r.Deployed, &r.SeatsTotal, &r.SeatsUsed, &r.SeatsCap, &r.SeatsVerified); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListingUpdate carries Directory.update_listing's optional fields;
// nil means "leave unchanged" (Python None).
type ListingUpdate struct {
	City     *string
	CityEn   *string
	Plan     *string
	Featured *bool
	// SeatsTotal ports update_listing's seats_total: validated
	// against the stored plan-based cap before anything is written.
	SeatsTotal *int64
}

func truncRunes(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

// UpdateListing ports Directory.update_listing.
func (d *Directory) UpdateListing(domain string, upd ListingUpdate) error {
	var sets []string
	var args []any
	if upd.City != nil {
		sets = append(sets, "city=?")
		args = append(args, truncRunes(*upd.City, 60))
	}
	if upd.CityEn != nil {
		sets = append(sets, "city_en=?")
		args = append(args, truncRunes(*upd.CityEn, 60))
	}
	if upd.Plan != nil {
		sets = append(sets, "plan=?")
		args = append(args, truncRunes(*upd.Plan, 120))
	}
	if upd.Featured != nil {
		sets = append(sets, "featured=?")
		if *upd.Featured {
			args = append(args, int64(1))
		} else {
			args = append(args, int64(0))
		}
	}
	if upd.SeatsTotal != nil {
		// Python validates before the UPDATE is built or run, so a
		// rejected total leaves the whole listing untouched.
		if err := d.validateSeatsTotal(domain, *upd.SeatsTotal); err != nil {
			return err
		}
		sets = append(sets, "seats_total=?")
		args = append(args, *upd.SeatsTotal)
	}
	if len(sets) == 0 {
		return nil
	}
	sets = append(sets, "updated=?")
	args = append(args, d.a.Now(), domain)
	return d.write(func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE partner_sites SET "+strings.Join(sets, ", ")+" WHERE domain=?", args...)
		return err
	})
}

// Stats ports Directory.stats.
func (d *Directory) Stats() (map[string][2]int64, error) {
	rows, err := d.a.DB().Query(`SELECT domain,visits,likes FROM directory_stats`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][2]int64{}
	for rows.Next() {
		var domain string
		var visits, likes int64
		if err := rows.Scan(&domain, &visits, &likes); err != nil {
			return nil, err
		}
		out[domain] = [2]int64{visits, likes}
	}
	return out, rows.Err()
}

const counterBusyMs = 3000
const counterRetry = 300 * time.Millisecond

func isBusyErr(err error) bool {
	var se *sqlite.Error
	if errors.As(err, &se) {
		code := se.Code() & 255
		return code == 5 || code == 6 // SQLITE_BUSY / SQLITE_LOCKED
	}
	return false
}

func (d *Directory) recordCounter(domain string, like bool) (bool, error) {
	const sqlText = `INSERT INTO directory_stats(domain,visits,likes) ` +
		`SELECT CAST(? AS TEXT),CAST(? AS INTEGER),CAST(? AS INTEGER) WHERE EXISTS (SELECT 1 FROM partner_sites ` +
		`WHERE domain=? AND enabled=1 AND deployed=1) ` +
		// Typed SELECT values and table-qualified upsert operands are
		// the same statement on SQLite and on PostgreSQL (pgcompat).
		`ON CONFLICT(domain) DO UPDATE SET visits=directory_stats.visits+excluded.visits,likes=directory_stats.likes+excluded.likes`
	visits, likes := int64(1), int64(0)
	if like {
		visits, likes = 0, 1
	}
	for attempt := 0; attempt < 2; attempt++ {
		// Preserve adapter-specific live eligibility as well as the
		// atomic local predicate (Python _record_counter).
		pub, err := d.Public()
		if err != nil {
			return false, err
		}
		eligible := false
		for _, row := range pub {
			if row.Domain == domain {
				eligible = true
				break
			}
		}
		if !eligible {
			return false, nil
		}
		changed, err := func() (int64, error) {
			conn, err := d.a.DB().Conn(context.Background())
			if err != nil {
				return 0, err
			}
			defer conn.Close()
			if _, err := conn.ExecContext(context.Background(), fmt.Sprintf("PRAGMA busy_timeout=%d", counterBusyMs)); err != nil {
				return 0, err
			}
			res, err := conn.ExecContext(context.Background(), sqlText, domain, visits, likes, domain)
			if err != nil {
				return 0, err
			}
			return res.RowsAffected()
		}()
		if err != nil {
			if attempt == 0 && isBusyErr(err) {
				time.Sleep(counterRetry)
				continue
			}
			return false, err
		}
		return changed == 1, nil
	}
	return false, nil
}

// RecordVisit ports Directory.record_visit.
func (d *Directory) RecordVisit(domain string) (bool, error) { return d.recordCounter(domain, false) }

// RecordLike ports Directory.record_like.
func (d *Directory) RecordLike(domain string) (bool, error) { return d.recordCounter(domain, true) }
