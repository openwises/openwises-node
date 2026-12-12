package directory

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// Seat tiers (ports website/seat_catalog.py @ main 1f29365, plus the
// seat columns and report path of regional_directory.py).
//
// How many member seats one upstream subscription account can carry,
// per plan tier. Data, not code: platform admins edit seat counts and
// active flags from the directory admin page; overrides persist as one
// JSON document in the accounts DB (seat_catalog row 'overrides') and
// take effect immediately, with no deployment and no instance upgrade.
// Raw plan names reported by providers are normalized through aliases
// scoped per provider, so a provider renaming a plan only ever needs a
// new alias entry. An undifferentiated Max report maps to the lower
// Max tier on purpose: the cap must never oversell on a guess.
//
// Node-side storage is the five partner_sites columns Python added:
// seats_total (set by the node backend, validated against the cap in
// UpdateListing), and seats_used / seats_cap / seats_verified /
// seats_reported_at, written only through ReportSeats — the intake
// for the instance reporting sync. Cards show seats only when a total
// was set; pilots currently have total 0 and show nothing.

// SeatTier is one catalog entry.
type SeatTier struct {
	Provider string
	NameZh   string
	NameEn   string
	Seats    int64
	Active   bool
}

// SeatTierOrder fixes the catalog iteration order (Python TIERS).
var SeatTierOrder = []string{"claude-pro", "claude-max-5x", "claude-ultra", "codex-plus", "codex-prolite", "codex-pro"}

// DefaultSeatTiers carries Kris's confirmed draft numbers as the
// catalog's initial values (main 1f29365: the 8c3ebe9 five tiers plus codex-prolite, the gateway-reported 100-dollar tier at 3 seats); they are defaults of a
// data table, editable at runtime, never hard-coded onto cards.
func DefaultSeatTiers() map[string]SeatTier {
	return map[string]SeatTier{
		"claude-pro":    {Provider: "claude", NameZh: "Claude Pro", NameEn: "Claude Pro", Seats: 1, Active: true},
		"claude-max-5x": {Provider: "claude", NameZh: "Claude Max 5x", NameEn: "Claude Max 5x", Seats: 4, Active: true},
		// Kris 11-22: Ultra (formerly Max 20x) sells 8 seats, the same
		// number the centre's sale rule allows (nodeconfig.ClaudeSeatsPerUltra).
		"claude-ultra":  {Provider: "claude", NameZh: "Claude Ultra", NameEn: "Claude Ultra", Seats: 8, Active: true},
		"codex-plus":    {Provider: "codex", NameZh: "Codex Plus", NameEn: "Codex Plus", Seats: 1, Active: true},
		"codex-prolite": {Provider: "codex", NameZh: "Codex Pro Lite", NameEn: "Codex Pro Lite", Seats: 3, Active: true},
		"codex-pro":     {Provider: "codex", NameZh: "Codex Pro", NameEn: "Codex Pro", Seats: 5, Active: true},
	}
}

// seatAliases maps provider -> normalized raw name -> tier key.
var seatAliases = map[string]map[string]string{
	"claude": {
		"pro": "claude-pro", "claudepro": "claude-pro",
		"max": "claude-max-5x", "claudemax": "claude-max-5x",
		"max5x": "claude-max-5x", "claudemax5x": "claude-max-5x",
		"max20x": "claude-ultra", "claudemax20x": "claude-ultra",
		"ultra": "claude-ultra", "claudeultra": "claude-ultra",
	},
	"codex": {
		"plus": "codex-plus", "chatgptplus": "codex-plus", "codexplus": "codex-plus",
		"pro": "codex-pro", "chatgptpro": "codex-pro", "codexpro": "codex-pro",
		"prolite": "codex-prolite", "codexprolite": "codex-prolite", "chatgptprolite": "codex-prolite",
	},
}

// normalizeSeatRaw ports seat_catalog._norm: lowercase, alphanumerics
// only (Python str.isalnum is Unicode-aware).
func normalizeSeatRaw(raw string) string {
	var b strings.Builder
	for _, ch := range strings.ToLower(raw) {
		if unicode.IsLetter(ch) || unicode.IsDigit(ch) {
			b.WriteRune(ch)
		}
	}
	return b.String()
}

// TierKey resolves a provider + raw plan report to a catalog tier
// key (ports seat_catalog.tier_key). A raw value that already is a
// tier key resolves only for its own provider; aliases are scoped
// per provider, so another provider's names never resolve here.
// API-key upstreams have no plan and never resolve (provider "api").
func TierKey(provider, raw string) (string, bool) {
	if tier, ok := DefaultSeatTiers()[raw]; ok && tier.Provider == provider {
		return raw, true
	}
	if key, ok := seatAliases[provider][normalizeSeatRaw(raw)]; ok {
		return key, true
	}
	return "", false
}

func (d *Directory) ensureSeatCatalogTable(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS seat_catalog(name TEXT PRIMARY KEY,value TEXT)`)
	return err
}

// LoadSeatCatalog returns the effective catalog: built-in defaults
// with admin overrides applied (ports seat_catalog.load). Python
// swallows every read error and falls back to the defaults; this
// port mirrors that, so a broken overrides row can never take the
// directory down or invent numbers.
func (d *Directory) LoadSeatCatalog() map[string]SeatTier {
	out := DefaultSeatTiers()
	db := d.a.DB()
	if err := d.ensureSeatCatalogTable(db); err != nil {
		return out
	}
	var raw string
	err := db.QueryRow(`SELECT value FROM seat_catalog WHERE name='overrides'`).Scan(&raw)
	if err != nil {
		return out
	}
	var doc struct {
		Tiers map[string]struct {
			Seats  *int64 `json:"seats"`
			Active *bool  `json:"active"`
		} `json:"tiers"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return out
	}
	for key, v := range doc.Tiers {
		tier, ok := out[key]
		if !ok {
			continue
		}
		if v.Seats != nil && *v.Seats >= 0 {
			tier.Seats = *v.Seats
		}
		if v.Active != nil {
			tier.Active = *v.Active
		}
		out[key] = tier
	}
	return out
}

// SaveSeatOverrides persists admin catalog edits as the single
// 'overrides' JSON document (ports seat_catalog.save_overrides).
// seats carries raw form values per tier key: empty or unparsable
// falls back to the built-in default, negatives clamp to 0. active
// carries an explicit flag per tier; a missing key keeps the default.
// The document takes effect on the next LoadSeatCatalog — immediate,
// no restart.
func (d *Directory) SaveSeatOverrides(seats map[string]string, active map[string]*bool) (map[string]SeatTier, error) {
	defaults := DefaultSeatTiers()
	doc := map[string]SeatTier{}
	for _, key := range SeatTierOrder {
		def := defaults[key]
		value := def.Seats
		if raw, present := seats[key]; present && raw != "" {
			if parsed, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil {
				value = parsed
			}
		}
		if value < 0 {
			value = 0
		}
		isActive := def.Active
		if given := active[key]; given != nil {
			isActive = *given
		}
		doc[key] = SeatTier{Seats: value, Active: isActive}
	}
	payload, err := json.Marshal(struct {
		Tiers map[string]struct {
			Seats  int64 `json:"seats"`
			Active bool  `json:"active"`
		} `json:"tiers"`
	}{Tiers: func() map[string]struct {
		Seats  int64 `json:"seats"`
		Active bool  `json:"active"`
	} {
		m := map[string]struct {
			Seats  int64 `json:"seats"`
			Active bool  `json:"active"`
		}{}
		for key, tier := range doc {
			m[key] = struct {
				Seats  int64 `json:"seats"`
				Active bool  `json:"active"`
			}{Seats: tier.Seats, Active: tier.Active}
		}
		return m
	}()})
	if err != nil {
		return nil, err
	}
	db := d.a.DB()
	if err := d.ensureSeatCatalogTable(db); err != nil {
		return nil, err
	}
	_, err = db.Exec(`INSERT INTO seat_catalog VALUES('overrides',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, string(payload))
	if err != nil {
		return nil, err
	}
	return doc, nil
}

// UpstreamAccount is one entry of a node's upstream pool as reported
// for cap computation (ports seat_catalog.cap_for_accounts' items).
// Plan is the raw provider report or a tier key; Detected marks a
// machine-detected plan (credential/usage evidence) as opposed to a
// renter-declared one.
type UpstreamAccount struct {
	Provider string
	Plan     string
	Detected bool
}

// CapForAccounts computes the seat ceiling for one node's upstream
// pool (ports seat_catalog.cap_for_accounts): the cap sums seats over
// accounts resolving to an active tier; unresolved or inactive
// accounts add nothing. Verified is true only when the pool is
// non-empty and every account resolved and was machine-detected
// rather than declared. API-key upstreams carry no plan tier and are
// simply absent from the pool (budget-governed, per Kris's caliber).
func (d *Directory) CapForAccounts(accounts []UpstreamAccount) (int64, bool) {
	catalog := d.LoadSeatCatalog()
	var capTotal int64
	verified := len(accounts) > 0
	for _, acc := range accounts {
		key, ok := TierKey(acc.Provider, acc.Plan)
		if !ok || !catalog[key].Active {
			verified = false
			continue
		}
		capTotal += catalog[key].Seats
		if !acc.Detected {
			verified = false
		}
	}
	return capTotal, verified
}

// ReportSeats is the intake for the instance reporting sync (ports
// Directory.report_seats): the member count and the plan-based seat
// ceiling computed from the node's upstream pool. Values are clamped
// at zero; a shrinking cap never rewrites seats already sold — the
// card's remaining-seat math floors the effective total at the used
// count during the transition (see CardHTML).
func (d *Directory) ReportSeats(domain string, used, cap int64, verified bool) error {
	if used < 0 {
		used = 0
	}
	if cap < 0 {
		cap = 0
	}
	verifiedInt := int64(0)
	if verified {
		verifiedInt = 1
	}
	return d.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE partner_sites SET seats_used=?,seats_cap=?,seats_verified=?,seats_reported_at=? WHERE domain=?`,
			used, cap, verifiedInt, d.a.Now(), domain)
		return err
	})
}

// validateSeatsTotal is UpdateListing's cap gate (Python
// regional_directory @ 8c3ebe9): when a plan-based cap is on record
// (cap > 0), a total above it cannot be saved at all. With no cap on
// record the total is unconstrained here — the cap arrives through
// ReportSeats once the instance leg reports its pool.
func (d *Directory) validateSeatsTotal(domain string, total int64) error {
	if total < 0 {
		return fmt.Errorf("总坐席不能为负 / Seats total cannot be negative")
	}
	var storedCap int64
	err := d.a.DB().QueryRow(`SELECT seats_cap FROM partner_sites WHERE domain=?`, domain).Scan(&storedCap)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if storedCap > 0 && total > storedCap {
		return fmt.Errorf("总坐席 %d 超过按套餐计算的上限 %d / Seats total exceeds the plan-based cap", total, storedCap)
	}
	return nil
}

// SeatsLeftOf is the one 「剩余 N 席」 figure of a node (owner 2026-11-12:
// the card, the detail page, the homepage and the node's own landing,
// which reads /network/home.json, all show the same number): the seats
// that can actually be bought (Public applies applySellable: capped plans'
// cap − sold − held, else the reported inventory, EffectiveSeats), and 0
// while the node is offline. known is false when the node has no seat
// inventory at all.
func SeatsLeftOf(row SiteRow) (n int64, known bool) {
	if row.LeftSet {
		return row.Left, row.LeftKnown
	}
	_, remaining, has := EffectiveSeats(row)
	return remaining, has
}

// applySeatsLeft fills Left on every row: zero while the node is offline.
func (d *Directory) applySeatsLeft(rows []SiteRow) {
	live := d.Liveness()
	for i := range rows {
		row := &rows[i]
		_, n, known := EffectiveSeats(*row)
		if !live[row.Domain].Online {
			n = 0
		}
		row.Left, row.LeftKnown, row.LeftSet = n, known, true
	}
}

// SeatsLeftLabel is 「剩余 N 席」 / "N seats left".
func SeatsLeftLabel(n int64, en bool) string {
	if en {
		if n == 1 {
			return "1 seat left"
		}
		return strconv.FormatInt(n, 10) + " seats left"
	}
	return "剩余 " + strconv.FormatInt(n, 10) + " 席"
}

// SeatFigure is THE seat figure of a node wherever it is shown (card,
// node page, homepage widget; Kris 11-22): free seats that can be bought
// now (never above capacity − used, never above the node's own report),
// open = something can be bought, and the used / capacity pair when known.
func SeatFigure(row SiteRow) (free int64, open bool, used, capacity int64, useKnown bool) {
	n, known := SeatsLeftOf(row)
	if !known {
		n = 0
	}
	if row.UseKnown {
		f := row.UseCap - row.UseUsed - row.UseReserved
		if f < 0 {
			f = 0
		}
		if n > f {
			n = f
		}
	}
	if row.NoSale {
		n = 0
	}
	return n, n > 0, shownUsed(row), row.UseCap, row.UseKnown
}

// shownUsed is the used figure as shown: never above capacity.
func shownUsed(row SiteRow) int64 {
	if row.UseCap >= 0 && row.UseUsed > row.UseCap {
		return row.UseCap
	}
	return row.UseUsed
}

func seatSpan(row SiteRow, en bool) string {
	n, known := SeatsLeftOf(row)
	if row.UseKnown {
		free, open, _, _, _ := SeatFigure(row)
		if !open {
			// 「已用 3 / 共 4 席 · 暂无空席」 (Kris 11-22).
			label := "已用 " + strconv.FormatInt(shownUsed(row), 10) + " / 共 " + strconv.FormatInt(row.UseCap, 10) + " 席 · 暂无空席"
			if en {
				label = strconv.FormatInt(shownUsed(row), 10) + " of " + strconv.FormatInt(row.UseCap, 10) + " seats in use · none available"
			}
			return `<span class="node-seats full">` + label + `</span>`
		}
		n = free
	}
	if !known || n <= 0 {
		// No seat inventory reported (e.g. no gateway account yet) or
		// none left: say so instead of leaving the row out (#32).
		return noSeatsSpan(en)
	}
	return `<span class="node-seats">` + SeatsLeftLabel(n, en) + `</span>`
}

// noSeatsSpan is the card hint shown when no seat can be ordered (#32).
func noSeatsSpan(en bool) string {
	label := "暂无空席"
	if en {
		label = "No seats available"
	}
	return `<span class="node-seats full">` + label + `</span>`
}

// latencyFact is the card's latency line part: 「延迟 未测」 until this
// browser has a current sample, then 「延迟 230 毫秒」 / 「1.0 秒」 in the
// good / fair / slow colour (network-latency.js; data-always keeps the
// fact visible, the node page's own fact still hides when unmeasured).
func latencyFact(en bool) string {
	label, none, tip := "延迟", "未测", "从你的浏览器测得"
	if en {
		label, none, tip = "Latency", "Not measured", "Measured from your browser"
	}
	return `<span class="node-lat nc-lat" data-always title="` + tip + `"><span class="node-k">` + label + `</span> <span class="node-latency" data-state="unmeasured" data-none="` + none + `">` + none + `</span></span>`
}

// cardSeatBadge is the card's one seat badge: 「剩 N 席」 (success),
// 「已满」 or 「暂无空席」 (neutral).
func cardSeatBadge(row SiteRow, en bool) string {
	n, known := SeatsLeftOf(row)
	if row.UseKnown {
		free, open, _, _, _ := SeatFigure(row)
		if !open {
			if en {
				return `<span class="node-seats nc-seat full">Full</span>`
			}
			return `<span class="node-seats nc-seat full">已满</span>`
		}
		n = free
	}
	if !known || n <= 0 {
		if en {
			return `<span class="node-seats nc-seat none">No seats</span>`
		}
		return `<span class="node-seats nc-seat none">暂无空席</span>`
	}
	label := "剩 " + strconv.FormatInt(n, 10) + " 席"
	if en {
		label = strconv.FormatInt(n, 10) + " seats left"
		if n == 1 {
			label = "1 seat left"
		}
	}
	return `<span class="node-seats nc-seat free">` + label + `</span>`
}
