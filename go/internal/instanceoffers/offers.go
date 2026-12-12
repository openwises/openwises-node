// Package instanceoffers is the centre side of issue #8: each
// connected instance reports the seat plans it shows publicly (its
// landing-page plans), and the centre keeps the latest snapshot per
// instance for the homepage sharer index, the /network/ cards and,
// later, platform-collected seat payments (#39 phase B).
//
// id is the instance's offer id (payment_offers.id, unique per
// plan+billing period), plan_id its plan.
//
// Wire (POST /instance/v1/offers, DPoP-bound instance access token,
// the same authentication as /instance/v1/heartbeat):
//
//	{"schema_version":1,"instance_id":"<id>","offers":[
//	  {"id":2,"plan_id":2,"name":"1 Seat","name_zh":"1席位","name_en":"1 Seat",
//	   "ai_category":"Claude · Codex","seats":1,"price_minor":2250,
//	   "currency":"USD","period":"month","enabled":true}, ...]}
//
// period is month | half_year (6 months, #39 follow-up) | year.
//
// Optional "seats" (seat sale cap, 2026-11-11): the node's seat counts,
//
//	"seats":{"used":3,"cap":6,"verified":true,"plans":{"1":1}[,"claude_max":1]}
//
// used = active users, cap = seats its upstream accounts carry (0 = not
// known), plans = node-local active users per plan id (seats sold on the
// node itself; main-site and platform seats are left out). Stored with
// the snapshot (instance_seat_reports) and copied to the node's
// directory row (partner_sites seats_used / seats_cap, as Python's
// report_seats did).
//
// The whole set is replaced by every report; an empty array clears it
// (the instance switched its plans to signed-in only). A report with
// any invalid entry is refused as a whole (400 invalid_request): the
// sender validates with the same rules first, so a refusal means a
// sender bug, never a partial catalog.
package instanceoffers

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Path is the instance-channel endpoint.
const Path = "/instance/v1/offers"

// Limits of one report.
const (
	MaxOffers     = 20
	MaxNameRunes  = 120
	MaxCatRunes   = 60
	MaxSeats      = 10000
	MaxPriceMinor = int64(1_000_000_000_000)
	maxPlanID     = int64(1) << 53
)

// Schema is the DDL, applied with the portal core tables (as
// payouts.Schema). One row per instance: the latest snapshot.
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS instance_public_offers(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,
    device_id TEXT NOT NULL,offers TEXT NOT NULL,offer_count INTEGER NOT NULL,reported_at INTEGER NOT NULL)`,
	// The optional seat report of the latest snapshot (one row while the
	// node sends one).
	`CREATE TABLE IF NOT EXISTS instance_seat_reports(instance_id TEXT PRIMARY KEY,seats TEXT NOT NULL,reported_at INTEGER NOT NULL)`,
}

// Offer is one public plan as stored and served. The JSON names are
// the wire names.
type Offer struct {
	ID         int64  `json:"id"`
	PlanID     int64  `json:"plan_id"`
	Name       string `json:"name"`
	NameZh     string `json:"name_zh"`
	NameEn     string `json:"name_en"`
	AICategory string `json:"ai_category"`
	Seats      int64  `json:"seats"`
	PriceMinor int64  `json:"price_minor"`
	Currency   string `json:"currency"`
	Period     string `json:"period"`
	Enabled    bool   `json:"enabled"`
	// SoldOut (optional on the wire, only ever true): the node took the
	// plan off sale because it has no free seats (instanceweb seat cap),
	// not because the sharer withdrew it. Enabled is then false, so new
	// checkouts are refused, but existing subscriptions keep renewing.
	SoldOut bool `json:"sold_out,omitempty"`
}

// Report is one validated request body.
type Report struct {
	InstanceID string
	Offers     []Offer
	// Seats is the optional seat report (nil = not sent).
	Seats *Seats
}

// Seats is the node's seat report (wire and stored form).
type Seats struct {
	Used     int64            `json:"used"`
	Cap      int64            `json:"cap"`
	Verified bool             `json:"verified"`
	Plans    map[string]int64 `json:"plans"`
	// ClaudeMax is the node's signed-in Claude Max accounts (optional).
	ClaudeMax *int64 `json:"claude_max,omitempty"`
	// ClaudeUltra is how many of them are Ultra (optional; Kris 11-22:
	// Ultra = 8 seats). Older nodes count Ultra inside claude_max.
	ClaudeUltra *int64 `json:"claude_ultra,omitempty"`
}

// MaxSeatCount bounds every seat count.
const MaxSeatCount = 1_000_000

var planKeyRe = regexp.MustCompile(`^[1-9][0-9]{0,15}$`)

// ValidateSeats checks the seat report (exact keys).
func ValidateSeats(raw any) (*Seats, bool) {
	obj, ok := raw.(map[string]any)
	_, hasMax := obj["claude_max"]
	_, hasUltra := obj["claude_ultra"]
	extra := 0
	if hasMax {
		extra++
	}
	if hasUltra {
		extra++
	}
	if !ok || len(obj) != 4+extra || (hasUltra && !hasMax) {
		return nil, false
	}
	var out Seats
	if hasMax {
		n, ok := asInt(obj["claude_max"])
		if !ok || n < 0 || n > 1000 {
			return nil, false
		}
		out.ClaudeMax = &n
	}
	if hasUltra {
		n, ok := asInt(obj["claude_ultra"])
		if !ok || n < 0 || n > 1000 {
			return nil, false
		}
		out.ClaudeUltra = &n
	}
	if out.Used, ok = asInt(obj["used"]); !ok || out.Used < 0 || out.Used > MaxSeatCount {
		return nil, false
	}
	if out.Cap, ok = asInt(obj["cap"]); !ok || out.Cap < 0 || out.Cap > MaxSeatCount {
		return nil, false
	}
	if out.Verified, ok = obj["verified"].(bool); !ok {
		return nil, false
	}
	plans, ok := obj["plans"].(map[string]any)
	if !ok || len(plans) > MaxOffers {
		return nil, false
	}
	out.Plans = map[string]int64{}
	for k, v := range plans {
		n, ok := asInt(v)
		if !planKeyRe.MatchString(k) || !ok || n < 0 || n > MaxSeatCount {
			return nil, false
		}
		out.Plans[k] = n
	}
	return &out, true
}

// ErrInvalid is every validation refusal.
var ErrInvalid = errors.New("invalid_request")

var offerKeys = []string{"id", "plan_id", "name", "name_zh", "name_en", "ai_category", "seats", "price_minor", "currency", "period", "enabled"}

// isoCurrencies is the ISO 4217 active code list (2026).
var isoCurrencies = func() map[string]bool {
	out := map[string]bool{}
	for _, c := range strings.Fields(`AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND BOB BRL
BSD BTN BWP BYN BZD CAD CDF CHF CLP CNY COP CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL
GHS GIP GMD GNF GTQ GYD HKD HNL HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW KWD KYD
KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MYR MZN NAD NGN NIO NOK NPR NZD
OMR PAB PEN PGK PHP PKR PLN PYG QAR RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SOS SRD SSP STN SVC SYP
SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD UYU UZS VES VND VUV WST XAF XCD XCG XOF XPF YER ZAR ZMW ZWG`) {
		out[c] = true
	}
	return out
}()

// Billing periods of a public offer. PeriodHalfYear (#39 follow-up, 6
// months) is new: senders that predate it only ever send month|year,
// which stay valid unchanged.
const (
	PeriodMonth    = "month"
	PeriodHalfYear = "half_year"
	PeriodYear     = "year"
)

// ValidPeriod reports whether p is a known billing period.
func ValidPeriod(p string) bool { return p == PeriodMonth || p == PeriodHalfYear || p == PeriodYear }

// PeriodRecurring is the Stripe recurring interval and interval_count
// of a period (half_year = every 6 months).
func PeriodRecurring(p string) (string, int64) {
	switch p {
	case PeriodYear:
		return "year", 1
	case PeriodHalfYear:
		return "month", 6
	}
	return "month", 1
}

// PeriodDays is the nominal length of one period (fallback period end
// when an invoice carries none).
func PeriodDays(p string) int64 {
	switch p {
	case PeriodYear:
		return 366
	case PeriodHalfYear:
		return 184
	}
	return 31
}

// PerPeriod is the per-period price suffix: "/月" "/6个月" "/年" or
// "/month" "/6 months" "/year".
func PerPeriod(p string, en bool) string {
	switch {
	case p == PeriodYear && en:
		return "/year"
	case p == PeriodYear:
		return "/年"
	case p == PeriodHalfYear && en:
		return "/6 months"
	case p == PeriodHalfYear:
		return "/6个月"
	case en:
		return "/month"
	}
	return "/月"
}

// PeriodName is the period alone: 「1个月」「6个月」「1年」 / "1 month"
// "6 months" "1 year".
func PeriodName(p string, en bool) string {
	switch {
	case p == PeriodYear && en:
		return "1 year"
	case p == PeriodYear:
		return "1年"
	case p == PeriodHalfYear && en:
		return "6 months"
	case p == PeriodHalfYear:
		return "6个月"
	case en:
		return "1 month"
	}
	return "1个月"
}

// ValidCurrency reports whether code is an active ISO 4217 code
// (upper case).
func ValidCurrency(code string) bool { return isoCurrencies[code] }

var instanceIDRe = regexp.MustCompile(`^[\x21-\x7e]{1,200}$`)

func asInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	}
	return 0, false
}

// cleanText validates one display string: valid UTF-8, no control
// characters, no surrounding space, at most max runes; empty allowed
// only when optional.
func cleanText(v any, max int, optional bool) (string, bool) {
	s, ok := v.(string)
	if !ok || !utf8.ValidString(s) || utf8.RuneCountInString(s) > max || strings.TrimSpace(s) != s {
		return "", false
	}
	if s == "" && !optional {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return s, true
}

// ValidateOffer checks one offer object (exact key set).
func ValidateOffer(raw any) (Offer, bool) {
	obj, ok := raw.(map[string]any)
	soldRaw, hasSold := obj["sold_out"]
	want := len(offerKeys)
	if hasSold {
		want++
	}
	if !ok || len(obj) != want {
		return Offer{}, false
	}
	for _, k := range offerKeys {
		if _, ok := obj[k]; !ok {
			return Offer{}, false
		}
	}
	var o Offer
	if o.ID, ok = asInt(obj["id"]); !ok || o.ID < 1 || o.ID > maxPlanID {
		return Offer{}, false
	}
	if o.PlanID, ok = asInt(obj["plan_id"]); !ok || o.PlanID < 1 || o.PlanID > maxPlanID {
		return Offer{}, false
	}
	if o.Name, ok = cleanText(obj["name"], MaxNameRunes, false); !ok {
		return Offer{}, false
	}
	if o.NameZh, ok = cleanText(obj["name_zh"], MaxNameRunes, true); !ok {
		return Offer{}, false
	}
	if o.NameEn, ok = cleanText(obj["name_en"], MaxNameRunes, true); !ok {
		return Offer{}, false
	}
	if o.AICategory, ok = cleanText(obj["ai_category"], MaxCatRunes, true); !ok {
		return Offer{}, false
	}
	if o.Seats, ok = asInt(obj["seats"]); !ok || o.Seats < 1 || o.Seats > MaxSeats {
		return Offer{}, false
	}
	if o.PriceMinor, ok = asInt(obj["price_minor"]); !ok || o.PriceMinor < 0 || o.PriceMinor > MaxPriceMinor {
		return Offer{}, false
	}
	if o.Currency, ok = obj["currency"].(string); !ok || !ValidCurrency(o.Currency) {
		return Offer{}, false
	}
	if o.Period, ok = obj["period"].(string); !ok || !ValidPeriod(o.Period) {
		return Offer{}, false
	}
	if o.Enabled, ok = obj["enabled"].(bool); !ok {
		return Offer{}, false
	}
	if hasSold {
		// Only "sold_out": true on a disabled offer is meaningful.
		if o.SoldOut, ok = soldRaw.(bool); !ok || !o.SoldOut || o.Enabled {
			return Offer{}, false
		}
	}
	return o, true
}

// Parse validates a whole request body (exact top-level keys
// schema_version, instance_id, offers, and the optional seats).
func Parse(body map[string]any) (*Report, error) {
	_, hasSeats := body["seats"]
	want := 3
	if hasSeats {
		want++
	}
	if len(body) != want {
		return nil, ErrInvalid
	}
	if v, ok := asInt(body["schema_version"]); !ok || v != 1 {
		return nil, ErrInvalid
	}
	id, ok := body["instance_id"].(string)
	if !ok || !instanceIDRe.MatchString(id) {
		return nil, ErrInvalid
	}
	list, ok := body["offers"].([]any)
	if !ok || len(list) > MaxOffers {
		return nil, ErrInvalid
	}
	rep := &Report{InstanceID: id, Offers: make([]Offer, 0, len(list))}
	seen := map[int64]bool{}
	for _, raw := range list {
		o, ok := ValidateOffer(raw)
		if !ok || seen[o.ID] {
			return nil, ErrInvalid
		}
		seen[o.ID] = true
		rep.Offers = append(rep.Offers, o)
	}
	if hasSeats {
		st, ok := ValidateSeats(body["seats"])
		if !ok {
			return nil, ErrInvalid
		}
		rep.Seats = st
	}
	return rep, nil
}

// Execer is the write surface (identity.Conn inside the
// authorization transaction).
type Execer interface {
	Exec(query string, args ...any) (int64, error)
}

// Save replaces the instance's snapshot (and its seat report: a report
// without seats clears them).
func Save(c Execer, rep *Report, ownerID, deviceID string, now int64) error {
	raw, err := json.Marshal(rep.Offers)
	if err != nil {
		return err
	}
	_, err = c.Exec(`INSERT INTO instance_public_offers(instance_id,owner_id,device_id,offers,offer_count,reported_at)
VALUES(?,?,?,?,?,?) ON CONFLICT(instance_id) DO UPDATE SET owner_id=excluded.owner_id,device_id=excluded.device_id,
offers=excluded.offers,offer_count=excluded.offer_count,reported_at=excluded.reported_at`,
		rep.InstanceID, ownerID, deviceID, string(raw), int64(len(rep.Offers)), now)
	if err != nil {
		return err
	}
	if rep.Seats == nil {
		_, err = c.Exec(`DELETE FROM instance_seat_reports WHERE instance_id=?`, rep.InstanceID)
		if err != nil && strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return nil // a store without the table (older test schemas)
		}
		return err
	}
	seats, err := json.Marshal(rep.Seats)
	if err != nil {
		return err
	}
	if _, err := c.Exec(`INSERT INTO instance_seat_reports(instance_id,seats,reported_at) VALUES(?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET seats=excluded.seats,reported_at=excluded.reported_at`, rep.InstanceID, string(seats), now); err != nil {
		return err
	}
	// The directory row of this node (instance_directory_links, else the
	// installer's site id; directory.SiteIDFor), as report_seats.
	verified := int64(0)
	if rep.Seats.Verified {
		verified = 1
	}
	sum := sha256.Sum256([]byte(rep.InstanceID))
	_, err = c.Exec(`UPDATE partner_sites SET seats_used=?,seats_cap=?,seats_verified=?,seats_reported_at=?
WHERE id IN (SELECT site_id FROM instance_directory_links WHERE instance_id=?) OR id=?`,
		rep.Seats.Used, rep.Seats.Cap, verified, now, rep.InstanceID, "instance-"+hex.EncodeToString(sum[:]))
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "no such table") {
		return nil
	}
	return err
}

// Snapshot is one stored row.
type Snapshot struct {
	Offers     []Offer
	ReportedAt int64
}

// LoadAll reads every stored snapshot keyed by instance id. A missing
// table (centre without the hub) or a corrupt row yields no offers for
// that instance, never an error page.
func LoadAll(db *sql.DB) map[string]Snapshot {
	out := map[string]Snapshot{}
	rows, err := db.Query(`SELECT instance_id,offers,reported_at FROM instance_public_offers`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, raw string
		var at int64
		if rows.Scan(&id, &raw, &at) != nil {
			continue
		}
		var offers []Offer
		if json.Unmarshal([]byte(raw), &offers) != nil {
			continue
		}
		out[id] = Snapshot{Offers: offers, ReportedAt: at}
	}
	return out
}
