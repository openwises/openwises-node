// Package nodeconfig is the centre side of the sharer's node settings
// (central marketplace phase 2, owner 2026-11-11: "节点管理侧越简洁越好，
// 避免用户迷惑"). The owner manages each node's seat plans, prices and
// usage rates on the main site under 我的节点; the centre hands the whole
// set to the node's agent, which leaves it for the instance web to apply.
// The same document carries the node's admin sign-in key, so the owner's
// main-site account opens the node admin without a second password.
//
// Wire (POST /instance/v1/node-config, DPoP-bound instance access token,
// the same authentication as /instance/v1/offers):
//
//	request  {"schema_version":1,"instance_id":"<id>","applied_rev":<n>
//	          [,"usage":[…]][,"workspaces":{…}][,"ide_hosts":["ide-<24 hex>",…]]
//	          [,"node_release":{…}][,"caps":["update_check","relay_legs",…]]
//	          [,"upstream":[…]][,"latency":[…]]}  (upstream: upstream_state.go;
//	          latency: latency.go)
//	          (node_release: release.go; caps: update_check.go)
//	          (workspaces: workspace.go)
//	response {"rev":<n>,"config":null | <document>}
//	          [,"relays":[…]] (only with cap relay_legs: relays.go)
//	          [,"latency_probes":[…]] (only with cap latency_probe: latency.go)
//	          [,"accepts":[relay_legs?, upstream_state?, latency_probe?, …]]
//	          (only when one of those caps was requested)
//
// The document is sent only while applied_rev differs from rev:
//
//	{"schema_version":1,"instance_id":"<id>","center":"https://<centre>",
//	 "admin_sso":{"secret":"<64 hex>"},
//	 "plans":[{"ref":"np_<16 hex>","plan_id":<node plan id or 0>,
//	   "name":"…","ai_category":"…","seats":1,"price_minor":2000,
//	   "currency":"USD","period":"month|half_year|year","enabled":true
//	   [,"max_seats":3]}],   (the plan's seat cap, capacity.go; only when set)
//	 "prices":{"models":{"<model>":{"input":"3","output":"15",...}},"prefixes":{}}}
//
// A plan deleted on the main site (DeletePlan, only while nobody uses it)
// is simply missing from the next document: the node removes every plan
// it applied from the centre that the document no longer lists.
//
// prices is the node's moderation-proxy price file (MODPROXY_PRICES
// format, USD per million tokens). Plans the owner never touched are not
// listed and stay as the node has them; a listed plan is the node's
// plan from then on (its price, period and listing follow the centre).
//
// Admin sign-in. The node's 「用 OpenWises 账号登录」 sends the browser to
// AdminSSOPath with a state the node keeps in its session; the centre
// checks that the signed-in customer is the node's bound owner and sends
// the browser back to the node's own hostname (never a caller-chosen
// address) with
//
//	/admin/sso?iid=&state=&exp=&n=&sig=
//	sig = HMAC-SHA256(secret, "owsso1\n"+iid+"\n"+host+"\n"+state+"\n"+exp+"\n"+n)
//
// valid AssertionTTL seconds; the node accepts each n once.
package nodeconfig

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"openwises/platform/internal/nodelocale"
	"openwises/platform/internal/nodeplace"
	"openwises/platform/internal/publicprobe"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

// Path is the instance-channel endpoint.
const Path = "/instance/v1/node-config"

// AdminSSOPath is the centre page the node's admin sign-in goes through.
const AdminSSOPath = "/account/nodes/admin-sso"

// NodeSSOPath is the node page that takes the signed assertion;
// NodeSSOStartPath starts the sign-in on the node (sets its state).
const (
	NodeSSOPath      = "/admin/sso"
	NodeSSOStartPath = "/admin/sso/start"
)

// AssertionTTL is the lifetime of a signed admin sign-in (seconds).
const AssertionTTL = 120

// Limits.
const (
	MaxPlans      = 20
	MaxNameRunes  = 60
	MaxCatRunes   = 40
	MaxSeats      = 100
	MaxPriceMinor = int64(10_000_000) // 100,000.00
)

// Schema is the additive DDL (applied with the portal core tables).
var Schema = []string{
	SuspendSchema,
	ClaudeLimitSchema,
	DeletionSchema,
	`CREATE TABLE IF NOT EXISTS node_plans(ref TEXT PRIMARY KEY,instance_id TEXT NOT NULL,plan_id INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL,ai_category TEXT NOT NULL DEFAULT '',seats INTEGER NOT NULL,price_minor INTEGER NOT NULL,currency TEXT NOT NULL,
    period TEXT NOT NULL,enabled INTEGER NOT NULL,position INTEGER NOT NULL,limits TEXT NOT NULL DEFAULT '',max_seats_total INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS node_plans_instance ON node_plans(instance_id,position)`,
	`CREATE TABLE IF NOT EXISTS node_config(instance_id TEXT PRIMARY KEY,rev INTEGER NOT NULL,applied_rev INTEGER NOT NULL DEFAULT 0,
    applied_at INTEGER NOT NULL DEFAULT 0,polled INTEGER NOT NULL DEFAULT 0,sso_secret TEXT NOT NULL,prices TEXT NOT NULL DEFAULT '',
    seeded INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS node_seat_usage(seat_ref TEXT PRIMARY KEY,instance_id TEXT NOT NULL,usage TEXT NOT NULL,updated INTEGER NOT NULL)`,
	IDEHostsSchema,
	NodeReleaseSchema,
	NodeRemovalSchema,
	SalePauseSchema,
	RemovalScheduleSchema,
	UpdateCheckSchema[0],
	UpdateCheckSchema[1],
	RelaySchema[0],
	RelaySchema[1],
	RelayFleetSchema[0],
	RelayFleetSchema[1],
	RelayFleetSchema[2],
	RelayFleetSchema[3],
	RelayFleetSchema[4],
	RelayFleetSchema[5],
	RelayFleetSchema[6],
	NodePolicySchema,
	UpstreamStateSchema,
	OwnerLabelSchema,
	SeatIsoSchema,
	nodeplace.Schema[0],
	nodeplace.Schema[1],
	nodeplace.Schema[2],
	nodeplace.Schema[3],
	nodeplace.LatencyProxiedSchema,
}

// IDEHostsSchema holds each node's reported cloud IDE route labels
// (ide_hosts) and how far the centre's Cloudflare names follow them:
// digest is the reported set, applied_digest the set the tunnel broker
// last converged (hub.TunnelBroker.SyncIDE).
const IDEHostsSchema = `CREATE TABLE IF NOT EXISTS node_ide_hosts(instance_id TEXT PRIMARY KEY,hosts TEXT NOT NULL,digest TEXT NOT NULL,
    applied_digest TEXT NOT NULL DEFAULT '',attempts INTEGER NOT NULL DEFAULT 0,next_at INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL)`

// MaxIDEHosts bounds the IDE route labels one node reports.
const MaxIDEHosts = 32

var ideLabelRe = regexp.MustCompile(`^ide-[0-9a-f]{24}$`)

// parseIDEHosts validates a reported label list: at most MaxIDEHosts
// distinct ide-<24 hex> labels, returned sorted.
func parseIDEHosts(v any) ([]string, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > MaxIDEHosts {
		return nil, false
	}
	out := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, x := range list {
		s, ok := x.(string)
		if !ok || !ideLabelRe.MatchString(s) || seen[s] {
			return nil, false
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out, true
}

// recordIDEHosts stores the node's current IDE route labels; a changed
// set is converged again from the start (attempts and back-off reset).
func recordIDEHosts(c ChannelConn, req *Request, now int64) error {
	if req.IDEHosts == nil {
		return nil
	}
	raw, _ := json.Marshal(req.IDEHosts)
	sum := sha256.Sum256(raw)
	_, err := c.Exec(`INSERT INTO node_ide_hosts(instance_id,hosts,digest,applied_digest,attempts,next_at,updated) VALUES(?,?,?,'',0,0,?)
ON CONFLICT(instance_id) DO UPDATE SET hosts=excluded.hosts,digest=excluded.digest,
attempts=CASE WHEN node_ide_hosts.digest=excluded.digest THEN node_ide_hosts.attempts ELSE 0 END,
next_at=CASE WHEN node_ide_hosts.digest=excluded.digest THEN node_ide_hosts.next_at ELSE 0 END,updated=excluded.updated`,
		req.InstanceID, string(raw), hex.EncodeToString(sum[:]), now)
	if err != nil && missingTable(err) {
		return nil
	}
	return err
}

// Error is a refusal with owner-facing zh/en text.
type Error struct{ Code, Zh, En string }

func (e *Error) Error() string { return e.Code }

// Text is the refusal in lang.
func (e *Error) Text(lang string) string {
	if lang == "en" {
		return e.En
	}
	return e.Zh
}

var (
	ErrNotOwner  = &Error{"not_owner", "只有节点所有者可以管理这个节点。", "Only the node owner can manage this node."}
	ErrName      = &Error{"invalid_name", "请填写套餐名称（最多 60 个字）。", "Enter a plan name (up to 60 characters)."}
	ErrNameTaken = &Error{"name_taken", "这个节点已经有同名套餐。", "This node already has a plan with that name."}
	ErrCategory  = &Error{"invalid_category", "AI 类别最多 40 个字。", "The AI category can be up to 40 characters."}
	ErrSeats     = &Error{"invalid_seats", "席位数请填 1 到 100 之间的整数。", "Seats must be a whole number from 1 to 100."}
	ErrPrice     = &Error{"invalid_price", "价格请填大于 0 的金额，最多两位小数。", "Enter a price above 0 with at most two decimals."}
	// ErrPriceForSale: 上架 of an assign-only plan (no price yet).
	ErrPriceForSale = &Error{"invalid_price", "这个套餐仅用于手动分配，先设置价格再上架。", "This plan is for hand-assigned seats only. Set a price before putting it on sale."}
	ErrPeriod       = &Error{"invalid_period", "请选择付款周期。", "Choose a billing period."}
	ErrCurrency     = &Error{"invalid_currency", "请选择币种。", "Choose a currency."}
	ErrTooMany      = &Error{"too_many_plans", "每个节点最多 20 个套餐。", "A node can have up to 20 plans."}
	ErrNoPlan       = &Error{"plan_not_found", "找不到这个套餐。", "Plan not found."}
	ErrRate         = &Error{"invalid_rate", "单价请填 0 或以上的金额（每百万 tokens 的美元价），最多 6 位小数。", "Enter rates of 0 or more (US dollars per million tokens), with at most 6 decimals."}
	ErrPercent      = &Error{"invalid_percent", "请填 10 到 1000 之间的整数百分比。", "Enter a whole percentage from 10 to 1000."}
	ErrNoHost       = &Error{"node_not_connected", "节点连接正常后才能进入节点后台。请确认节点在线。", "The node must be connected first. Make sure it is online."}
	ErrLimit        = &Error{"invalid_limit", "额度请填大于 0 的美元金额，最多 6 位小数；留空表示自动分配。", "Enter allowances as US dollar amounts above 0 (up to 6 decimals); leave empty for automatic."}
	ErrState        = &Error{"invalid_request", "登录链接无效，请回到节点后台重新点击「用 OpenWises 账号登录」。", "This sign-in link is not valid. Go back to the node admin and click Sign in with OpenWises again."}
)

// extraErrors are refusals defined in other files (capacity.go).
var extraErrors []*Error

// ErrorByCode returns the refusal with code (nil when unknown).
func ErrorByCode(code string) *Error {
	for _, e := range append([]*Error{ErrNotOwner, ErrName, ErrNameTaken, ErrCategory, ErrSeats, ErrPrice, ErrPeriod, ErrCurrency,
		ErrTooMany, ErrNoPlan, ErrRate, ErrPercent, ErrNoHost, ErrState, ErrLimit}, extraErrors...) {
		if e.Code == code {
			return e
		}
	}
	return nil
}

// Plan is one owner-managed seat plan of a node.
type Plan struct {
	Ref        string `json:"ref"`
	PlanID     int64  `json:"plan_id"`
	Name       string `json:"name"`
	AICategory string `json:"ai_category"`
	Seats      int64  `json:"seats"`
	PriceMinor int64  `json:"price_minor"`
	Currency   string `json:"currency"`
	Period     string `json:"period"`
	Enabled    bool   `json:"enabled"`
	// Limits are the owner's per-AI allowances per seat (micro-dollars;
	// a family or window left out is automatic: the node splits that
	// AI's upstream capacity over the seats sold for it).
	Limits Limits `json:"-"`
	// MaxSeatsTotal is 「最多售出席位」 (0 = no limit; capacity.go). It
	// stays on the centre: the node document does not carry it.
	MaxSeatsTotal int64 `json:"-"`
}

// AssignOnlyNodeVersion is the first node release that accepts price 0 +
// "assign_only" plans (instanceweb node_config.go, node lane 2026-12-06).
const AssignOnlyNodeVersion = "1.0.27"

// PlanChangeNodeVersion is the first node release whose instance web moves
// a main-site seat to the plan of a later grant on the same seat (centre
// 93 「升级 / 换套餐」). Older nodes put such a grant in paid_review, so
// the centre offers plan changes only on nodes at this version or newer.
// 1.0.30: the published 1.0.29 does not carry the node change (5e006a4f).
const PlanChangeNodeVersion = "1.0.30"

// LimitsPctNodeVersion is the first node release whose instance web accepts
// optional per-plan limits_pct and computes allowances natively from its live
// upstream capacity (c90 node lane). Older nodes refuse unknown plan keys.
const LimitsPctNodeVersion = "1.0.33"

// NodeVersionAtLeast reports whether instance last reported a node release
// at min or newer (false when unknown).
func NodeVersionAtLeast(ctx context.Context, q Querier, instance, min string) bool {
	var v string
	if err := q.QueryRowContext(ctx, `SELECT version FROM node_release WHERE instance_id=?`, instance).Scan(&v); err != nil {
		return false
	}
	return v == min || VersionNewer(v, min)
}

// AssignOnly reports a plan without a price that is not on sale: it is
// only for hand-assigned seats (「仅分配」, 2026-12-06).
func (p Plan) AssignOnly() bool { return p.PriceMinor <= 0 && !p.Enabled }

// Families are the AI families with their own allowance per plan.
var Families = []string{"claude", "codex"}

// FamilyName is the display name of a family.
func FamilyName(f string) string {
	switch f {
	case "claude":
		return "Claude"
	case "codex":
		return "Codex"
	}
	return f
}

// Window is one family's per-seat allowance (micro-dollars, 0 = auto).
type Window struct {
	H5   int64 `json:"h5,omitempty"`
	Week int64 `json:"week,omitempty"`
}

// Limits maps family -> allowance overrides.
type Limits map[string]Window

// MaxLimit bounds one allowance (100,000 USD).
const MaxLimit = int64(100_000) * 1_000_000

// Auto reports whether no override is set.
func (l Limits) Auto() bool {
	for _, w := range l {
		if w.H5 > 0 || w.Week > 0 {
			return false
		}
	}
	return true
}

func (l Limits) clean() (Limits, error) {
	out := Limits{}
	for f, w := range l {
		known := false
		for _, x := range Families {
			known = known || x == f
		}
		if !known || w.H5 < 0 || w.Week < 0 || w.H5 > MaxLimit || w.Week > MaxLimit {
			return nil, ErrLimit
		}
		if w.H5 > 0 || w.Week > 0 {
			out[f] = w
		}
	}
	return out, nil
}

func (l Limits) raw() string {
	if l.Auto() {
		return ""
	}
	b, _ := json.Marshal(l)
	return string(b)
}

func parseLimits(raw string) Limits {
	l := Limits{}
	if raw == "" || json.Unmarshal([]byte(raw), &l) != nil {
		return Limits{}
	}
	if c, err := l.clean(); err == nil {
		return c
	}
	return Limits{}
}

// Wire is the node document form: {"claude":{"h5":"10","week":"150"}}.
func (l Limits) Wire() map[string]any {
	out := map[string]any{}
	for f, w := range l {
		e := map[string]any{}
		if w.H5 > 0 {
			e["h5"] = Dollars(w.H5)
		}
		if w.Week > 0 {
			e["week"] = Dollars(w.Week)
		}
		out[f] = e
	}
	return out
}

// Periods in display order.
var Periods = []string{"month", "half_year", "year"}

// Currencies a node can charge in (the node's offer currencies).
var Currencies = []string{"USD", "EUR", "GBP"}

var (
	planRefRe  = regexp.MustCompile(`^np_[0-9a-f]{16}$`)
	stateRe    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	instanceRe = regexp.MustCompile(`^[\x21-\x7e]{1,200}$`)
	priceRe    = regexp.MustCompile(`^\d{1,6}(\.\d{1,2})?$`)
)

// ValidPlanRef reports whether ref is a centre plan reference.
func ValidPlanRef(ref string) bool { return planRefRe.MatchString(ref) }

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func cleanText(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
}

// ParsePrice turns "20" / "19.99" into minor units.
func ParsePrice(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if !priceRe.MatchString(s) {
		return 0, false
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return 0, false
	}
	r.Mul(r, big.NewRat(100, 1))
	if !r.IsInt() {
		return 0, false
	}
	v := r.Num().Int64()
	if v <= 0 || v > MaxPriceMinor {
		return 0, false
	}
	return v, true
}

// FormatAmount renders minor units as "20" or "19.90" (form value).
func FormatAmount(minor int64) string {
	if minor%100 == 0 {
		return strconv.FormatInt(minor/100, 10)
	}
	f := strconv.FormatInt(minor%100, 10)
	if len(f) < 2 {
		f = "0" + f
	}
	return strconv.FormatInt(minor/100, 10) + "." + f
}

// Normalize validates p (Ref and PlanID untouched).
func (p *Plan) Normalize() error {
	p.Name = cleanText(p.Name)
	if p.Name == "" || utf8.RuneCountInString(p.Name) > MaxNameRunes {
		return ErrName
	}
	p.AICategory = cleanText(p.AICategory)
	if utf8.RuneCountInString(p.AICategory) > MaxCatRunes {
		return ErrCategory
	}
	if p.Seats < 1 || p.Seats > MaxSeats {
		return ErrSeats
	}
	// Assign-only (2026-12-06): a plan that is not on sale may have no
	// price (0); it is only for hand-assigned seats and shows 「仅分配」.
	if p.PriceMinor < 0 || p.PriceMinor > MaxPriceMinor || p.PriceMinor == 0 && p.Enabled {
		return ErrPrice
	}
	p.Currency = strings.ToUpper(strings.TrimSpace(p.Currency))
	okCur := false
	for _, c := range Currencies {
		okCur = okCur || c == p.Currency
	}
	if !okCur {
		return ErrCurrency
	}
	okPer := false
	for _, x := range Periods {
		okPer = okPer || x == p.Period
	}
	if !okPer {
		return ErrPeriod
	}
	l, err := p.Limits.clean()
	if err != nil {
		return err
	}
	p.Limits = l
	if p.MaxSeatsTotal < 0 || p.MaxSeatsTotal > MaxSeatsTotal {
		return ErrMaxSeats
	}
	return nil
}

// Service is the owner-facing side over the accounts DB.
type Service struct {
	DB  *sql.DB
	Now func() int64
	// Origin is the centre origin (https://openwises.com) the node sends
	// its admin sign-in to.
	Origin string
	// Official returns the official usage rates (nil = built-in list).
	Official func() *RateTable
	// Latest returns the served node release version (latest.json; ""
	// or nil = unknown), for the 「有新版本」 badge (release.go).
	Latest func() string
	// RelayKeyPath is the relay leg ticket key file (relays.go; "" = no
	// relay legs are offered).
	RelayKeyPath string
	// RelaySecrets seals relay SSH logins (relays_fleet.go; nil = SSH
	// deploy off). RelayReleaseFile is relay-release.json (relays_public.go).
	RelaySecrets     RelaySecretBox
	RelayReleaseFile string
	// Test seams (nil = real network): relay admin calls, Globalping
	// measurements and SSH dials.
	RelayHTTP    *http.Client
	RelayMeasure func(context.Context, publicprobe.Target, publicprobe.Group) (publicprobe.Stat, error)
	RelaySSHDial func(context.Context, string) (net.Conn, error)
	// RebindSigner signs an owner rebind with the receipt key
	// (licensing.IssueOwnerRebind; nil = no rebind is delivered).
	RebindSigner func(licensing.OwnerRebind) (string, error)
}

func (s *Service) now() int64 { return s.Now() }

func (s *Service) official() *RateTable {
	if s.Official != nil {
		if t := s.Official(); t != nil {
			return t
		}
	}
	return BuiltinRates()
}

// Initialize applies Schema.
func (s *Service) Initialize() error {
	for _, q := range Schema {
		if _, err := s.DB.Exec(q); err != nil {
			return err
		}
	}
	if err := Migrate(s.DB); err != nil {
		return err
	}
	// -18: listings that name a city of the list get its id (best effort;
	// the rest is listed by nodeadmin.location_report, never guessed).
	if n, bad, err := nodeplace.MigrateListings(context.Background(), s.DB, s.now()); err == nil && n+len(bad) > 0 {
		log.Printf("nodeconfig: -18 locations: %d mapped to a city, %d to pick by hand", n, len(bad))
	}
	return nil
}

// Owns reports whether owner is the node's bound owner with an active
// license.
func (s *Service) Owns(owner, instanceID string) (bool, error) {
	if owner == "" || !instanceRe.MatchString(instanceID) {
		return false, nil
	}
	var o, status string
	var end int64
	err := s.DB.QueryRow(`SELECT owner_id,status,entitlement_end FROM license_authority_bindings WHERE instance_id=?`, instanceID).Scan(&o, &status, &end)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return o == owner && status == "active" && end > s.now(), nil
}

func (s *Service) mustOwn(owner, instanceID string) error {
	ok, err := s.Owns(owner, instanceID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotOwner
	}
	return nil
}

// State is what the owner page shows for one node.
type State struct {
	Plans      []Plan
	Rates      *OwnerRates
	Rev        int64
	AppliedRev int64
	Polled     int64
	// SSO reports that the node has applied a document (it can take the
	// main-site admin sign-in).
	SSO bool
}

// Synced reports whether the node has applied the latest change.
func (st *State) Synced() bool { return st.Rev > 0 && st.AppliedRev == st.Rev }

// ensure creates the node's config row (rev 1, new sign-in key).
func ensure(tx execQuerier, instanceID string, now int64) error {
	_, err := tx.Exec(`INSERT INTO node_config(instance_id,rev,applied_rev,applied_at,polled,sso_secret,prices,seeded,updated)
VALUES(?,1,0,0,0,?,'',0,?) ON CONFLICT(instance_id) DO NOTHING`, instanceID, randHex(32), now)
	return err
}

type execQuerier interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

func bump(tx execQuerier, instanceID string, now int64) error {
	_, err := tx.Exec(`UPDATE node_config SET rev=rev+1,updated=? WHERE instance_id=?`, now, instanceID)
	return err
}

func loadPlans(q execQuerier, instanceID string) ([]Plan, error) {
	rows, err := q.Query(`SELECT ref,plan_id,name,ai_category,seats,price_minor,currency,period,enabled,limits,max_seats_total FROM node_plans WHERE instance_id=? ORDER BY position,created,ref`, instanceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Plan{}
	for rows.Next() {
		var p Plan
		var en int64
		var limits string
		if err := rows.Scan(&p.Ref, &p.PlanID, &p.Name, &p.AICategory, &p.Seats, &p.PriceMinor, &p.Currency, &p.Period, &en, &limits, &p.MaxSeatsTotal); err != nil {
			return nil, err
		}
		p.Enabled = en != 0
		p.Limits = parseLimits(limits)
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if rq, ok := q.(rowsQuerier); ok {
		applyPct(rq, instanceID, out) // centre 90: percents win
	}
	return out, nil
}

func (s *Service) tx(fn func(*sql.Tx) error) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// seed imports the node's reported public plans once, so the owner
// starts from what the node already sells.
func (s *Service) seed(tx *sql.Tx, instanceID string, now int64) error {
	var seeded int64
	if err := tx.QueryRow(`SELECT seeded FROM node_config WHERE instance_id=?`, instanceID).Scan(&seeded); err != nil {
		return err
	}
	if seeded != 0 {
		return nil
	}
	var n int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM node_plans WHERE instance_id=?`, instanceID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		var raw string
		err := tx.QueryRow(`SELECT offers FROM instance_public_offers WHERE instance_id=?`, instanceID).Scan(&raw)
		if err != nil && !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
			return err
		}
		var offers []struct {
			PlanID     int64  `json:"plan_id"`
			Name       string `json:"name"`
			NameZh     string `json:"name_zh"`
			AICategory string `json:"ai_category"`
			Seats      int64  `json:"seats"`
			PriceMinor int64  `json:"price_minor"`
			Currency   string `json:"currency"`
			Period     string `json:"period"`
			Enabled    bool   `json:"enabled"`
		}
		if raw != "" && json.Unmarshal([]byte(raw), &offers) == nil {
			names := map[string]bool{}
			for i, o := range offers {
				if i == MaxPlans {
					break
				}
				p := Plan{Ref: "np_" + randHex(8), PlanID: o.PlanID, Name: o.Name, AICategory: o.AICategory, Seats: o.Seats,
					PriceMinor: o.PriceMinor, Currency: o.Currency, Period: o.Period, Enabled: o.Enabled}
				if p.Name == "" {
					p.Name = o.NameZh
				}
				if r := []rune(cleanText(p.Name)); len(r) > MaxNameRunes {
					p.Name = string(r[:MaxNameRunes])
				}
				if r := []rune(cleanText(p.AICategory)); len(r) > MaxCatRunes {
					p.AICategory = string(r[:MaxCatRunes])
				}
				if p.PlanID < 1 || p.Normalize() != nil || names[strings.ToLower(p.Name)] {
					continue
				}
				names[strings.ToLower(p.Name)] = true
				if err := insertPlan(tx, instanceID, p, int64(i), now); err != nil {
					return err
				}
			}
		}
	}
	if _, err := tx.Exec(`UPDATE node_config SET seeded=1 WHERE instance_id=?`, instanceID); err != nil {
		return err
	}
	return bump(tx, instanceID, now)
}

func missingTable(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "no such table") || strings.Contains(m, "does not exist")
}

func insertPlan(tx execQuerier, instanceID string, p Plan, pos, now int64) error {
	en := int64(0)
	if p.Enabled {
		en = 1
	}
	_, err := tx.Exec(`INSERT INTO node_plans(ref,instance_id,plan_id,name,ai_category,seats,price_minor,currency,period,enabled,position,limits,max_seats_total,created,updated)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, p.Ref, instanceID, p.PlanID, p.Name, p.AICategory, p.Seats, p.PriceMinor, p.Currency, p.Period, en, pos, p.Limits.raw(), p.MaxSeatsTotal, now, now)
	return err
}

// Load returns the owner's view of a node (seeding plans on first use).
func (s *Service) Load(owner, instanceID string) (*State, error) {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return nil, err
	}
	now := s.now()
	st := &State{}
	err := s.tx(func(tx *sql.Tx) error {
		if err := ensure(tx, instanceID, now); err != nil {
			return err
		}
		if err := s.seed(tx, instanceID, now); err != nil {
			return err
		}
		var prices string
		if err := tx.QueryRow(`SELECT rev,applied_rev,polled,prices FROM node_config WHERE instance_id=?`, instanceID).Scan(&st.Rev, &st.AppliedRev, &st.Polled, &prices); err != nil {
			return err
		}
		st.SSO = st.AppliedRev > 0
		st.Rates = parseOwnerRates(prices)
		var err error
		st.Plans, err = loadPlans(tx, instanceID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

// SavePlan adds (Ref "") or edits a plan of the owner's node.
func (s *Service) SavePlan(owner, instanceID string, p Plan) error {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return err
	}
	if err := s.restricted(owner); err != nil {
		return err
	}
	if p.Enabled && s.saleHeld(instanceID) {
		return ErrSaleHold
	}
	if p.Enabled && s.locationMissing(instanceID) {
		return ErrLocationRequired
	}
	if err := p.Normalize(); err != nil {
		return err
	}
	// Claude seat rule (capacity.go): default and upper bound.
	// The limit is node-wide (Kris 2026-11-21): the caps of all enabled
	// Claude plans together (at least what each has sold) stay within
	// 4 × Claude Max accounts.
	if IsClaude(p.AICategory, p.Name) {
		limit := s.ClaudeLimit(instanceID)
		others, own, err := s.claudeOthers(instanceID, p)
		if err != nil {
			return err
		}
		allowed := limit - others
		if allowed < own {
			allowed = own // seats already sold on this plan stay
		}
		if p.MaxSeatsTotal == 0 {
			p.MaxSeatsTotal = allowed
			if p.MaxSeatsTotal < 1 {
				if p.Enabled {
					return ClaudeRuleError(limit, others, allowed)
				}
				p.MaxSeatsTotal = 1
			}
		}
		if p.MaxSeatsTotal > limit || p.Enabled && p.MaxSeatsTotal > allowed {
			return ClaudeRuleError(limit, others, allowed)
		}
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		if err := ensure(tx, instanceID, now); err != nil {
			return err
		}
		if err := s.seed(tx, instanceID, now); err != nil {
			return err
		}
		plans, err := loadPlans(tx, instanceID)
		if err != nil {
			return err
		}
		found := false
		for _, x := range plans {
			if x.Ref == p.Ref {
				found = true
				continue
			}
			if strings.EqualFold(x.Name, p.Name) {
				return ErrNameTaken
			}
		}
		if p.Ref == "" {
			if len(plans) >= MaxPlans {
				return ErrTooMany
			}
			p.Ref = "np_" + randHex(8)
			if err := insertPlan(tx, instanceID, p, int64(len(plans)), now); err != nil {
				return err
			}
		} else {
			if !found {
				return ErrNoPlan
			}
			en := int64(0)
			if p.Enabled {
				en = 1
			}
			if _, err := tx.Exec(`UPDATE node_plans SET name=?,ai_category=?,seats=?,price_minor=?,currency=?,period=?,enabled=?,limits=?,max_seats_total=?,updated=? WHERE ref=? AND instance_id=?`,
				p.Name, p.AICategory, p.Seats, p.PriceMinor, p.Currency, p.Period, en, p.Limits.raw(), p.MaxSeatsTotal, now, p.Ref, instanceID); err != nil {
				return err
			}
		}
		return bump(tx, instanceID, now)
	})
}

// SetEnabled lists (true) or withdraws (false) a plan.
func (s *Service) SetEnabled(owner, instanceID, ref string, enabled bool) error {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return err
	}
	if enabled && s.saleHeld(instanceID) {
		return ErrSaleHold
	}
	if enabled && s.locationMissing(instanceID) {
		return ErrLocationRequired
	}
	if enabled {
		if err := s.restricted(owner); err != nil {
			return err
		}
	}
	if !ValidPlanRef(ref) {
		return ErrNoPlan
	}
	// An assign-only plan (no price) is put on sale only after a price is set.
	if enabled {
		var price int64
		if err := s.DB.QueryRow(`SELECT price_minor FROM node_plans WHERE ref=? AND instance_id=?`, ref, instanceID).Scan(&price); err == nil && price <= 0 {
			return ErrPriceForSale
		}
	}
	// Putting a Claude plan back on sale obeys the node-wide Claude seat
	// rule like saving it does (walkthrough 2026-11-29: 上架 let two
	// enabled plans each keep the whole limit).
	if enabled {
		if err := s.claudeRoomFor(instanceID, ref); err != nil {
			return err
		}
	}
	now := s.now()
	en := int64(0)
	if enabled {
		en = 1
	}
	return s.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE node_plans SET enabled=?,updated=? WHERE ref=? AND instance_id=?`, en, now, ref, instanceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNoPlan
		}
		return bump(tx, instanceID, now)
	})
}

// SaveRates stores the owner's usage rates (nil = official rates).
func (s *Service) SaveRates(owner, instanceID string, r *OwnerRates) error {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return err
	}
	if err := s.restricted(owner); err != nil {
		return err
	}
	raw := ""
	if r != nil && !r.Official() {
		if err := r.Validate(); err != nil {
			return err
		}
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		raw = string(b)
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		if err := ensure(tx, instanceID, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE node_config SET prices=? WHERE instance_id=?`, raw, instanceID); err != nil {
			return err
		}
		return bump(tx, instanceID, now)
	})
}

// OfficialRates is the official table the page pre-fills.
func (s *Service) OfficialRates() *RateTable { return s.official() }

// AdminReady reports whether the node applied a document (it holds the
// admin sign-in key).
func (s *Service) AdminReady(instanceID string) (bool, error) {
	var applied int64
	err := s.DB.QueryRow(`SELECT applied_rev FROM node_config WHERE instance_id=?`, instanceID).Scan(&applied)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return false, nil
	}
	return applied > 0, err
}

// NodeHost is the hostname the node admin opens on: the node's
// platform hostname ("" = not connected).
func (s *Service) NodeHost(instanceID string) (string, error) {
	hosts, err := s.nodeHosts(instanceID)
	if err != nil || len(hosts) == 0 {
		return "", err
	}
	return hosts[0], nil
}

// nodeHosts are the hostnames an admin sign-in may return to (node
// custom domains were cancelled 2026-11-11: only the connector hostname).
func (s *Service) nodeHosts(instanceID string) ([]string, error) {
	out := []string{}
	var host, owner, bindOwner string
	var usable int64
	err := s.DB.QueryRow(`SELECT d.hostname,d.usable,d.owner_id,b.owner_id FROM instance_connector_delivery d JOIN license_authority_bindings b ON b.instance_id=d.instance_id WHERE d.instance_id=?`,
		instanceID).Scan(&host, &usable, &owner, &bindOwner)
	if err == nil && usable != 0 && host != "" && owner == bindOwner {
		out = append(out, strings.ToLower(host))
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
		return nil, err
	}
	return out, nil
}

// SSOSig is the assertion signature (the node computes the same).
func SSOSig(secret, iid, host, state string, exp int64, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("owsso1\n" + iid + "\n" + host + "\n" + state + "\n" + strconv.FormatInt(exp, 10) + "\n" + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

// AdminSSO checks that owner may enter the node admin and returns the
// node URL carrying the signed assertion. host is the hostname the node
// was opened on; it must be one of the node's own hostnames.
func (s *Service) AdminSSO(owner, instanceID, host, state string) (string, error) {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return "", err
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if !stateRe.MatchString(state) {
		return "", ErrState
	}
	hosts, err := s.nodeHosts(instanceID)
	if err != nil {
		return "", err
	}
	if len(hosts) == 0 {
		return "", ErrNoHost
	}
	okHost := false
	for _, h := range hosts {
		okHost = okHost || h == host
	}
	if !okHost {
		return "", ErrState
	}
	var secret string
	var applied int64
	err = s.DB.QueryRow(`SELECT sso_secret,applied_rev FROM node_config WHERE instance_id=?`, instanceID).Scan(&secret, &applied)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && applied == 0) {
		return "", ErrNoHost
	}
	if err != nil {
		return "", err
	}
	exp := s.now() + AssertionTTL
	n := randHex(16)
	q := url.Values{"iid": {instanceID}, "state": {state}, "exp": {strconv.FormatInt(exp, 10)}, "n": {n},
		"sig": {SSOSig(secret, instanceID, host, state, exp, n)}}
	return "https://" + host + NodeSSOPath + "?" + q.Encode(), nil
}

// ---- instance channel ----

// Request is one validated channel request.
type Request struct {
	InstanceID string
	AppliedRev int64
	// Usage is the node's per-AI usage of its main-site seats (percent
	// of each window), forwarded for the buyers' 「我的席位」.
	Usage []SeatUsage
	// Workspaces is the node's cloud workspace data of its main-site
	// seats (workspace.go), forwarded for OpenWises Desktop.
	Workspaces *Workspaces
	// IDEHosts is the node's cloud IDE route labels (nil = not
	// reported; an empty list removes every IDE hostname).
	IDEHosts []string
	// Release is the node's version and last automatic update
	// (release.go; nil = not reported).
	Release *NodeRelease
	// Caps is the node's declared capabilities (update_check.go; nil =
	// not reported).
	Caps []string
	// Upstream is the node's upstream account report (upstream_state.go;
	// nil = not reported or malformed).
	Upstream []UpstreamAccount
	// SeatIsoCodes is the seat isolation finding list (seat_iso.go; nil =
	// not reported or malformed).
	SeatIsoCodes []string
	// Latency is the node's round trips to the probe points (latency.go;
	// nil = not reported or malformed).
	Latency []nodeplace.RTT
	// TZ is the node's IANA time zone (agent 1.0.15+, nodelocale; "" =
	// not sent or invalid): the provisional listing location.
	TZ string
	// RebindAck is the agent's owner rebind ack (owner_rebind.go; nil =
	// none or malformed).
	RebindAck *RebindAck
	// AuthOwner / AuthDevice are the authenticated owner and device of
	// the request (set by the route after authorization, never parsed).
	AuthOwner, AuthDevice string
}

// SeatUsage is one seat's usage: family -> window -> percent.
type SeatUsage struct {
	SeatRef string
	Usage   map[string]UsagePct
	// State is the optional per-family state (node 1.0.14+): "ok",
	// "upstream_signed_out" or "no_data"; nil = not reported (unknown).
	State map[string]string
	// Activity (cap seat_activity, node 1.0.24): last session activity
	// (unix s, 0 = never) and conversation runs in the last 24 h; HasActivity
	// is false when the node did not send them.
	LastActive, Conv24h int64
	HasActivity         bool
}

// CapSeatActivity is the capability of a node agent (1.0.24+) that adds
// last_active / conv_24h to each seat's usage; the agent sends them only
// after a reply listed it in "accepts".
const CapSeatActivity = "seat_activity"

// Bounds of the seat activity values.
const (
	MaxLastActive = int64(1) << 40
	MaxConv24h    = 10000
)

// UsageStates are the accepted per-family usage states.
var UsageStates = map[string]bool{"ok": true, "upstream_signed_out": true, "no_data": true}

// UsagePct is one family's usage in percent (0..100).
type UsagePct struct {
	H5   int64 `json:"h5"`
	Week int64 `json:"week"`
	// H5Reset is when the current 5-hour window resets (unix seconds;
	// 0 = not reported; node 1.0.14+ sends "h5_reset").
	H5Reset int64 `json:"h5_reset,omitempty"`
}

// UsageWarnPct is the 5-hour share at which buyers are warned (Kris
// 2026-11-21: 「本 5 小时额度已用 80%，约 X 点恢复」).
const UsageWarnPct = 80

// H5ResetAt is the reported reset time when it is plausible (in the next
// six hours), else 0.
func (u UsagePct) H5ResetAt(now int64) int64 {
	if u.H5Reset > now && u.H5Reset <= now+6*3600 {
		return u.H5Reset
	}
	return 0
}

// MaxUsageSeats bounds one usage report.
const MaxUsageSeats = 200

var seatRefRe = regexp.MustCompile(`^sco_[0-9a-f]{32}$`)

func parseUsage(v any) ([]SeatUsage, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > MaxUsageSeats {
		return nil, false
	}
	out := []SeatUsage{}
	seen := map[string]bool{}
	for _, raw := range list {
		obj, ok := raw.(map[string]any)
		_, hasState := obj["state"]
		_, hasLast := obj["last_active"]
		_, hasConv := obj["conv_24h"]
		if hasLast != hasConv {
			return nil, false
		}
		want := 2
		if hasState {
			want++
		}
		if hasLast {
			want += 2
		}
		if !ok || len(obj) != want {
			return nil, false
		}
		ref, ok1 := obj["seat_ref"].(string)
		fams, ok2 := obj["usage"].(map[string]any)
		if !ok1 || !ok2 || !seatRefRe.MatchString(ref) || seen[ref] || len(fams) > len(Families) {
			return nil, false
		}
		seen[ref] = true
		su := SeatUsage{SeatRef: ref, Usage: map[string]UsagePct{}}
		if hasLast {
			la, ok1 := asInt(obj["last_active"])
			cv, ok2 := asInt(obj["conv_24h"])
			if !ok1 || !ok2 || la < 0 || la > MaxLastActive || cv < 0 || cv > MaxConv24h {
				return nil, false
			}
			su.LastActive, su.Conv24h, su.HasActivity = la, cv, true
		}
		for f, wv := range fams {
			known := false
			for _, x := range Families {
				known = known || x == f
			}
			w, ok := wv.(map[string]any)
			_, hasReset := w["h5_reset"]
			if !known || !ok || len(w) != 2 && !(len(w) == 3 && hasReset) {
				return nil, false
			}
			h5, ok1 := asInt(w["h5"])
			wk, ok2 := asInt(w["week"])
			if !ok1 || !ok2 || h5 < 0 || h5 > 100 || wk < 0 || wk > 100 {
				return nil, false
			}
			pct := UsagePct{H5: h5, Week: wk}
			if hasReset {
				r, ok := asInt(w["h5_reset"])
				if !ok || r < 0 || r > 1<<40 {
					return nil, false
				}
				pct.H5Reset = r
			}
			su.Usage[f] = pct
		}
		if hasState {
			st, ok := obj["state"].(map[string]any)
			if !ok || len(st) > len(Families) {
				return nil, false
			}
			su.State = map[string]string{}
			for f, v := range st {
				known := false
				for _, x := range Families {
					known = known || x == f
				}
				val, ok := v.(string)
				if !known || !ok || !UsageStates[val] {
					return nil, false
				}
				su.State[f] = val
			}
		}
		out = append(out, su)
	}
	return out, true
}

// ErrInvalid is every malformed request.
var ErrInvalid = errors.New("invalid_request")

func asInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		if x == float64(int64(x)) {
			return int64(x), true
		}
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	}
	return 0, false
}

// Parse validates a request body (exact keys; "usage", "workspaces"
// and "ide_hosts" optional).
func Parse(body map[string]any) (*Request, error) {
	_, hasUsage := body["usage"]
	_, hasWorkspaces := body["workspaces"]
	_, hasIDE := body["ide_hosts"]
	_, hasRelease := body["node_release"]
	_, hasCaps := body["caps"]
	_, hasTZ := body["tz"]
	_, hasUpstream := body["upstream"]
	_, hasSeatIso := body["seat_iso_codes"]
	_, hasLatency := body["latency"]
	_, hasRebindAck := body["owner_rebind_ack"]
	want := 3
	if hasRebindAck {
		want++
	}
	if hasLatency {
		want++
	}
	if hasSeatIso {
		want++
	}
	if hasUpstream {
		want++
	}
	if hasTZ {
		want++
	}
	if hasCaps {
		want++
	}
	if hasRelease {
		want++
	}
	if hasUsage {
		want++
	}
	if hasWorkspaces {
		want++
	}
	if hasIDE {
		want++
	}
	if len(body) != want {
		return nil, ErrInvalid
	}
	if v, ok := asInt(body["schema_version"]); !ok || v != 1 {
		return nil, ErrInvalid
	}
	id, ok := body["instance_id"].(string)
	if !ok || !instanceRe.MatchString(id) {
		return nil, ErrInvalid
	}
	rev, ok := asInt(body["applied_rev"])
	if !ok || rev < 0 || rev > 1<<53 {
		return nil, ErrInvalid
	}
	req := &Request{InstanceID: id, AppliedRev: rev}
	if hasTZ {
		// An invalid zone is dropped, never allowed to stop the report.
		req.TZ = nodelocale.CleanTimezone(body["tz"])
	}
	if hasUsage {
		u, ok := parseUsage(body["usage"])
		if !ok {
			return nil, ErrInvalid
		}
		req.Usage = u
	}
	if hasWorkspaces {
		// A malformed workspace report is dropped, never allowed to stop
		// the node's plans and prices from arriving (workspace.go).
		if ws, ok := parseWorkspaces(body["workspaces"]); ok {
			req.Workspaces = ws
		}
	}
	if hasIDE {
		// A malformed list is dropped, never allowed to stop the
		// node's plans and prices from arriving.
		if hosts, ok := parseIDEHosts(body["ide_hosts"]); ok {
			req.IDEHosts = hosts
		}
	}
	if hasCaps {
		// A malformed list is dropped (update_check.go).
		if caps, ok := parseCaps(body["caps"]); ok {
			req.Caps = caps
		}
	}
	if hasUpstream {
		// A malformed list is dropped (upstream_state.go).
		if up, ok := parseUpstream(body["upstream"], hasCap(req.Caps, CapUpstreamSpend)); ok {
			req.Upstream = up
		}
	}
	if hasSeatIso {
		// A malformed list is dropped (seat_iso.go).
		if codes, ok := parseSeatIsoCodes(body["seat_iso_codes"]); ok {
			req.SeatIsoCodes = codes
		}
	}
	if hasLatency {
		// A malformed or oversized report is dropped (latency.go).
		if l, ok := nodeplace.ParseLatency(body["latency"]); ok {
			req.Latency = l
		}
	}
	if hasRebindAck {
		// A malformed ack is dropped (owner_rebind.go).
		if ack, ok := parseRebindAck(body["owner_rebind_ack"]); ok {
			req.RebindAck = ack
		}
	}
	if hasRelease {
		// A malformed report is dropped (release.go).
		if rel, ok := parseNodeRelease(body["node_release"]); ok {
			req.Release = rel
		}
	}
	return req, nil
}

// ChannelConn is the write surface inside the authorization
// transaction (identity.Conn).
type ChannelConn interface {
	Exec(query string, args ...any) (int64, error)
	Query(query string, args ...any) ([]*identity.Row, error)
}

func rowStr(r *identity.Row, k string) string { return r.Str(k) }

func rowInt(r *identity.Row, k string) int64 { return r.Int(k) }

// Exchange records the node's applied revision and returns the
// response value for the authenticated instance.
func (s *Service) Exchange(c ChannelConn, req *Request, now int64) (map[string]any, error) {
	if _, err := c.Exec(`INSERT INTO node_config(instance_id,rev,applied_rev,applied_at,polled,sso_secret,prices,seeded,updated)
VALUES(?,1,0,0,0,?,'',0,?) ON CONFLICT(instance_id) DO NOTHING`, req.InstanceID, randHex(32), now); err != nil {
		return nil, err
	}
	// Owner rebind after a transfer (owner_rebind.go): before the
	// revision is read, an applied rebind bumps it.
	rebind, err := s.ownerRebindStep(c, req, now)
	if err != nil {
		return nil, err
	}
	rows, err := c.Query(`SELECT rev,applied_rev,sso_secret,prices,sent_fp FROM node_config WHERE instance_id=?`, req.InstanceID)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, errors.New("nodeconfig: config row missing")
	}
	cfg := rows[0]
	rev := rowInt(cfg, "rev")
	if req.AppliedRev == rev && rowInt(cfg, "applied_rev") != rev {
		if _, err := c.Exec(`UPDATE node_config SET applied_rev=?,applied_at=?,polled=? WHERE instance_id=?`, rev, now, now, req.InstanceID); err != nil {
			return nil, err
		}
	} else if _, err := c.Exec(`UPDATE node_config SET polled=? WHERE instance_id=?`, now, req.InstanceID); err != nil {
		return nil, err
	}
	if err := recordUsage(c, req, now); err != nil {
		return nil, err
	}
	if err := recordWorkspaces(c, req, now); err != nil {
		return nil, err
	}
	if err := recordWorkspaceDisk(c, req, now); err != nil {
		return nil, err
	}
	// Storage quota resets the node has applied leave the document.
	if err := pruneAppliedWSQuotaResets(c, req.InstanceID, req.AppliedRev); err != nil {
		return nil, err
	}
	if err := recordIDEHosts(c, req, now); err != nil {
		return nil, err
	}
	if err := recordNodeRelease(c, req, now); err != nil {
		return nil, err
	}
	if err := recordCaps(c, req, now); err != nil {
		return nil, err
	}
	if err := recordUpstream(c, req, now); err != nil {
		return nil, err
	}
	if err := recordSeatIso(c, req, now); err != nil {
		return nil, err
	}
	if err := recordLatency(c, req, now); err != nil {
		return nil, err
	}
	if err := nodelocale.RecordLocaleHint(func(q string, args ...any) error { _, e := c.Exec(q, args...); return e }, req.InstanceID, req.TZ, "", nodelocale.SourceReport, now); err != nil {
		return nil, err
	}
	doc, err := s.configDoc(c, req, cfg)
	if err != nil {
		return nil, err
	}
	// Issue: official price changes (or any other config input) reach
	// nodes without an owner save. sent_fp is "rev:sha256(config)"; the
	// same rev with a different config bumps rev once.
	{
		fp := configFingerprint(doc)
		stored := rowStr(cfg, "sent_fp")
		cur := strconv.FormatInt(rev, 10) + ":" + fp
		switch {
		case stored == cur:
		case strings.HasPrefix(stored, strconv.FormatInt(rev, 10)+":"), stored == "" && req.AppliedRev == rev:
			rev++
			if _, err := c.Exec(`UPDATE node_config SET rev=?,sent_fp=?,updated=? WHERE instance_id=? AND rev=?`, rev, strconv.FormatInt(rev, 10)+":"+fp, now, req.InstanceID, rev-1); err != nil {
				return nil, err
			}
		default:
			if _, err := c.Exec(`UPDATE node_config SET sent_fp=? WHERE instance_id=?`, cur, req.InstanceID); err != nil {
				return nil, err
			}
		}
	}
	reply := map[string]any{"rev": rev, "config": doc}
	if req.AppliedRev == rev {
		reply["config"] = nil
	} else if _, has := doc["ws_quotas"]; has {
		if err := markWSQuotaResetsSent(c, req.InstanceID, rev); err != nil {
			return nil, err
		}
	}
	// Reply keys beyond {config, rev} only for a node that declared a
	// reply-level capability (agents <= 1.0.14 check the keys exactly).
	accepts := []any{}
	if hasCap(req.Caps, CapRelayLegs) {
		legs, err := s.relayLegs(c, req.InstanceID, now)
		if err != nil {
			return nil, err
		}
		reply["relays"] = legs
		accepts = append(accepts, CapRelayLegs)
	}
	// upstream_state: the agent sends "upstream" only after it was
	// accepted (upstream_state.go).
	if hasCap(req.Caps, CapUpstreamState) {
		accepts = append(accepts, CapUpstreamState)
		// upstream_spend (node 1.0.45): spend per account and window
		// (capacity_auto.go), only together with upstream_state.
		if hasCap(req.Caps, CapUpstreamSpend) {
			accepts = append(accepts, CapUpstreamSpend)
		}
	}
	// seat_activity: the agent adds last_active / conv_24h to the usage
	// only after it was accepted (node 1.0.24).
	if hasCap(req.Caps, CapSeatActivity) {
		accepts = append(accepts, CapSeatActivity)
	}
	// seat isolation: the agent sends "seat_iso_codes" only after one
	// of its seat_iso caps was accepted (seat_iso.go).
	for _, c := range []string{CapSeatIsoOK, CapSeatIsoDegraded} {
		if hasCap(req.Caps, c) {
			accepts = append(accepts, c)
		}
	}
	// latency_probe: the probe points to measure; the agent sends
	// "latency" only after it was accepted (latency.go).
	if hasCap(req.Caps, CapLatencyProbe) {
		reply["latency_probes"] = latencyProbes()
		accepts = append(accepts, CapLatencyProbe)
	}
	if hasCap(req.Caps, CapOwnerRebind) {
		for k, v := range rebind {
			reply[k] = v
		}
		accepts = append(accepts, CapOwnerRebind)
	}
	if len(accepts) > 0 {
		reply["accepts"] = accepts
	}
	return reply, nil
}

// configDoc builds the config document sent to the node.
func (s *Service) configDoc(c ChannelConn, req *Request, cfg *identity.Row) (map[string]any, error) {
	prows, err := c.Query(`SELECT ref,plan_id,name,ai_category,seats,price_minor,currency,period,enabled,limits,max_seats_total FROM node_plans WHERE instance_id=? ORDER BY position,created,ref`, req.InstanceID)
	if err != nil {
		return nil, err
	}
	claudeLimit := int64(ClaudeSeatsPerMax)
	if srows, err := c.Query(`SELECT seats FROM instance_seat_reports WHERE instance_id=?`, req.InstanceID); err == nil && len(srows) == 1 {
		var r SeatReport
		if json.Unmarshal([]byte(rowStr(srows[0], "seats")), &r) == nil {
			claudeLimit = r.ClaudeLimit()
		}
	} else if err != nil && !missingTable(err) {
		return nil, err
	}
	// Assign-only plans (price 0, not on sale) go on the wire as price 0 +
	// "assign_only" only to nodes that accept them (AssignOnlyNodeVersion);
	// older nodes refuse price 0 and unknown plan keys, so they get the
	// smallest price (0.01, never on sale, never shown by the centre).
	assignOnlyWire := false
	limitsPctWire := false
	if vrows, err := c.Query(`SELECT version FROM node_release WHERE instance_id=?`, req.InstanceID); err == nil && len(vrows) == 1 {
		v := rowStr(vrows[0], "version")
		assignOnlyWire = v == AssignOnlyNodeVersion || VersionNewer(v, AssignOnlyNodeVersion)
		limitsPctWire = v == LimitsPctNodeVersion || VersionNewer(v, LimitsPctNodeVersion)
	}
	pctByRef := map[string]map[string]map[string]float64{}
	if limitsPctWire {
		if rows, err := c.Query(`SELECT ref,family,h5,week FROM node_plan_pct WHERE instance_id=?`, req.InstanceID); err == nil {
			for _, pr := range rows {
				ref, fam := rowStr(pr, "ref"), rowStr(pr, "family")
				h5, wk := rowInt(pr, "h5"), rowInt(pr, "week")
				if h5 <= 0 && wk <= 0 {
					continue
				}
				w := map[string]float64{}
				if h5 > 0 {
					w["h5"] = float64(h5) / 10
				}
				if wk > 0 {
					w["week"] = float64(wk) / 10
				}
				if pctByRef[ref] == nil {
					pctByRef[ref] = map[string]map[string]float64{}
				}
				pctByRef[ref][fam] = w
			}
		} else if !missingTable(err) {
			return nil, err
		}
	}
	// go-centre-111: a pinned AI gets dollars worked out from the pin
	// (limits_pct left out for it), so the node applies the real
	// capacity whatever its own tier table says.
	// go-centre-114: a measured AI (capacity_auto.go) is sent the same way.
	pins := overrides(autoC(c, req.InstanceID), pinsC(c, req.InstanceID))
	var pinCap map[string]Window
	if len(pins) > 0 {
		pinCap = capacityC(c, req.InstanceID)
	}
	plans := []any{}
	for _, r := range prows {
		plan := map[string]any{
			"ref": rowStr(r, "ref"), "plan_id": rowInt(r, "plan_id"), "name": rowStr(r, "name"), "ai_category": rowStr(r, "ai_category"),
			"seats": rowInt(r, "seats"), "price_minor": rowInt(r, "price_minor"), "currency": rowStr(r, "currency"),
			"period": rowStr(r, "period"), "enabled": rowInt(r, "enabled") != 0,
			"limits": parseLimits(rowStr(r, "limits")).Wire(),
		}
		if lp := pctByRef[rowStr(r, "ref")]; len(lp) > 0 && len(pins) > 0 {
			lim := parseLimits(rowStr(r, "limits"))
			rest := map[string]map[string]float64{}
			for fam, w := range lp {
				c, ok := pinCap[fam]
				if _, pinned := pins[fam]; !pinned || !ok {
					rest[fam] = w
					continue
				}
				x := Window{}
				if v := w["h5"]; v > 0 && c.H5 > 0 {
					x.H5 = max(int64(math.Round(float64(c.H5)*v/100)), 1)
				}
				if v := w["week"]; v > 0 && c.Week > 0 {
					x.Week = max(int64(math.Round(float64(c.Week)*v/100)), 1)
				}
				lim[fam] = x
			}
			plan["limits"] = lim.Wire()
			pctByRef[rowStr(r, "ref")] = rest
		}
		if rowInt(r, "price_minor") <= 0 && rowInt(r, "enabled") == 0 {
			if assignOnlyWire {
				plan["price_minor"], plan["assign_only"] = int64(0), true
			} else {
				plan["price_minor"] = int64(1)
			}
		}
		// The seat cap divides the upstream capacity per seat on the node
		// (sent only when set: older nodes refuse unknown plan keys).
		if m := EffectiveMax(rowInt(r, "max_seats_total"), IsClaude(rowStr(r, "ai_category"), rowStr(r, "name")), claudeLimit); m > 0 {
			plan["max_seats"] = m
		}
		if lp := pctByRef[rowStr(r, "ref")]; len(lp) > 0 {
			plan["limits_pct"] = lp
		}
		plans = append(plans, plan)
	}
	doc := map[string]any{
		"schema_version": int64(1),
		"instance_id":    req.InstanceID,
		"center":         s.Origin,
		"admin_sso":      map[string]any{"secret": rowStr(cfg, "sso_secret")},
		"plans":          plans,
		"prices":         parseOwnerRates(rowStr(cfg, "prices")).File(s.official()),
	}
	// 「立即检查更新」 only to nodes that declared it (update_check.go).
	at, err := updateCheckAt(c, req)
	if err != nil {
		return nil, err
	}
	if at > 0 {
		doc["update_check"] = map[string]any{"at": at}
	}
	// Admin-set seat policy, only to nodes that declared it (seat_policy.go).
	p, err := seatPolicyFor(c, req)
	if err != nil {
		return nil, err
	}
	if p != nil {
		doc["seat_policy"] = p
	}
	// go-centre-94: centre storage quota overrides (ws_storage.go), only to
	// nodes that read them.
	q, err := wsQuotasDoc(c, req.InstanceID)
	if err != nil {
		return nil, err
	}
	if q != nil {
		doc["ws_quotas"] = q
	}
	return doc, nil
}

func configFingerprint(doc map[string]any) string {
	raw, _ := json.Marshal(doc)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// recordUsage stores the reported usage of this instance's main-site
// seats (a seat of another instance is ignored).
func recordUsage(c ChannelConn, req *Request, now int64) error {
	for _, u := range req.Usage {
		rows, err := c.Query(`SELECT instance_id FROM seat_market WHERE seat_ref=?`, u.SeatRef)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		if len(rows) != 1 || rows[0].Str("instance_id") != req.InstanceID {
			continue
		}
		raw, _ := json.Marshal(u.Usage)
		state := ""
		if u.State != nil {
			b, _ := json.Marshal(u.State)
			state = string(b)
		}
		if _, err := c.Exec(`INSERT INTO node_seat_usage(seat_ref,instance_id,usage,updated,usage_state) VALUES(?,?,?,?,?)
ON CONFLICT(seat_ref) DO UPDATE SET instance_id=excluded.instance_id,usage=excluded.usage,updated=excluded.updated,usage_state=excluded.usage_state`, u.SeatRef, req.InstanceID, string(raw), now, state); err != nil {
			return err
		}
		if u.HasActivity {
			if _, err := c.Exec(`UPDATE node_seat_usage SET last_active=?,conv_24h=?,activity_at=? WHERE seat_ref=?`, u.LastActive, u.Conv24h, now, u.SeatRef); err != nil {
				return err
			}
		}
	}
	return nil
}

// UsageFresh is how long a usage report is shown.
const UsageFresh = 2 * 3600

// SeatActivity is a seat's reported activity (node 1.0.24).
type SeatActivity struct {
	LastActive, Conv24h, At int64
}

// SeatActivityOf returns the latest reported activity by seat ref (a seat
// whose node never reported it is missing).
func (s *Service) SeatActivityOf(refs []string) map[string]SeatActivity {
	out := map[string]SeatActivity{}
	for _, ref := range refs {
		var a SeatActivity
		if err := s.DB.QueryRow(`SELECT last_active,conv_24h,activity_at FROM node_seat_usage WHERE seat_ref=?`, ref).Scan(&a.LastActive, &a.Conv24h, &a.At); err != nil || a.At == 0 {
			continue
		}
		out[ref] = a
	}
	return out
}

// SeatUsageOf returns fresh usage by seat ref (missing = none).
func (s *Service) SeatUsageOf(refs []string) map[string]map[string]UsagePct {
	out := map[string]map[string]UsagePct{}
	for _, ref := range refs {
		var raw string
		var updated int64
		if err := s.DB.QueryRow(`SELECT usage,updated FROM node_seat_usage WHERE seat_ref=?`, ref).Scan(&raw, &updated); err != nil {
			continue
		}
		if s.now()-updated > UsageFresh {
			continue
		}
		m := map[string]UsagePct{}
		if json.Unmarshal([]byte(raw), &m) == nil && len(m) > 0 {
			out[ref] = m
		}
	}
	return out
}

// UsageLine is the buyer's one line per AI, e.g.
// 「Claude：本 5 小时已用 40%，本周已用 12%」.
func UsageLine(lang, family string, u UsagePct) string {
	h5, wk := strconv.FormatInt(u.H5, 10), strconv.FormatInt(u.Week, 10)
	if lang == "en" {
		return FamilyName(family) + ": " + h5 + "% of this 5-hour window used, " + wk + "% of this week"
	}
	return FamilyName(family) + "：本 5 小时已用 " + h5 + "%，本周已用 " + wk + "%"
}

// claudeOthers is the Claude seats the node's other Claude plans take
// (enabled: their cap or, when higher, their sold seats; withdrawn: sold
// seats only) and the seats sold on p itself.
func (s *Service) claudeOthers(instanceID string, p Plan) (others, own int64, err error) {
	ctx, now := context.Background(), s.now()
	use, err := ClaudeNodeUse(ctx, s.DB, instanceID, now, "")
	if err != nil {
		return 0, 0, err
	}
	plans, err := loadPlans(s.DB, instanceID)
	if err != nil {
		return 0, 0, err
	}
	counted := map[int64]bool{}
	for _, x := range plans {
		id := nodePlanID(ctx, s.DB, instanceID, x)
		sold := use.ByPlan[id]
		if x.Ref == p.Ref && p.Ref != "" {
			own = sold
			counted[id] = true
			continue
		}
		if !IsClaude(x.AICategory, x.Name) {
			continue
		}
		counted[id] = true
		take := sold
		if x.Enabled && x.MaxSeatsTotal > take {
			take = x.MaxSeatsTotal
		}
		others += take
	}
	// Claude plans the node sells that the main site does not manage.
	for id, sold := range use.ByPlan {
		if !counted[id] && id > 0 {
			others += sold
		}
	}
	return others, own, nil
}

// ClaudeRoom is the node-wide Claude numbers for the plan with ref ("" =
// a new plan): the node limit, what other Claude plans take, and the most
// this plan may be set to. The plan editor shows them with ErrSeatRule.
func (s *Service) ClaudeRoom(instanceID, ref string) (limit, others, allowed int64) {
	limit = s.ClaudeLimit(instanceID)
	others, own, err := s.claudeOthers(instanceID, Plan{Ref: ref})
	if err != nil {
		return limit, 0, limit
	}
	allowed = limit - others
	if allowed < own {
		allowed = own
	}
	return limit, others, allowed
}

// claudeRoomFor refuses enabling the Claude plan ref when its seat cap is
// above what the node's other Claude plans leave (ErrSeatRule with the
// numbers); non-Claude and unknown plans pass (the update reports those).
func (s *Service) claudeRoomFor(instanceID, ref string) error {
	plans, err := loadPlans(s.DB, instanceID)
	if err != nil {
		return err
	}
	for _, p := range plans {
		if p.Ref != ref || !IsClaude(p.AICategory, p.Name) {
			continue
		}
		limit := s.ClaudeLimit(instanceID)
		others, own, err := s.claudeOthers(instanceID, p)
		if err != nil {
			return err
		}
		allowed := limit - others
		if allowed < own {
			allowed = own
		}
		if p.MaxSeatsTotal > allowed || allowed < 1 {
			return ClaudeRuleError(limit, others, allowed)
		}
	}
	return nil
}
