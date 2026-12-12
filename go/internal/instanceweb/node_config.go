package instanceweb

// node_config.go — central marketplace phase 2, node side (owner
// 2026-11-11: sharers use only their main-site account; "节点管理侧越简洁
// 越好，避免用户迷惑"). The owner manages this node's seat plans, prices,
// per-AI allowances and usage rates under 我的节点 on the main site; the
// centre sends the set to the agent (POST /instance/v1/node-config), which
// leaves it in the hand-off directory:
//
//	node-config.json          agent: {"schema_version":1,"rev":N,"config":{...}}
//	node-config.applied.json  web:   {"schema_version":1,"rev":N} once applied
//
// Applying a revision (RunPlatformOrders pass):
//
//   - plans: every listed plan is this node's plan from then on (mapping
//     market_plans ref -> plans.id; a listed plan_id adopts that existing
//     plan). Name, period (duration), AI category and seats follow the
//     centre; its offer (an existing one of the same period, else a new
//     subscription offer) takes the price, currency and listing; other
//     offers of that plan are switched off. A new plan starts with every
//     model of the node and a monthly dollar limit equal to its monthly
//     price; the usage limits stay editable on the node's Plans page.
//     Plans the owner never touched stay as they are. A plan applied
//     from the centre earlier that the document no longer lists was
//     deleted on the main site: its plan and offers are removed, or, while
//     a user or an order still refers to it, its offers are switched off
//     (removeDeletedNodePlans). With a listed plan
//     the plan display mode becomes "entrance" (the centre sells only
//     what the public snapshot shows).
//   - per-AI allowances: market_plans.limits (per seat, USD per 5 hours /
//     week; '' = automatic), read by the family limits writer.
//   - usage rates: the moderation proxy's price file (MODPROXY_PRICES
//     format) at PLATFORM_MODPROXY_PRICES (default <data dir>/
//     modproxy-prices.json, "off" = none), atomic and only when changed.
//   - admin sign-in: the centre origin, this instance's id and the
//     per-node secret, encrypted in kv (node_sso_*), see admin_sso.go.
//
// A document that fails validation is not applied (and not acknowledged);
// the next pass retries.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	nodeConfigName        = "node-config.json"
	nodeConfigAppliedName = "node-config.applied.json"
	nodeConfigMaxFile     = 128 * 1024
	kvNodeConfigRev       = "node_config_rev"
	kvNodeSSOSecret       = "node_sso_secret"
	kvNodeSSOCenter       = "node_sso_center"
	kvNodeSSOInstance     = "node_sso_instance"
)

var (
	nodePlanRefRe = regexp.MustCompile(`^np_[0-9a-f]{16}$`)
	nodeSecretRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	nodeDecimalRe = regexp.MustCompile(`^\d{1,9}(\.\d{1,6})?$`)
	nodeFamilies  = map[string]bool{"claude": true, "codex": true}
)

// NodePlan is one centre-managed plan.
type NodePlan struct {
	Ref        string                       `json:"ref"`
	PlanID     int64                        `json:"plan_id"`
	Name       string                       `json:"name"`
	AICategory string                       `json:"ai_category"`
	Seats      int64                        `json:"seats"`
	PriceMinor int64                        `json:"price_minor"`
	Currency   string                       `json:"currency"`
	Period     string                       `json:"period"`
	Enabled    bool                         `json:"enabled"`
	Limits     map[string]map[string]string `json:"limits"`
	// MaxSeats is the plan's seat cap (optional; owner rule 2026-11-12:
	// per-seat allowance = upstream capacity ÷ seat cap).
	MaxSeats int64 `json:"max_seats,omitempty"`
	// AssignOnly (centre 87, node 1.0.27): a plan without a price that is
	// never on sale, only for hand-assigned seats (「仅分配」); price_minor
	// is then 0. The centre sends it only to nodes on 1.0.27 or newer.
	AssignOnly bool `json:"assign_only,omitempty"`
	// LimitsPct (centre 90, node 1.0.33): optional per-family percent of
	// the node's live upstream capacity (0 < pct <= 100 per h5/week).
	// The centre sends it only to nodes on 1.0.33 or newer.
	LimitsPct map[string]map[string]float64 `json:"limits_pct,omitempty"`
}

// NodeConfigDoc is the centre document.
type NodeConfigDoc struct {
	SchemaVersion int    `json:"schema_version"`
	InstanceID    string `json:"instance_id"`
	Center        string `json:"center"`
	AdminSSO      struct {
		Secret string `json:"secret"`
	} `json:"admin_sso"`
	Plans  []NodePlan      `json:"plans"`
	Prices json.RawMessage `json:"prices"`
	// 1.0.15, optional: sent only to agents that report the seat_policy
	// capability (centre -15a).
	SeatPolicy *NodeSeatPolicy `json:"seat_policy,omitempty"`
	// 1.0.29, optional (centre go-centre-94, op nodeadmin.ws_quota): storage
	// quota overrides the centre admin set per buyer account. quota_bytes
	// null = back to the node default. Refs without a seat here are skipped.
	WSQuotas []NodeWSQuota `json:"ws_quotas,omitempty"`
}

// NodeWSQuota is one centre-set storage quota override.
type NodeWSQuota struct {
	BuyerRef   string `json:"buyer_ref"`
	QuotaBytes *int64 `json:"quota_bytes"`
}

// NodeSeatPolicy is the per-node seat policy from the centre.
type NodeSeatPolicy struct {
	// UpstreamWeekStopPct: stop an upstream account (and, when every
	// account of a family is stopped, the family) at this share of its
	// weekly window; resume 5 points below or at its reset. Default 92.
	UpstreamWeekStopPct *int `json:"upstream_week_stop_pct,omitempty"`
	// NoH5Limit: no 5-hour share at all (h5 = week) on this node.
	NoH5Limit *bool `json:"no_h5_limit,omitempty"`
}

type nodeConfigFile struct {
	SchemaVersion int           `json:"schema_version"`
	Rev           int64         `json:"rev"`
	Config        NodeConfigDoc `json:"config"`
}

var errNodeConfig = errors.New("node config: invalid document")

func nodeDecimal(s string) bool { return nodeDecimalRe.MatchString(s) }

// validate checks the document strictly.
func (d *NodeConfigDoc) validate() error {
	if d.SchemaVersion != 1 || !platformInstanceRe.MatchString(d.InstanceID) || !nodeSecretRe.MatchString(d.AdminSSO.Secret) || len(d.Plans) > 20 {
		return errNodeConfig
	}
	if sp := d.SeatPolicy; sp != nil && sp.UpstreamWeekStopPct != nil && (*sp.UpstreamWeekStopPct < 50 || *sp.UpstreamWeekStopPct > 100) {
		return errNodeConfig
	}
	u, err := url.Parse(d.Center)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errNodeConfig
	}
	seen := map[string]bool{}
	for _, p := range d.Plans {
		cur := strings.ToUpper(p.Currency)
		if !nodePlanRefRe.MatchString(p.Ref) || seen[p.Ref] || p.PlanID < 0 || strings.TrimSpace(p.Name) == "" || utf8.RuneCountInString(p.Name) > 60 ||
			utf8.RuneCountInString(p.AICategory) > 40 || p.Seats < 1 || p.Seats > 100 || p.PriceMinor > 10_000_000 ||
			(p.PriceMinor < 1 && !(p.AssignOnly && p.PriceMinor == 0 && !p.Enabled)) || (p.AssignOnly && (p.Enabled || p.PriceMinor != 0)) ||
			(cur != "USD" && cur != "EUR" && cur != "GBP") || (p.Period != "month" && p.Period != "half_year" && p.Period != "year") ||
			p.MaxSeats < 0 || p.MaxSeats > 10000 {
			return errNodeConfig
		}
		seen[p.Ref] = true
		for f, w := range p.Limits {
			if !nodeFamilies[f] {
				return errNodeConfig
			}
			for k, v := range w {
				// d30 accepted from node 1.0.45 (a centre may send it once
				// the fleet runs 1.0.45; older nodes refuse the document).
				if (k != "h5" && k != "week" && k != "d30") || !nodeDecimal(v) {
					return errNodeConfig
				}
			}
		}
		for f, w := range p.LimitsPct {
			if !nodeFamilies[f] {
				return errNodeConfig
			}
			for k, v := range w {
				if (k != "h5" && k != "week") || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 || v > 100 {
					return errNodeConfig
				}
			}
		}
	}
	if _, err := nodePriceFile(d.Prices); err != nil {
		return err
	}
	if len(d.WSQuotas) > 10000 {
		return errNodeConfig
	}
	refs := map[string]bool{}
	for _, q := range d.WSQuotas {
		if !marketBuyerRe.MatchString(q.BuyerRef) || refs[q.BuyerRef] || (q.QuotaBytes != nil && (*q.QuotaBytes < 0 || *q.QuotaBytes > WSQuotaMax)) {
			return errNodeConfig
		}
		refs[q.BuyerRef] = true
	}
	return nil
}

// nodePriceFile validates the price document (MODPROXY_PRICES format:
// "models"/"prefixes" of name -> {input, output, cache_read?,
// cache_write_5m?, cache_write_1h?} decimal strings, plus the optional
// long-context tier: long_above (whole tokens) with long_input and
// long_output, and long_cache_read?, long_cache_write_5m?,
// long_cache_write_1h?) and returns its canonical bytes.
func nodePriceFile(raw json.RawMessage) ([]byte, error) {
	var f struct {
		Models   map[string]map[string]string `json:"models"`
		Prefixes map[string]map[string]string `json:"prefixes"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if len(raw) == 0 || dec.Decode(&f) != nil || len(f.Models)+len(f.Prefixes) > 200 {
		return nil, errNodeConfig
	}
	for _, set := range []map[string]map[string]string{f.Models, f.Prefixes} {
		for name, m := range set {
			if strings.TrimSpace(name) == "" || len(name) > 100 {
				return nil, errNodeConfig
			}
			if _, ok := m["input"]; !ok {
				return nil, errNodeConfig
			}
			if _, ok := m["output"]; !ok {
				return nil, errNodeConfig
			}
			_, tier := m["long_above"]
			for k, v := range m {
				switch k {
				case "input", "output", "cache_read", "cache_write_5m", "cache_write_1h":
				case "long_above":
					if n, err := strconv.ParseInt(v, 10, 64); err != nil || n <= 0 || strconv.FormatInt(n, 10) != v {
						return nil, errNodeConfig
					}
					continue
				case "long_input", "long_output", "long_cache_read", "long_cache_write_5m", "long_cache_write_1h":
					if !tier {
						return nil, errNodeConfig
					}
				default:
					return nil, errNodeConfig
				}
				if !nodeDecimal(v) {
					return nil, errNodeConfig
				}
			}
			if _, in := m["long_input"]; tier && !in {
				return nil, errNodeConfig
			}
			if _, out := m["long_output"]; tier && !out {
				return nil, errNodeConfig
			}
		}
	}
	if f.Models == nil {
		f.Models = map[string]map[string]string{}
	}
	if f.Prefixes == nil {
		f.Prefixes = map[string]map[string]string{}
	}
	out, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// ModproxyPricesPath is where the usage-rate file is written ("" = off).
func (a *App) ModproxyPricesPath() string {
	v := strings.TrimSpace(os.Getenv("PLATFORM_MODPROXY_PRICES"))
	switch v {
	case "off":
		return ""
	case "":
		return filepath.Join(a.Settings.DataDir, "modproxy-prices.json")
	}
	return v
}

func nodeConfigTables(ctx context.Context, c interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}) error {
	// In schema mode verify the table comes from EnsureNodeTables (start).
	_, err := c.ExecContext(ctx, MarketPlansSchema)
	return err
}

func readNodeConfig(path string) (*nodeConfigFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, nodeConfigMaxFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > nodeConfigMaxFile {
		return nil, errNodeConfig
	}
	// 1.0.15: unknown keys at the top level of "config" are dropped (up to
	// 1.0.14 they made the whole document invalid, so every new centre key
	// was a breaking change); the file envelope and the plans stay strict.
	raw = dropUnknownConfigKeys(raw)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc nodeConfigFile
	if err := dec.Decode(&doc); err != nil || doc.SchemaVersion != 1 || doc.Rev < 1 {
		return nil, errNodeConfig
	}
	if err := doc.Config.validate(); err != nil {
		return nil, err
	}
	return &doc, nil
}

// nodeConfigRev is the applied revision (0 = none).
func (a *App) nodeConfigRev(ctx context.Context) int64 {
	v, ok, err := a.Store.KVGet(ctx, kvNodeConfigRev)
	if err != nil || !ok {
		return 0
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

// NodePlansManaged reports whether the main site manages this node's
// plans (the admin Plans page then says so in one line).
func (a *App) NodePlansManaged(ctx context.Context) bool { return a.nodeConfigRev(ctx) > 0 }

// ApplyNodeConfig applies a newer node-config.json; it reports whether
// a revision was applied.
func (a *App) ApplyNodeConfig(ctx context.Context) (bool, error) {
	if a.PlatformOrdersDir == "" {
		return false, nil
	}
	doc, err := readNodeConfig(filepath.Join(a.PlatformOrdersDir, nodeConfigName))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if doc.Rev == a.nodeConfigRev(ctx) {
		return false, a.writeNodeConfigApplied(doc.Rev)
	}
	cfg := &doc.Config
	if err := a.applyNodePlans(ctx, cfg.Plans); err != nil {
		return false, err
	}
	if path := a.ModproxyPricesPath(); path != "" {
		data, _ := nodePriceFile(cfg.Prices)
		if old, err := os.ReadFile(path); err != nil || !bytes.Equal(old, data) {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return false, err
			}
			if err := writePrivateBytes(path, data); err != nil {
				return false, err
			}
		}
	}
	for _, q := range cfg.WSQuotas {
		n := int64(-1)
		if q.QuotaBytes != nil {
			n = *q.QuotaBytes
		}
		if err := a.SetWorkspaceQuota(ctx, q.BuyerRef, n, "centre"); err != nil && !errors.Is(err, ErrQuotaValue) {
			return false, err
		}
	}
	now := a.nowUnix()
	for _, kv := range [][2]string{{kvNodeSSOSecret, cfg.AdminSSO.Secret}, {kvNodeSSOCenter, strings.TrimRight(cfg.Center, "/")},
		{kvNodeSSOInstance, cfg.InstanceID}, {kvNodeConfigRev, strconv.FormatInt(doc.Rev, 10)},
		{kvNodeNoH5Limit, cfg.SeatPolicy.noH5()}, {kvNodeWeekStopPct, cfg.SeatPolicy.stopPct()}} {
		if err := a.Store.KVSet(ctx, kv[0], kv[1], now); err != nil {
			return false, err
		}
	}
	if err := a.audit(ctx, nil, "openwises", "node.config_applied", "rev "+strconv.FormatInt(doc.Rev, 10),
		fmt.Sprintf("%d plans from the main site; usage rates updated", len(cfg.Plans))); err != nil {
		return false, err
	}
	a.publicOffersChanged(ctx)
	return true, a.writeNodeConfigApplied(doc.Rev)
}

func (a *App) writeNodeConfigApplied(rev int64) error {
	path := filepath.Join(a.PlatformOrdersDir, nodeConfigAppliedName)
	want := `{"rev":` + strconv.FormatInt(rev, 10) + `,"schema_version":1}` + "\n"
	if old, err := os.ReadFile(path); err == nil && string(old) == want {
		return nil
	}
	return writePrivateJSON(path, map[string]any{"schema_version": 1, "rev": rev})
}

// writePrivateBytes writes data to path atomically, mode 0600.
func writePrivateBytes(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".node-config-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func nodePeriodDays(period string) int64 {
	switch period {
	case "half_year":
		return 182
	case "year":
		return 365
	}
	return 30
}

func nodePeriodMonths(period string) int64 {
	switch period {
	case "half_year":
		return 6
	case "year":
		return 12
	}
	return 1
}

// nodeOfferMatches reports whether an existing offer row sells period.
func nodeOfferMatches(o map[string]any, period string) bool {
	if pyStr(o["kind"]) == "subscription" {
		return pyStr(o["interval"]) == period
	}
	days, _ := toInt64(o["duration_days"])
	switch period {
	case "month":
		return days >= 28 && days <= 31
	case "half_year":
		return days >= 180 && days <= 184
	}
	return days == 365 || days == 366
}

func (a *App) applyNodePlans(ctx context.Context, plans []NodePlan) error {
	if err := nodeConfigTables(ctx, a.Store.DB); err != nil {
		return err
	}
	cols, err := a.Store.Columns(ctx, "plans")
	if err != nil {
		return err
	}
	now := a.nowUnix()
	listed := false
	err = a.Store.withTx(ctx, func(c *sql.Conn) error {
		for _, p := range plans {
			name := strings.TrimSpace(p.Name)
			days := nodePeriodDays(p.Period)
			planID := int64(0)
			if row, err := connRow(ctx, c, "SELECT plan_id FROM market_plans WHERE ref=?", p.Ref); err != nil {
				return err
			} else if row != nil {
				planID, _ = toInt64(row["plan_id"])
			}
			if planID == 0 && p.PlanID > 0 {
				planID = p.PlanID
			}
			if planID > 0 {
				if row, err := connRow(ctx, c, "SELECT id FROM plans WHERE id=?", planID); err != nil {
					return err
				} else if row == nil {
					planID = 0
				}
			}
			// Keep names unique: another plan of the same name gets this
			// one a short suffix.
			unique := name
			for i := 2; ; i++ {
				row, err := connRow(ctx, c, "SELECT id FROM plans WHERE name=? AND id<>?", unique, planID)
				if err != nil {
					return err
				}
				if row == nil {
					break
				}
				unique = name + " (" + strconv.Itoa(i) + ")"
			}
			if planID == 0 {
				monthly := float64(p.PriceMinor) / 100 / float64(nodePeriodMonths(p.Period))
				// Seat plans include the SSH workspace by default (owner 2026-11-14 「默认开 SSH」):
				// key-only login, used by OpenWises Desktop folder sync; revoked at seat expiry.
				res, err := c.ExecContext(ctx, "INSERT INTO plans(name,duration_days,month_cost,models,ssh_access,created_at) VALUES(?,?,?,'',1,?)", unique, days, monthly, now)
				if err != nil {
					return err
				}
				planID, _ = res.LastInsertId()
				if err := a.audit(ctx, c, "openwises", "plan.create", unique, "from the main site"); err != nil {
					return err
				}
			} else if _, err := c.ExecContext(ctx, "UPDATE plans SET name=?,duration_days=? WHERE id=?", unique, days, planID); err != nil {
				return err
			}
			for _, col := range []string{"ai_category_en", "ai_category_zh"} {
				if cols[col] {
					if _, err := c.ExecContext(ctx, "UPDATE plans SET "+col+"=? WHERE id=?", p.AICategory, planID); err != nil {
						return err
					}
				}
			}
			// The plan's offer of this period takes price and listing.
			rows, err := c.QueryContext(ctx, "SELECT o.*,p.duration_days FROM payment_offers o JOIN plans p ON p.id=o.plan_id WHERE o.plan_id=? ORDER BY o.id", planID)
			if err != nil {
				return err
			}
			offers, err := scanRows(rows)
			if err != nil {
				return err
			}
			en := 0
			if p.Enabled {
				en, listed = 1, true
			}
			cur := strings.ToLower(p.Currency)
			var keep any
			for _, o := range offers {
				if keep == nil && nodeOfferMatches(o, p.Period) {
					keep = o["id"]
				}
			}
			if keep == nil {
				res, err := c.ExecContext(ctx, "INSERT INTO payment_offers(plan_id,amount,currency,kind,interval,enabled,updated_at) VALUES(?,?,?,'subscription',?,?,?)"+
					" ON CONFLICT(plan_id,kind,interval) DO UPDATE SET amount=excluded.amount,currency=excluded.currency,enabled=excluded.enabled,updated_at=excluded.updated_at",
					planID, p.PriceMinor, cur, p.Period, en, now)
				if err != nil {
					return err
				}
				id, _ := res.LastInsertId()
				keep = id
				if row, err := connRow(ctx, c, "SELECT id FROM payment_offers WHERE plan_id=? AND kind='subscription' AND interval=?", planID, p.Period); err != nil {
					return err
				} else if row != nil {
					keep = row["id"]
				}
			} else if _, err := c.ExecContext(ctx, "UPDATE payment_offers SET amount=?,currency=?,enabled=?,updated_at=? WHERE id=?", p.PriceMinor, cur, en, now, keep); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, "UPDATE payment_offers SET enabled=0,updated_at=? WHERE plan_id=? AND id<>? AND enabled=1", now, planID, keep); err != nil {
				return err
			}
			limits := ""
			if len(p.Limits) > 0 {
				b, _ := json.Marshal(p.Limits)
				limits = string(b)
			}
			limitsPct := ""
			if len(p.LimitsPct) > 0 {
				b, _ := json.Marshal(p.LimitsPct)
				limitsPct = string(b)
			}
			if _, err := c.ExecContext(ctx, "INSERT INTO market_plans(ref,plan_id,seats,ai_category,limits,max_seats,updated_at,limits_pct) VALUES(?,?,?,?,?,?,?,?)"+
				" ON CONFLICT(ref) DO UPDATE SET plan_id=excluded.plan_id,seats=excluded.seats,ai_category=excluded.ai_category,limits=excluded.limits,max_seats=excluded.max_seats,updated_at=excluded.updated_at,limits_pct=excluded.limits_pct",
				p.Ref, planID, p.Seats, p.AICategory, limits, p.MaxSeats, now, limitsPct); err != nil {
				return err
			}
		}
		return a.removeDeletedNodePlans(ctx, c, plans, now)
	})
	if err != nil {
		return err
	}
	// Plans managed on the main site: the node reports them (listed ones
	// for sale, off-sale ones with enabled false, see public_offers.go).
	if listed || len(plans) > 0 {
		return a.Store.KVSet(ctx, "pay_plan_visibility", "entrance", now)
	}
	return nil
}

// nodeManagedPlans maps plan id -> (seats, AI category) of centre-managed
// plans (nil when none).
func (a *App) nodeManagedPlans(ctx context.Context) map[int64][2]string {
	rows, err := a.Store.Rows(ctx, "SELECT plan_id,seats,ai_category FROM market_plans")
	if err != nil || len(rows) == 0 {
		return nil
	}
	out := map[int64][2]string{}
	for _, r := range rows {
		id, _ := toInt64(r["plan_id"])
		seats, _ := toInt64(r["seats"])
		out[id] = [2]string{strconv.FormatInt(seats, 10), pyStr(r["ai_category"])}
	}
	return out
}

// removeDeletedNodePlans handles the centre-managed plans (market_plans)
// the document no longer lists: deleted on the main site. A plan no user
// and no order refers to is removed with its offers; otherwise its
// offers are switched off and the plan stays for those users. Either way
// it is no longer centre-managed.
func (a *App) removeDeletedNodePlans(ctx context.Context, c *sql.Conn, plans []NodePlan, now int64) error {
	listed := map[string]bool{}
	for _, p := range plans {
		listed[p.Ref] = true
	}
	rows, err := c.QueryContext(ctx, "SELECT ref,plan_id FROM market_plans ORDER BY ref")
	if err != nil {
		return err
	}
	managed, err := scanRows(rows)
	if err != nil {
		return err
	}
	for _, m := range managed {
		ref := pyStr(m["ref"])
		if listed[ref] {
			continue
		}
		planID, _ := toInt64(m["plan_id"])
		inUse := false
		for _, q := range []string{"SELECT 1 FROM users WHERE plan_id=? LIMIT 1", "SELECT 1 FROM payment_orders WHERE plan_id=? LIMIT 1"} {
			row, err := connRow(ctx, c, q, planID)
			if err != nil {
				return err
			}
			inUse = inUse || row != nil
		}
		name := ""
		if row, err := connRow(ctx, c, "SELECT name FROM plans WHERE id=?", planID); err != nil {
			return err
		} else if row != nil {
			name = pyStr(row["name"])
		}
		if inUse {
			if _, err := c.ExecContext(ctx, "UPDATE payment_offers SET enabled=0,updated_at=? WHERE plan_id=? AND enabled=1", now, planID); err != nil {
				return err
			}
			if err := a.audit(ctx, c, "openwises", "plan.withdraw", name, "deleted on the main site; kept for its users"); err != nil {
				return err
			}
		} else if name != "" {
			if _, err := c.ExecContext(ctx, "DELETE FROM payment_offers WHERE plan_id=?", planID); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, "DELETE FROM plans WHERE id=?", planID); err != nil {
				return err
			}
			if err := a.audit(ctx, c, "openwises", "plan.delete", name, "deleted on the main site"); err != nil {
				return err
			}
		}
		if _, err := c.ExecContext(ctx, "DELETE FROM market_plans WHERE ref=?", ref); err != nil {
			return err
		}
	}
	return nil
}

// Seat policy kv (1.0.15).
const (
	kvNodeNoH5Limit   = "node_no_h5_limit"            // "1" = h5 follows week
	kvNodeWeekStopPct = "node_upstream_week_stop_pct" // "" = default
)

func (p *NodeSeatPolicy) noH5() string {
	if p != nil && p.NoH5Limit != nil && *p.NoH5Limit {
		return "1"
	}
	return ""
}

func (p *NodeSeatPolicy) stopPct() string {
	if p != nil && p.UpstreamWeekStopPct != nil {
		return strconv.Itoa(*p.UpstreamWeekStopPct)
	}
	return ""
}

// nodeConfigKeys are the "config" keys this node knows.
var nodeConfigKeys = map[string]bool{"schema_version": true, "instance_id": true, "center": true, "admin_sso": true,
	"plans": true, "prices": true, "seat_policy": true, "ws_quotas": true}

// dropUnknownConfigKeys removes unknown top-level keys of "config"; any
// other shape is returned unchanged (the strict decode then judges it).
func dropUnknownConfigKeys(raw []byte) []byte {
	var file map[string]json.RawMessage
	if json.Unmarshal(raw, &file) != nil {
		return raw
	}
	var cfg map[string]json.RawMessage
	if c, ok := file["config"]; !ok || json.Unmarshal(c, &cfg) != nil {
		return raw
	}
	dropped := false
	for k := range cfg {
		if !nodeConfigKeys[k] {
			delete(cfg, k)
			dropped = true
		}
	}
	if !dropped {
		return raw
	}
	c, err := json.Marshal(cfg)
	if err != nil {
		return raw
	}
	file["config"] = c
	out, err := json.Marshal(file)
	if err != nil {
		return raw
	}
	return out
}
