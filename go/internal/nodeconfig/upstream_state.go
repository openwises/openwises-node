package nodeconfig

// upstream_state.go — the node's per-upstream-account report (-15a,
// agreed with the node agent 1.0.15, connectivity/nodeconfig115.go):
//
//	request  {…,"caps":[…,"upstream_state"],
//	          "upstream":[{"ref":"<12 hex>","family":"claude|codex","tier":"…",
//	                       "status":"ok|exhausted|needs_login|lapsed|disabled|canceled_pending",
//	                       "until":<unix>,"h5_used":<0..100|null>,"week_used":<0..100|null>,
//	                       "week_reset":<unix>,"changed_at":<unix>}]}
//	reply    {…,"accepts":[…,"upstream_state"]}
//
// The agent sends "upstream" only after a reply listed upstream_state in
// "accepts", and the centre lists it only for a request that declared the
// cap (agents <= 1.0.14 require the reply keys to be exactly {config,
// rev}). The latest list per node replaces the stored rows (an account
// missing from the list was removed on the node). The ref is the node's
// own hash of the account; no e-mail or token ever arrives.

import (
	"regexp"
	"sort"
)

// CapUpstreamState is the capability of a node agent that reports its
// upstream accounts.
const CapUpstreamState = "upstream_state"

// CapUpstreamSpend (node 1.0.45, capacity_auto.go): each upstream entry
// also carries "spend_h5" and "spend_week", what the node gateway billed
// through that account in the current window at official API prices
// (micro-USD, null = not known). Sent only after the centre accepted the
// cap; it needs upstream_state.
const CapUpstreamSpend = "upstream_spend"

// MaxUpstreamSpend bounds one reported spend (micro-USD, USD 1M).
const MaxUpstreamSpend = 1_000_000_000_000

// UpstreamStateSchema holds the latest report per node and account.
const UpstreamStateSchema = `CREATE TABLE IF NOT EXISTS node_upstream_state(instance_id TEXT NOT NULL,ref TEXT NOT NULL,family TEXT NOT NULL,tier TEXT NOT NULL DEFAULT '',status TEXT NOT NULL,until INTEGER NOT NULL DEFAULT 0,h5_used INTEGER NOT NULL DEFAULT -1,week_used INTEGER NOT NULL DEFAULT -1,week_reset INTEGER NOT NULL DEFAULT 0,changed_at INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL,PRIMARY KEY(instance_id,ref))`

// MaxUpstreamRows bounds one report (the agent's limit).
const MaxUpstreamRows = 32

var (
	upstreamRefRe    = regexp.MustCompile(`^[0-9a-f]{12}$`)
	upstreamTiers    = map[string]bool{"": true, "pro": true, "max_5x": true, "ultra": true, "plus": true, "prolite": true, "team": true}
	UpstreamStatuses = map[string]bool{"ok": true, "exhausted": true, "needs_login": true, "lapsed": true, "disabled": true, "canceled_pending": true}
)

// UpstreamAccount is one reported upstream account (H5Used / WeekUsed
// -1 = not known).
type UpstreamAccount struct {
	Ref, Family, Tier, Status string
	Until, WeekReset          int64
	H5Used, WeekUsed          int64
	ChangedAt, Updated        int64
	// SpendH5 / SpendWeek: gateway spend in the window (micro-USD; -1 =
	// not known or not reported).
	SpendH5, SpendWeek int64
}

// SignedOut reports whether the account needs a new sign-in on the node.
func (u UpstreamAccount) SignedOut() bool { return u.Status == "needs_login" || u.Status == "lapsed" }

// WeekStopped reports whether the node stopped the account at its weekly
// line (or the upstream week is used up) and it has not resumed yet.
func (u UpstreamAccount) WeekStopped(now int64) bool {
	if u.Status != "exhausted" || u.Until != 0 && u.Until <= now {
		return false
	}
	// A used-up 5-hour window is not a week stop.
	return !(u.H5Used >= 100 && u.WeekUsed < 90)
}

var upstreamKeys = []string{"ref", "family", "tier", "status", "until", "h5_used", "week_used", "week_reset", "changed_at"}

var upstreamSpendKeys = append(append([]string{}, upstreamKeys...), "spend_h5", "spend_week")

// parseUpstream validates the list (exact keys; with spend, the request
// declared upstream_spend and every entry has both spend keys); ok=false
// drops it.
func parseUpstream(v any, spend bool) ([]UpstreamAccount, bool) {
	keys := upstreamKeys
	if spend {
		keys = upstreamSpendKeys
	}
	list, ok := v.([]any)
	if !ok || len(list) > MaxUpstreamRows {
		return nil, false
	}
	out := []UpstreamAccount{}
	seen := map[string]bool{}
	for _, raw := range list {
		obj, ok := raw.(map[string]any)
		if !ok || len(obj) != len(keys) {
			return nil, false
		}
		for _, k := range keys {
			if _, has := obj[k]; !has {
				return nil, false
			}
		}
		ref, _ := obj["ref"].(string)
		fam, _ := obj["family"].(string)
		tier, okT := obj["tier"].(string)
		st, _ := obj["status"].(string)
		if !upstreamRefRe.MatchString(ref) || seen[ref] || (fam != "claude" && fam != "codex") || !okT || !upstreamTiers[tier] || !UpstreamStatuses[st] {
			return nil, false
		}
		seen[ref] = true
		u := UpstreamAccount{Ref: ref, Family: fam, Tier: tier, Status: st, H5Used: -1, WeekUsed: -1, SpendH5: -1, SpendWeek: -1}
		for k, dst := range map[string]*int64{"until": &u.Until, "week_reset": &u.WeekReset, "changed_at": &u.ChangedAt} {
			n, ok := asInt(obj[k])
			if !ok || n < 0 || n > 1<<40 {
				return nil, false
			}
			*dst = n
		}
		for k, dst := range map[string]*int64{"h5_used": &u.H5Used, "week_used": &u.WeekUsed} {
			if obj[k] == nil {
				continue
			}
			n, ok := asInt(obj[k])
			if !ok || n < 0 || n > 100 {
				return nil, false
			}
			*dst = n
		}
		if spend {
			for k, dst := range map[string]*int64{"spend_h5": &u.SpendH5, "spend_week": &u.SpendWeek} {
				if obj[k] == nil {
					continue
				}
				n, ok := asInt(obj[k])
				if !ok || n < 0 || n > MaxUpstreamSpend {
					return nil, false
				}
				*dst = n
			}
		}
		out = append(out, u)
	}
	return out, true
}

// recordUpstream replaces the node's stored accounts with the report.
func recordUpstream(c ChannelConn, req *Request, now int64) error {
	if req.Upstream == nil || !hasCap(req.Caps, CapUpstreamState) {
		return nil
	}
	if _, err := c.Exec(`DELETE FROM node_upstream_state WHERE instance_id=?`, req.InstanceID); err != nil {
		if missingTable(err) {
			return nil
		}
		return err
	}
	for _, u := range req.Upstream {
		if _, err := c.Exec(`INSERT INTO node_upstream_state(instance_id,ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			req.InstanceID, u.Ref, u.Family, u.Tier, u.Status, u.Until, u.H5Used, u.WeekUsed, u.WeekReset, u.ChangedAt, now); err != nil {
			return err
		}
	}
	return updateCapacityAuto(c, req.InstanceID, req.Upstream, hasCap(req.Caps, CapUpstreamSpend), now)
}

// UpstreamStateOf lists the node's latest reported accounts (family, ref
// order; nil when none were reported).
func (s *Service) UpstreamStateOf(instanceID string) []UpstreamAccount {
	return UpstreamStateQuery(dbQ(s.DB), instanceID)
}

// UpstreamStateQuery is UpstreamStateOf on any query surface.
func UpstreamStateQuery(q relayQ, instanceID string) []UpstreamAccount {
	cols := []string{"ref", "family", "tier", "status", "until", "h5_used", "week_used", "week_reset", "changed_at", "updated"}
	rows, err := q(cols, `SELECT ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated FROM node_upstream_state WHERE instance_id=?`, instanceID)
	if err != nil {
		return nil
	}
	var out []UpstreamAccount
	for _, r := range rows {
		out = append(out, UpstreamAccount{Ref: anyStr(r[0]), Family: anyStr(r[1]), Tier: anyStr(r[2]), Status: anyStr(r[3]), Until: anyInt(r[4]),
			H5Used: anyInt(r[5]), WeekUsed: anyInt(r[6]), WeekReset: anyInt(r[7]), ChangedAt: anyInt(r[8]), Updated: anyInt(r[9])})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Family+out[i].Ref < out[j].Family+out[j].Ref })
	return out
}

// AllUpstreamProblems lists every stored account that is signed out or
// stopped for the week, with its node (for the 席位异常 list).
func (s *Service) AllUpstreamProblems(now int64) ([]string, []UpstreamAccount) {
	rows, err := dbQ(s.DB)([]string{"instance_id", "ref", "family", "tier", "status", "until", "h5_used", "week_used", "week_reset", "changed_at", "updated"},
		`SELECT instance_id,ref,family,tier,status,until,h5_used,week_used,week_reset,changed_at,updated FROM node_upstream_state WHERE status IN ('needs_login','lapsed','exhausted') ORDER BY instance_id,family,ref LIMIT 500`)
	if err != nil {
		return nil, nil
	}
	var ids []string
	var out []UpstreamAccount
	for _, r := range rows {
		u := UpstreamAccount{Ref: anyStr(r[1]), Family: anyStr(r[2]), Tier: anyStr(r[3]), Status: anyStr(r[4]), Until: anyInt(r[5]),
			H5Used: anyInt(r[6]), WeekUsed: anyInt(r[7]), WeekReset: anyInt(r[8]), ChangedAt: anyInt(r[9]), Updated: anyInt(r[10])}
		if u.SignedOut() || u.WeekStopped(now) {
			ids = append(ids, anyStr(r[0]))
			out = append(out, u)
		}
	}
	return ids, out
}
