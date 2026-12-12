package instanceweb

// Upstream state report (node 1.0.15, upstream-tier-design.md §2, agreed
// with the centre 11-22): <PlatformOrdersDir>/upstream.json lists each
// gateway subscription account as the agent reports it to the centre (cap
// upstream_state). From what the gateway shows today (`accounts --json`);
// gateway 2.0.2 adds the profile tier. Never an e-mail or a token: the ref
// is the same per-node hash the admin pages use.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"openwises/platform/internal/upstreamseats"
)

const upstreamStateName = "upstream.json"

const kvUpstreamChanged = "upstream_state_changed" // {"<ref>": {"fp": "...", "at": unix}}

type upstreamStateRow struct {
	Ref       string `json:"ref"`
	Family    string `json:"family"`
	Tier      string `json:"tier"`
	Status    string `json:"status"`
	Until     int64  `json:"until"`
	H5Used    *int   `json:"h5_used"`
	WeekUsed  *int   `json:"week_used"`
	WeekReset int64  `json:"week_reset"`
	ChangedAt int64  `json:"changed_at"`
	// 1.0.45 (upstream_spend.go): micro-USD billed through the account
	// in the current window (left out = not known).
	SpendH5   *int64 `json:"spend_h5,omitempty"`
	SpendWeek *int64 `json:"spend_week,omitempty"`
}

// upstreamRef is upstreamseats' account id (sha256 of agent NUL user, 6 bytes).
func upstreamRef(agent, user string) string {
	sum := sha256.Sum256([]byte(agent + "\x00" + strings.ToLower(user)))
	return hex.EncodeToString(sum[:6])
}

// WriteUpstreamState writes upstream.json (no hand-off directory or no
// gateway: nothing to do).
func (a *App) WriteUpstreamState(ctx context.Context) error {
	if a.PlatformOrdersDir == "" {
		return nil
	}
	src := gwaSeats(a)
	if src == nil {
		return nil
	}
	out, err := src.raw(ctx)
	if err != nil {
		return nil // gateway not readable now: the previous file ages out at the agent
	}
	var use []struct {
		upstreamUse
		Plan   string `json:"plan"`
		Lapsed string `json:"lapsed"`
		Alias  string `json:"alias"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &use) != nil {
		return nil
	}
	now := a.Now()
	usageOut, usageOK := src.usageCSV()
	usage, usageOK := parseGatewayUsage(usageOut)
	labels := map[string]int{}
	for _, u := range use {
		labels[u.Agent+"\x00"+gatewayLabel(u.User, u.Alias)]++
	}
	stopped := map[string]int64{}
	a.kvJSON(ctx, kvSeatPolicyStopped, &stopped)
	storedDeclared, _ := a.Store.kvValue(ctx, upstreamseats.DeclaredKey)
	declared := upstreamseats.ParseDeclared(storedDeclared)
	prev := map[string]struct {
		FP string `json:"fp"`
		At int64  `json:"at"`
	}{}
	a.kvJSON(ctx, kvUpstreamChanged, &prev)
	next := map[string]struct {
		FP string `json:"fp"`
		At int64  `json:"at"`
	}{}
	rows := []upstreamStateRow{}
	for _, u := range use {
		if (u.Agent != "claude" && u.Agent != "codex") || u.User == "" {
			continue
		}
		ref := upstreamRef(u.Agent, u.User)
		r := upstreamStateRow{Ref: ref, Family: u.Agent, Tier: effectiveOwnerTier(u.Agent, u.Plan, declared[ref]), Status: "ok"}
		pct := func(prefix string) (*int, int64) {
			v, reset, ok := u.window(prefix, now)
			if !ok {
				return nil, 0
			}
			n := int(v + 0.5)
			if n < 0 {
				n = 0
			} else if n > 100 {
				n = 100
			}
			if reset.IsZero() {
				return &n, 0
			}
			return &n, reset.Unix()
		}
		var h5Reset int64
		r.H5Used, h5Reset = pct("5 hours")
		r.WeekUsed, r.WeekReset = pct("7 days")
		if label := gatewayLabel(u.User, u.Alias); labels[u.Agent+"\x00"+label] == 1 {
			start := func(reset int64, d time.Duration) time.Time {
				if reset <= 0 {
					return time.Time{}
				}
				return time.Unix(reset, 0).Add(-d)
			}
			r.SpendH5 = spendSince(usage, usageOK, u.Agent, label, start(h5Reset, 5*time.Hour), now, spendMinAgeH5)
			r.SpendWeek = spendSince(usage, usageOK, u.Agent, label, start(r.WeekReset, 7*24*time.Hour), now, spendMinAgeWeek)
		}
		key := u.Agent + "\x00" + strings.ToLower(u.User)
		switch until, ours := stopped[key]; {
		case u.Lapsed != "":
			r.Status = "needs_login"
		case ours:
			r.Status, r.Until = "exhausted", until // stopped at the node's weekly line
		case !u.enabled():
			r.Status = "disabled"
		case r.WeekUsed != nil && *r.WeekUsed >= 100 && r.WeekReset > now.Unix():
			r.Status, r.Until = "exhausted", r.WeekReset
		case r.H5Used != nil && *r.H5Used >= 100 && h5Reset > now.Unix():
			r.Status, r.Until = "exhausted", h5Reset
		}
		fp := r.Tier + "|" + r.Status
		at := now.Unix()
		if p, ok := prev[r.Ref]; ok && p.FP == fp {
			at = p.At
		}
		r.ChangedAt = at
		next[r.Ref] = struct {
			FP string `json:"fp"`
			At int64  `json:"at"`
		}{fp, at}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Family+rows[i].Ref < rows[j].Family+rows[j].Ref })
	b, _ := json.Marshal(next)
	pb, _ := json.Marshal(prev)
	if string(b) != string(pb) {
		a.kvPutJSON(ctx, kvUpstreamChanged, next)
	}
	data, err := json.Marshal(map[string]any{"schema_version": 1, "generated_at": now.Unix(), "upstream": rows})
	if err != nil {
		return err
	}
	path := filepath.Join(a.PlatformOrdersDir, upstreamStateName)
	if err := writeIfChanged(path, append(data, '\n')); err != nil {
		return err
	}
	return nil
}
