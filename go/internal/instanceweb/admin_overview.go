package instanceweb

// admin_overview.go — the 概览 page's upstream and limits panels (owner
// 2026-11-13: 「布局排版都乱了，上限也不检查」).
//
//   - 上游账号: the gateway's own accounts (accounts --json, the same source
//     as the seat count) and its providers as a small table, not the old
//     local upstreams table or a raw CLI dump.
//   - 额度与用量: each active user's per-AI allowances (5 hours, week,
//     30 days) and what they used, from the limits the moderation proxy
//     enforces (familylimits / metering): the one authoritative place.

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/familylimits"
	"openwises/platform/internal/metering"
)

// providerRow is one line of the gateway's provider listing.
type providerRow struct {
	Name, Accounts, Models string
	SignedIn               bool
}

var providerSplit = regexp.MustCompile(`\s{2,}`)
var providerCount = regexp.MustCompile(`^(\d+)\s+account`)
var providerModels = regexp.MustCompile(`^(\d+)\s+of\s+(\d+)\s+models?$`)

// parseProviders reads `openwises-gateway providers` (columns separated
// by two or more spaces: name, id, host, "N account(s) signed in",
// "M of K models"); ok false when the text is not in that shape.
func parseProviders(out string) ([]providerRow, bool) {
	var rows []providerRow
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		f := providerSplit.Split(line, -1)
		if len(f) < 5 {
			return nil, false
		}
		acc, mod := f[len(f)-2], f[len(f)-1]
		m := providerCount.FindStringSubmatch(acc)
		mm := providerModels.FindStringSubmatch(mod)
		if m == nil || mm == nil {
			return nil, false
		}
		rows = append(rows, providerRow{Name: f[0], Accounts: m[1], Models: mm[1] + " / " + mm[2],
			SignedIn: strings.Contains(acc, "signed in") && m[1] != "0"})
	}
	return rows, len(rows) > 0
}

// overviewUpstreams fills up_accounts / up_providers (and *_err).
func (a *App) overviewUpstreams(ctx context.Context, en bool, provs string, provErr error, out map[string]any) {
	accts := []any{}
	if src := gwaSeats(a); src == nil {
		out["up_accounts_err"] = true
	} else if list, err := src.accounts(ctx, false); err != nil {
		out["up_accounts_err"] = true
	} else {
		for _, ac := range list {
			state := "正常"
			if en {
				state = "OK"
			}
			if ac.Lapsed {
				state = "需要重新登录"
				if en {
					state = "Sign in again"
				}
			}
			accts = append(accts, map[string]any{"label": ac.Label, "plan": ac.Plan, "lapsed": ac.Lapsed, "state": state})
		}
	}
	out["up_accounts"] = accts
	if provErr == nil {
		if rows, ok := parseProviders(provs); ok {
			list := []any{}
			for _, p := range rows {
				list = append(list, map[string]any{"name": p.Name, "accounts": p.Accounts, "models": p.Models, "signed_in": p.SignedIn})
			}
			out["up_providers"] = list
			return
		}
	}
	out["up_providers_err"] = true
}

// overviewLimits fills limits_rows: per active user and AI family, the
// 5-hour, weekly and 30-day allowance with what is used.
func (a *App) overviewLimits(ctx context.Context, en bool, ul string, out map[string]any) error {
	caps, err := a.ComputeFamilyLimits(ctx)
	if err != nil {
		return err
	}
	users, err := a.Store.Rows(ctx, `SELECT u.id AS id, u.username AS username, u.plan_id AS plan_id, p.name AS plan
 FROM users u LEFT JOIN plans p ON p.id=u.plan_id WHERE u.status='active' ORDER BY u.id`)
	if err != nil {
		return err
	}
	now := a.Now()
	winLabel := map[string][2]string{familylimits.H5: {"5 小时", "5 hours"}, familylimits.Week: {"7 天", "7 days"}, familylimits.D30: {"30 天", "30 days"}}
	rows := []any{}
	for _, u := range users {
		uid, _ := toInt64(u["id"])
		pid, _ := toInt64(u["plan_id"])
		us, err := metering.FamilyUsageDB(ctx, a.Store.DB, uid, caps[pid], now)
		if err != nil {
			return err
		}
		if len(us) == 0 {
			none := "未设上限"
			if en {
				none = "No limit"
				if ul != "" {
					none = l8(ul, "No limit", "未设上限")
				}
			}
			rows = append(rows, map[string]any{"user": pyStr(u["username"]), "plan": pyStr(u["plan"]), "family": "—", "window": none})
			continue
		}
		for _, w := range us {
			l := winLabel[w.Window]
			label := l[0]
			if en {
				label = l[1]
			}
			reset := ""
			if !w.ResetsAt.IsZero() {
				reset = admResetText(w.ResetsAt.Sub(now), en)
			}
			pct := w.Percent()
			rows = append(rows, map[string]any{"user": pyStr(u["username"]), "plan": pyStr(u["plan"]),
				"family": familylimits.FamilyName(w.Family), "window": label,
				"used": usd2(w.Spent), "cap": usd2(w.Cap),
				"pct": pct, "full": pct >= 100, "reset": reset})
		}
	}
	out["limits_rows"] = rows
	return nil
}

// admResetText is "2 小时后重置" / "resets in 2 hours" (rounded up).
func admResetText(d time.Duration, en bool) string {
	if d <= 0 {
		return ""
	}
	n, zh, enU := int64((d+time.Hour-1)/time.Hour), "小时", "hour"
	if d >= 48*time.Hour {
		n, zh, enU = int64((d+24*time.Hour-1)/(24*time.Hour)), "天", "day"
	}
	if en {
		s := strconv.FormatInt(n, 10) + " " + enU
		if n != 1 {
			s += "s"
		}
		return "resets in " + s
	}
	return strconv.FormatInt(n, 10) + " " + zh + "后重置"
}

// usd2 is micro-dollars as "$6.67".
func usd2(m int64) string { return "$" + strconv.FormatFloat(float64(m)/1e6, "f"[0], 2, 64) }
