package instanceweb

// family_limits.go — per-AI-family allowances per plan (owner 2026-11-11,
// marketplace phase 2), node side of the instance web:
//
//   - the moderation proxy's limits file (ModproxyLimitsPath, env
//     PLATFORM_MODPROXY_LIMITS, default <data dir>/modproxy-limits.json;
//     the proxy reads it as MODPROXY_LIMITS and re-reads it when it
//     changes): per plan and AI family (Claude, Codex) a per-seat dollar
//     allowance for the 5-hour and the weekly window. Automatic by
//     default (familylimits.Compute: the family's upstream capacity ÷ the
//     seats sold for it); the sharer's main-site overrides arrive in
//     market_plans.limits.
//   - buyers' usage (<PlatformOrdersDir>/usage.json): for main-site seats
//     (market_seats) the share of each family window used, which the agent
//     forwards to the centre for 「我的订阅」.
//
// Both files are written atomically (0600) and only when their bytes
// change; RunFamilyLimits refreshes them every interval, and a plan save
// refreshes the limits file at once (publicOffersChanged).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"openwises/platform/internal/familylimits"
	"openwises/platform/internal/metering"
	"openwises/platform/internal/modproxy"
	"openwises/platform/internal/upstreamseats"
)

// MarketPlansSchema is the centre-managed plan table (shared with the
// sharer plan sync; additive).
const MarketPlansSchema = `CREATE TABLE IF NOT EXISTS market_plans(ref TEXT PRIMARY KEY, plan_id INTEGER NOT NULL, seats INTEGER NOT NULL,
 ai_category TEXT NOT NULL DEFAULT '', limits TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL, max_seats INTEGER NOT NULL DEFAULT 0, limits_pct TEXT NOT NULL DEFAULT '')`

const (
	familyLimitsFile = "modproxy-limits.json"
	seatUsageName    = "usage.json"
	seatUsageMax     = 200
)

// DefaultFamilyInterval is the refresh interval of both files.
const DefaultFamilyInterval = time.Minute

// ModproxyLimitsPathFromEnv is PLATFORM_MODPROXY_LIMITS, default
// <data dir>/modproxy-limits.json; "off" disables.
func ModproxyLimitsPathFromEnv(s *Settings) string {
	v := strings.TrimSpace(os.Getenv("PLATFORM_MODPROXY_LIMITS"))
	switch v {
	case "off":
		return ""
	case "":
		return filepath.Join(s.DataDir, familyLimitsFile)
	}
	return v
}

// familyCapacity is the node's upstream capacity per family (nil when
// the gateway accounts cannot be read: only overrides then apply).
func (a *App) familyCapacity(ctx context.Context) map[string]familylimits.Allowance {
	src := gwaSeats(a)
	if src == nil {
		return nil
	}
	accts, err := src.accounts(ctx, false)
	if err != nil {
		return nil
	}
	declared, _ := a.Store.kvValue(ctx, upstreamseats.DeclaredKey)
	rep := upstreamseats.Compute(accts, upstreamseats.ParseDeclared(declared), 0)
	override, _ := a.Store.kvValue(ctx, familylimits.CapacityKey)
	return familylimits.Capacity(rep, familylimits.CapacityTable(override))
}

// ComputeFamilyLimits returns per plan id the per-seat family allowances.
func (a *App) ComputeFamilyLimits(ctx context.Context) (map[int64]map[string]familylimits.Allowance, error) {
	if _, err := a.Store.DB.ExecContext(ctx, MarketPlansSchema); err != nil {
		return nil, err
	}
	rows, err := a.Store.Rows(ctx, `SELECT p.id AS id, p.models AS models, p.win5h_cost AS c5, p.week_cost AS cw, p.month_cost AS cm,
 (SELECT COUNT(*) FROM users u WHERE u.plan_id=p.id AND u.status='active') AS n FROM plans p ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	cap := a.familyCapacity(ctx)
	over := map[int64]map[string]map[string]int64{}
	mrows, err := a.Store.Rows(ctx, `SELECT plan_id, limits, limits_pct FROM market_plans WHERE limits<>'' OR limits_pct<>'' ORDER BY updated_at DESC, ref`)
	if err != nil {
		// Tolerate pre-1.0.33 market_plans tables without limits_pct.
		mrows, err = a.Store.Rows(ctx, `SELECT plan_id, limits FROM market_plans WHERE limits<>'' ORDER BY updated_at DESC, ref`)
		if err != nil {
			return nil, err
		}
	}
	// The seat cap of each main-site plan divides the capacity per seat;
	// a plan with no market_plans row is node-local.
	caps := map[int64]int64{}
	mainSite := map[int64]bool{}
	if crows, err := a.Store.Rows(ctx, `SELECT plan_id, MAX(max_seats) AS m FROM market_plans GROUP BY plan_id`); err == nil {
		for _, r := range crows {
			pid, _ := toInt64(r["plan_id"])
			caps[pid], _ = toInt64(r["m"])
			mainSite[pid] = true
		}
	}
	for _, r := range mrows {
		pid, _ := toInt64(r["plan_id"])
		if _, seen := over[pid]; seen {
			continue
		}
		var set map[string]map[string]int64
		if raw := pyStr(r["limits"]); raw != "" {
			if parsed, err := familylimits.ParseSet(raw); err == nil {
				set = parsed
			} else {
				a.logf("instance: plan %d family limits invalid, automatic used", pid)
			}
		}
		if rawPct := pyStr(r["limits_pct"]); rawPct != "" && len(cap) > 0 {
			var pct map[string]map[string]float64
			if err := json.Unmarshal([]byte(rawPct), &pct); err == nil {
				for fam, wins := range pct {
					c, known := cap[fam]
					if !known {
						continue
					}
					for w, v := range wins {
						if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 || v > 100 {
							continue
						}
						var base int64
						switch w {
						case familylimits.H5:
							base = c.H5
						case familylimits.Week:
							base = c.Week
						}
						if base <= 0 {
							continue
						}
						if set == nil {
							set = map[string]map[string]int64{}
						}
						if set[fam] == nil {
							set[fam] = map[string]int64{}
						}
						set[fam][w] = max(int64(math.Round(float64(base)*v/100)), 1)
					}
				}
			} else {
				a.logf("instance: plan %d family limits_pct invalid", pid)
			}
		}
		if len(set) > 0 {
			over[pid] = set
		}
	}
	plans := make([]familylimits.Plan, 0, len(rows))
	for _, r := range rows {
		id, _ := toInt64(r["id"])
		n, _ := toInt64(r["n"])
		p := familylimits.Plan{ID: id, Models: pyStr(r["models"]), Users: n, Overrides: over[id], SeatCap: caps[id]}
		if !mainSite[id] {
			// a node-local plan's own cost (owner's plancost, e.g. 12/180)
			// sets the family allowance instead of capacity ÷ seats
			p.Cost = map[string]int64{}
			for w, k := range map[string]string{familylimits.H5: "c5", familylimits.Week: "cw", familylimits.D30: "cm"} {
				if m := costMicros(r[k]); m > 0 {
					p.Cost[w] = m
				}
			}
		}
		plans = append(plans, p)
	}
	return familylimits.Compute(plans, cap), nil
}

// costMicros reads a plans.*_cost value (REAL dollars; NULL/0 = none).
func costMicros(v any) int64 {
	var f float64
	switch x := v.(type) {
	case float64:
		f = x
	case int64:
		f = float64(x)
	case string:
		if _, err := fmt.Sscan(x, &f); err != nil {
			return 0
		}
	default:
		return 0
	}
	if !(f > 0) || f >= 1e6 {
		return 0
	}
	return int64(math.Round(f * 1e6))
}

// writeIfChanged writes data to path atomically (0600) unless it
// already holds exactly data.
func writeIfChanged(path string, data []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".limits-*")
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

// WriteFamilyLimits writes the limits file (no path: nothing to do).
func (a *App) WriteFamilyLimits(ctx context.Context) (map[int64]map[string]familylimits.Allowance, error) {
	if a.ModproxyLimitsPath == "" {
		return nil, nil
	}
	c, err := a.ComputeFamilyLimits(ctx)
	if err != nil {
		return nil, err
	}
	paused := a.applySeatPolicy(ctx, c)
	return c, writeIfChanged(a.ModproxyLimitsPath, familylimits.EncodeWith(c, paused))
}

type seatUsage struct {
	SeatRef string                    `json:"seat_ref"`
	Usage   map[string]map[string]int `json:"usage"`
	// 1.0.15: the seat's latest refused/failed API call (modproxy
	// seat_error, while fresh) and the IDE extension's latest 一键诊断
	// report; both left out when the user switched diagnostics off.
	SeatError json.RawMessage `json:"seat_error,omitempty"`
	IDEDiag   json.RawMessage `json:"ide_diag,omitempty"`
	// 1.0.24 (seat_activity.go): last session activity (unix s, 0 = never)
	// and conversations started in the last 24 h; the agent sends them
	// with cap seat_activity
	LastActive int64 `json:"last_active"`
	Conv24h    int64 `json:"conv_24h"`
}

// seatErrorReportFresh: a seat error older than this is not reported.
const seatErrorReportFresh = 15 * 60

// seatDiagnostics returns the seat_error / ide_diag values for uid (nil
// when none, stale, malformed or switched off).
func (a *App) seatDiagnostics(ctx context.Context, uid int64, now int64) (seatErr, ideDiag json.RawMessage) {
	if v, ok, _ := a.Store.KVGet(ctx, modproxy.IDEDiagOptOutKey(uid)); ok && v == "1" {
		return nil, nil
	}
	if v, ok, _ := a.Store.KVGet(ctx, modproxy.SeatErrorKey(uid)); ok && v != "" {
		var e modproxy.SeatError
		if json.Unmarshal([]byte(v), &e) == nil && e.Class != "" && now-e.At <= seatErrorReportFresh {
			seatErr = json.RawMessage(v)
		}
	}
	if v, ok, _ := a.Store.KVGet(ctx, modproxy.IDEDiagKey(uid)); ok && v != "" && json.Valid([]byte(v)) {
		ideDiag = json.RawMessage(v)
	}
	return seatErr, ideDiag
}

// WriteSeatUsage writes usage.json for main-site seats (no hand-off
// directory or no market_seats table: nothing to do).
func (a *App) WriteSeatUsage(ctx context.Context, caps map[int64]map[string]familylimits.Allowance) error {
	if a.PlatformOrdersDir == "" {
		return nil
	}
	if ok, err := usrTableExists(ctx, a.Store.DB, "market_seats"); err != nil || !ok {
		return err
	}
	rows, err := a.Store.Rows(ctx, `SELECT s.seat_ref AS seat_ref, s.user_id AS uid, u.plan_id AS plan_id FROM market_seats s
 JOIN users u ON u.id=s.user_id ORDER BY s.created_at DESC, s.seat_ref LIMIT ?`, seatUsageMax)
	if err != nil {
		return err
	}
	now := a.Now()
	seats := []seatUsage{}
	for _, r := range rows {
		ref := pyStr(r["seat_ref"])
		if !platformRefRe.MatchString(ref) {
			continue
		}
		uid, _ := toInt64(r["uid"])
		pid, _ := toInt64(r["plan_id"])
		us, err := metering.FamilyUsageDB(ctx, a.Store.DB, uid, caps[pid], now)
		if err != nil {
			return err
		}
		u := map[string]map[string]int{}
		for _, w := range us {
			if w.Window == familylimits.D30 {
				continue // the agent and the main site read the 5-hour and weekly windows
			}
			if u[w.Family] == nil {
				u[w.Family] = map[string]int{}
			}
			u[w.Family][w.Window] = w.Percent()
			// when the running 5-hour block resets (the main site shows it
			// with its 80% notice); none while no block runs
			if w.Window == familylimits.H5 && !w.ResetsAt.IsZero() {
				u[w.Family]["h5_reset"] = int(w.ResetsAt.Unix())
			}
		}
		se, diag := a.seatDiagnostics(ctx, uid, now.Unix())
		last, conv, err := a.seatActivity(ctx, ref, uid, now.Unix())
		if err != nil {
			return err
		}
		seats = append(seats, seatUsage{SeatRef: ref, Usage: u, SeatError: se, IDEDiag: diag, LastActive: last, Conv24h: conv})
	}
	sort.Slice(seats, func(i, j int) bool { return seats[i].SeatRef < seats[j].SeatRef })
	data, err := json.Marshal(map[string]any{"schema_version": 1, "seats": seats})
	if err != nil {
		return err
	}
	path := filepath.Join(a.PlatformOrdersDir, seatUsageName)
	if err := writeIfChanged(path, append(data, '\n')); err != nil {
		return err
	}
	// The agent sends the report only while the file is fresh (15 min): an
	// unchanged report (e.g. all 0%) must still look fresh, or the main site
	// and OpenWises Desktop show no usage at all.
	touched := time.Now()
	return os.Chtimes(path, touched, touched)
}

// familyLimitsChanged refreshes the limits file after a plan change; a
// failure is logged (the periodic pass retries).
func (a *App) familyLimitsChanged(ctx context.Context) {
	if _, err := a.WriteFamilyLimits(ctx); err != nil {
		a.logf("instance: family limits: %v", err)
	}
}

// RunFamilyLimits refreshes the limits file and the seat usage now and
// every interval until ctx ends.
func RunFamilyLimits(ctx context.Context, a *App, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		caps, err := a.WriteFamilyLimits(ctx)
		if err != nil {
			a.logf("instance: family limits: %v", err)
		} else if caps != nil {
			if err := a.WriteSeatUsage(ctx, caps); err != nil {
				a.logf("instance: seat usage: %v", err)
			}
			if err := a.WriteUpstreamState(ctx); err != nil {
				a.logf("instance: upstream state: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
