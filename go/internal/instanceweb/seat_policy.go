package instanceweb

// Seat policy (node 1.0.15; centre seat_policy), applied
// to the computed family allowances before the limits file is written:
//
//   - 5-hour shares: with no_h5_limit the 5-hour share equals the weekly
//     share (no 5-hour limit). Otherwise the soft rule: while the family's
//     upstream 5-hour window is below 70% used (and until it reaches 80%)
//     a seat may borrow up to its weekly share inside 5 hours; at 80% or
//     with no fresh upstream data the plan's own 5-hour share applies.
//   - Upstream weekly stop line (upstream_week_stop_pct, default 92): an
//     upstream account whose weekly window reaches the line is switched
//     off on the gateway (only accounts this node switched off are ever
//     switched on again), and it comes back below the resume line (the
//     guard's UPSTREAM_WEEK_RESUME, else 5 points below the stop line), at
//     its weekly reset, or as soon as it is under a stop line that has
//     been raised since it was stopped (1.0.18). When every account of a family is stopped, the
//     family is paused node-wide in the limits file and the moderation
//     proxy answers with the agreed message and the resume time.
// Weekly and 30-day shares are never changed here.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/familylimits"
)

const (
	seatPolicyStopDefault = 92
	seatPolicyResumeGap   = 5
	softBorrowBelow       = 70.0
	softShareFrom         = 80.0
	upstreamFreshFor      = 30 * time.Minute
	kvSeatPolicyStopped   = "seat_policy_stopped" // {"<agent>\x00<user>": reset unix}
	// kvSeatPolicyStoppedLine is the stop line each entry of
	// kvSeatPolicyStopped was stopped at (1.0.18); older entries have none.
	kvSeatPolicyStoppedLine = "seat_policy_stopped_line" // {"<agent>\x00<user>": line}
	kvSeatPolicySoft        = "seat_policy_soft5h"       // {"claude": true} = borrowing
)

// upstreamUse is one gateway account's allowance as `accounts --json` shows it.
type upstreamUse struct {
	Agent   string `json:"agent"`
	User    string `json:"user"`
	On      *bool  `json:"on"`
	ReadAt  string `json:"readAt"`
	Windows []struct {
		Name     string  `json:"name"`
		Used     float64 `json:"used"`
		ResetsAt string  `json:"resetsAt"`
	} `json:"windows"`
}

func (u upstreamUse) enabled() bool { return u.On == nil || *u.On }

func (u upstreamUse) fresh(now time.Time) bool {
	t, err := time.Parse(time.RFC3339Nano, u.ReadAt)
	return err == nil && now.Sub(t) < upstreamFreshFor
}

// window returns the used share and reset of the first window whose name
// starts with prefix ("5 hours", "7 days"); a window past its reset reads 0
// until fresh data arrives (1.0.27: stale last-week usage never stops or
// keeps stopped), and a window with no reset on stale data is no data.
func (u upstreamUse) window(prefix string, now time.Time) (used float64, reset time.Time, ok bool) {
	for _, w := range u.Windows {
		if !strings.HasPrefix(w.Name, prefix) {
			continue
		}
		r, _ := time.Parse(time.RFC3339Nano, w.ResetsAt)
		v := w.Used
		if r.IsZero() && !u.fresh(now) {
			continue
		}
		if !r.IsZero() && !now.Before(r) {
			v, r = 0, time.Time{}
		}
		if !ok || v > used {
			used, reset, ok = v, r, true
		}
	}
	return used, reset, ok
}

var seatPolicyMu sync.Mutex

func (a *App) kvJSON(ctx context.Context, key string, v any) {
	if s, ok, _ := a.Store.KVGet(ctx, key); ok && s != "" {
		_ = json.Unmarshal([]byte(s), v)
	}
}

func (a *App) kvPutJSON(ctx context.Context, key string, v any) {
	b, _ := json.Marshal(v)
	if err := a.Store.KVSet(ctx, key, string(b), a.nowUnix()); err != nil {
		a.logf("instance: seat policy state not saved: %v", err)
	}
}

// SeatPolicyConfFiles are read for a node-local stop line
// (UPSTREAM_WEEK_STOP=<50-100>, owner-set, e.g. the pilot node 95); the
// first file that sets it wins. The seat self-check's file is read too, so
// one line serves both.
var SeatPolicyConfFiles = []string{"/etc/openwises/seat-policy.conf", "/etc/openwises/seat-selfcheck.conf"}

func localStopLine() (int, bool) {
	n, _, ok := localStopLineFile()
	return n, ok
}

// localStopLineFile also names the file the line came from.
func localStopLineFile() (int, string, bool) { return localConfPct("UPSTREAM_WEEK_STOP") }

// localResumeLine is the seat guard's resume line (UPSTREAM_WEEK_RESUME in
// the same files, same parsing): the one source for when a stopped account
// comes back (1.0.18).
func localResumeLine() (int, bool) {
	n, _, ok := localConfPct("UPSTREAM_WEEK_RESUME")
	return n, ok
}

// localConfPct reads key=<50-100> from the first conf file that sets it.
func localConfPct(key string) (int, string, bool) {
	for _, f := range SeatPolicyConfFiles {
		raw, err := os.ReadFile(f)
		if err != nil || len(raw) > 64<<10 {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok || strings.TrimSpace(k) != key {
				continue
			}
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 50 && n <= 100 {
				return n, f, true
			}
		}
	}
	return 0, "", false
}

// seatPolicyResume is the line a stopped account comes back below: the
// guard's UPSTREAM_WEEK_RESUME when set, else stop-5; always within
// [50, stop-1].
func seatPolicyResume(stop int) int {
	r := stop - seatPolicyResumeGap
	if n, ok := localResumeLine(); ok {
		r = n
	}
	if r > stop-1 {
		r = stop - 1
	}
	if r < 50 {
		r = 50
	}
	return r
}

// seatPolicyStop is the node's weekly stop line in percent: the centre's
// seat_policy value, else the node-local line, else the default.
func (a *App) seatPolicyStop(ctx context.Context) int {
	n, src := a.seatPolicyStopSource(ctx)
	// 1.0.17: say where the line came from whenever that changes
	line := fmt.Sprintf("%d%% from %s", n, src)
	if prev, _ := seatPolicyStopLogged.Load(a); prev != line {
		seatPolicyStopLogged.Store(a, line)
		a.logf("instance: seat policy: weekly stop line %s", line)
	}
	return n
}

var seatPolicyStopLogged sync.Map // *App -> last logged "N% from source"

// seatPolicyStopSource: the line and its source ("centre", "local <file>",
// "default"); a local line the centre overrides is named too.
func (a *App) seatPolicyStopSource(ctx context.Context) (int, string) {
	ln, lf, lok := localStopLineFile()
	if v, ok, _ := a.Store.KVGet(ctx, kvNodeWeekStopPct); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 50 && n <= 100 {
			if lok {
				return n, fmt.Sprintf("centre (local %d%% in %s not used)", ln, lf)
			}
			return n, "centre"
		}
	}
	if lok {
		return ln, "local " + lf
	}
	return seatPolicyStopDefault, "default"
}

// applySeatPolicy adjusts caps in place and returns the paused families.
func (a *App) applySeatPolicy(ctx context.Context, caps map[int64]map[string]familylimits.Allowance) map[string]familylimits.Pause {
	seatPolicyMu.Lock()
	defer seatPolicyMu.Unlock()
	now := a.Now()
	src := gwaSeats(a)
	var use []upstreamUse
	if src != nil {
		if out, err := src.raw(ctx); err == nil {
			_ = json.Unmarshal([]byte(strings.TrimSpace(out)), &use)
		}
	}
	// 5-hour shares
	noH5, _, _ := a.Store.KVGet(ctx, kvNodeNoH5Limit)
	soft := map[string]bool{}
	a.kvJSON(ctx, kvSeatPolicySoft, &soft)
	softBefore := map[string]bool{}
	for k, v := range soft {
		softBefore[k] = v
	}
	for _, fam := range []string{familylimits.Claude, familylimits.Codex} {
		follow := noH5 == "1"
		if !follow {
			worst, seen := 0.0, false
			for _, u := range use {
				if u.Agent != fam || !u.enabled() || !u.fresh(now) {
					continue
				}
				if v, _, ok := u.window("5 hours", now); ok {
					seen = true
					if v > worst {
						worst = v
					}
				}
			}
			switch {
			case !seen:
				soft[fam] = false
			case soft[fam]:
				soft[fam] = worst < softShareFrom
			default:
				soft[fam] = worst < softBorrowBelow
			}
			follow = soft[fam]
		}
		if !follow {
			continue
		}
		for pid, fams := range caps {
			al, ok := fams[fam]
			if !ok || al.Week <= 0 || al.H5 >= al.Week {
				continue
			}
			al.H5 = al.Week
			caps[pid][fam] = al
		}
	}
	if !boolMapsEqual(soft, softBefore) {
		a.kvPutJSON(ctx, kvSeatPolicySoft, soft)
	}
	// weekly stop line
	stopLine := a.seatPolicyStop(ctx)
	stop := float64(stopLine)
	resume := float64(seatPolicyResume(stopLine))
	stopped := map[string]int64{}
	a.kvJSON(ctx, kvSeatPolicyStopped, &stopped)
	stoppedLine := map[string]int{}
	a.kvJSON(ctx, kvSeatPolicyStoppedLine, &stoppedLine)
	changed := false
	type famState struct {
		total, stopped int
		until          int64
		pct            int
	}
	fams := map[string]*famState{}
	for _, u := range use {
		if u.Agent != familylimits.Claude && u.Agent != familylimits.Codex || u.User == "" {
			continue
		}
		key := u.Agent + "\x00" + strings.ToLower(u.User)
		used, reset, ok := u.window("7 days", now)
		_, ours := stopped[key]
		if !u.enabled() && !ours {
			// Switched off by someone else (owner, or the weekly guard at
			// its line): not ours to touch. Over the line it still counts
			// as stopped for the family pause, so buyers get the dated
			// weekly-allowance 429 rather than the gateway's unknown model.
			if ok && used >= stop {
				fs := fams[u.Agent]
				if fs == nil {
					fs = &famState{}
					fams[u.Agent] = fs
				}
				fs.total++
				fs.stopped++
				if reset.After(now) && (fs.until == 0 || reset.Unix() < fs.until) {
					fs.until = reset.Unix()
				}
				if int(used) > fs.pct {
					fs.pct = int(used)
				}
			}
			continue
		}
		fs := fams[u.Agent]
		if fs == nil {
			fs = &famState{}
			fams[u.Agent] = fs
		}
		fs.total++
		switch {
		case ours:
			until := stopped[key]
			// Line raised: the account would not be stopped under today's
			// line. An entry from before 1.0.18 has no recorded line; the
			// weekly use only grows until the reset, so being under today's
			// line means the line rose since it was stopped.
			line, known := stoppedLine[key]
			raised := ok && used < stop && (!known || float64(line) < stop)
			reason := ""
			switch {
			case until > 0 && now.Unix() >= until:
				reason = "reset"
			case ok && used < resume:
				reason = "below_resume"
			case raised:
				reason = "line_raised"
			}
			if reason != "" {
				if src != nil && src.cli != nil {
					if _, err := src.cli([]string{"accounts", "enable", u.Agent, u.User}); err != nil {
						// 1.0.27: past its reset (or under the line) it is not
						// stopped any more; the entry stays so the switch-on is
						// retried next round, but it never pauses the family.
						a.logf("instance: seat policy: %s account not switched back on (%s, retried): %v", u.Agent, reason, err)
						continue
					}
				}
				delete(stopped, key)
				delete(stoppedLine, key)
				changed = true
				a.logf("instance: seat policy: %s account resumed (weekly %.0f%%, %s)", u.Agent, used, reason)
				_ = a.audit(ctx, nil, "openwises", "seat_policy.resume", u.Agent, strconv.Itoa(int(used))+"% "+reason)
				continue
			}
			if !known && ok && used >= stop {
				stoppedLine[key] = stopLine // old entry: it is stopped under today's line
				changed = true
			}
			fs.stopped++
			if until > now.Unix() && (fs.until == 0 || until < fs.until) {
				fs.until = until
			}
			if int(used) > fs.pct {
				fs.pct = int(used)
			}
		case ok && used >= stop:
			if src == nil || src.cli == nil {
				continue
			}
			if _, err := src.cli([]string{"accounts", "disable", u.Agent, u.User}); err != nil {
				a.logf("instance: seat policy: %s account not stopped: %v", u.Agent, err)
				continue
			}
			until := int64(0)
			if !reset.IsZero() {
				until = reset.Unix()
			}
			stopped[key] = until
			stoppedLine[key] = stopLine
			changed = true
			fs.stopped++
			if until > 0 && (fs.until == 0 || until < fs.until) {
				fs.until = until
			}
			if int(used) > fs.pct {
				fs.pct = int(used)
			}
			a.logf("instance: seat policy: %s account stopped at %.0f%% of its weekly window (line %.0f%%)", u.Agent, used, stop)
			_ = a.audit(ctx, nil, "openwises", "seat_policy.stop", u.Agent, strconv.Itoa(int(used))+"%")
		}
	}
	if changed {
		for k := range stoppedLine {
			if _, ok := stopped[k]; !ok {
				delete(stoppedLine, k)
			}
		}
		a.kvPutJSON(ctx, kvSeatPolicyStopped, stopped)
		a.kvPutJSON(ctx, kvSeatPolicyStoppedLine, stoppedLine)
	}
	paused := map[string]familylimits.Pause{}
	for fam, fs := range fams {
		if fs.total > 0 && fs.stopped == fs.total {
			p := familylimits.Pause{Until: fs.until, Pct: fs.pct}
			if p.Until <= now.Unix() {
				// reset unknown: no date shown; the entry lapses within the
				// hour unless the next round confirms it (1.0.27)
				p.Until, p.NoDate = now.Add(time.Hour).Unix(), true
			}
			paused[fam] = p
		}
	}
	return paused
}

func boolMapsEqual(x, y map[string]bool) bool {
	if len(x) != len(y) {
		return false
	}
	for k, v := range x {
		if w, ok := y[k]; !ok || w != v {
			return false
		}
	}
	return true
}
