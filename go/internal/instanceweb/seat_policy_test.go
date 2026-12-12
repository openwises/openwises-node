package instanceweb

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/familylimits"
)

func seatPolicyRig(t *testing.T, accounts *string, calls *[]string) *App {
	t.Helper()
	a := publicOffersApp(t)
	gwaSeatMu.Lock()
	gwaSeatSrc[a] = &gwaSeatSource{
		run: func(context.Context) (string, error) { return *accounts, nil },
		cli: func(args []string) (string, error) { *calls = append(*calls, strings.Join(args, " ")); return "", nil },
	}
	gwaSeatMu.Unlock()
	t.Cleanup(func() { gwaWireSeats(a, nil) })
	return a
}

func upstreamJSON(now time.Time, on bool, h5, week float64) string {
	return fmt.Sprintf(`[{"agent":"claude","user":"lucy@example.com","on":%v,"readAt":%q,"windows":[{"name":"5 hours","used":%v,"resetsAt":%q},{"name":"7 days","used":%v,"resetsAt":%q}]}]`,
		on, now.Format(time.RFC3339), h5, now.Add(2*time.Hour).Format(time.RFC3339), week, now.Add(48*time.Hour).Format(time.RFC3339))
}

func freshCaps() map[int64]map[string]familylimits.Allowance {
	return map[int64]map[string]familylimits.Allowance{1: {"claude": {H5: 10e6, Week: 150e6}}}
}

func TestSeatPolicySoftFiveHours(t *testing.T) {
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	now := a.Now()
	src := gwaSeats(a)
	step := func(h5 float64) int64 {
		accounts = upstreamJSON(now, true, h5, 10)
		src.at = time.Time{} // no cache between steps
		c := freshCaps()
		a.applySeatPolicy(ctx, c)
		return c[1]["claude"].H5
	}
	if got := step(50); got != 150e6 {
		t.Fatalf("50%% upstream: h5 %d, want the weekly share", got)
	}
	if got := step(75); got != 150e6 {
		t.Fatalf("75%% while borrowing: h5 %d (hysteresis)", got)
	}
	if got := step(85); got != 10e6 {
		t.Fatalf("85%%: h5 %d, want the plan share", got)
	}
	if got := step(75); got != 10e6 {
		t.Fatalf("75%% after stopping: h5 %d (borrow again only below 70%%)", got)
	}
	if got := step(60); got != 150e6 {
		t.Fatalf("60%%: h5 %d", got)
	}
	// no_h5_limit: always the weekly share
	if err := a.Store.KVSet(ctx, kvNodeNoH5Limit, "1", 1); err != nil {
		t.Fatal(err)
	}
	if got := step(99); got != 150e6 {
		t.Fatalf("no_h5_limit at 99%%: h5 %d", got)
	}
	if len(calls) != 0 {
		t.Fatalf("gateway called: %v", calls)
	}
}

func TestSeatPolicyWeeklyStopLine(t *testing.T) {
	noSeatPolicyConf(t)
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	now := a.Now()
	src := gwaSeats(a)
	run := func(on bool, week float64) map[string]familylimits.Pause {
		accounts = upstreamJSON(now, on, 10, week)
		src.at = time.Time{}
		return a.applySeatPolicy(ctx, freshCaps())
	}
	if p := run(true, 91); len(p) != 0 || len(calls) != 0 {
		t.Fatalf("91%%: %v %v", p, calls)
	}
	p := run(true, 92)
	if len(calls) != 1 || calls[0] != "accounts disable claude lucy@example.com" || p["claude"].Until != now.Add(48*time.Hour).Unix() || p["claude"].Pct != 92 {
		t.Fatalf("92%%: %v %v", p, calls)
	}
	// the gateway now shows it off; still paused, no second disable
	if p := run(false, 93); len(calls) != 1 || p["claude"].Until == 0 {
		t.Fatalf("while stopped: %v %v", p, calls)
	}
	// 5 points below the line: back on
	if p := run(false, 86); len(p) != 0 || len(calls) != 2 || calls[1] != "accounts enable claude lucy@example.com" {
		t.Fatalf("resume: %v %v", p, calls)
	}
	// an account switched off by someone else (owner, weekly guard) is never
	// touched; over the line it still pauses the family with its reset
	// (1.0.18: buyers get the dated 429, not the gateway's unknown model)
	if p := run(false, 99); len(calls) != 2 || p["claude"].Until != now.Add(48*time.Hour).Unix() || p["claude"].Pct != 99 {
		t.Fatalf("off account over the line: %v %v", p, calls)
	}
	if p := run(false, 100); len(calls) != 2 || p["claude"].Pct != 100 {
		t.Fatalf("off account used up: %v %v", p, calls)
	}
	// below the line it is just off: no pause, still untouched
	if p := run(false, 40); len(p) != 0 || len(calls) != 2 {
		t.Fatalf("owner's own off account: %v %v", p, calls)
	}
	// pilot node line 95
	if err := a.Store.KVSet(ctx, kvNodeWeekStopPct, "95", 1); err != nil {
		t.Fatal(err)
	}
	if p := run(true, 94); len(p) != 0 || len(calls) != 2 {
		t.Fatalf("94%% with line 95: %v %v", p, calls)
	}
}

// A node-local stop line (UPSTREAM_WEEK_STOP in the conf files) wins over
// the default; a centre value wins over it.
func TestSeatPolicyLocalStopLine(t *testing.T) {
	a := publicOffersApp(t)
	ctx := context.Background()
	dir := t.TempDir()
	old := SeatPolicyConfFiles
	t.Cleanup(func() { SeatPolicyConfFiles = old })
	f := dir + "/seat-selfcheck.conf"
	SeatPolicyConfFiles = []string{dir + "/none.conf", f}
	if a.seatPolicyStop(ctx) != seatPolicyStopDefault {
		t.Fatal("default")
	}
	if err := os.WriteFile(f, []byte("NO_H5_LIMIT=1\nUPSTREAM_WEEK_STOP=95\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := a.seatPolicyStop(ctx); got != 95 {
		t.Fatalf("local line: %d", got)
	}
	if err := a.Store.KVSet(ctx, kvNodeWeekStopPct, "93", 1); err != nil {
		t.Fatal(err)
	}
	if got := a.seatPolicyStop(ctx); got != 93 {
		t.Fatalf("centre value: %d", got)
	}
	// 1.0.17: the source is named (and logged when it changes)
	if n, src := a.seatPolicyStopSource(ctx); n != 93 || src != "centre (local 95% in "+f+" not used)" {
		t.Fatalf("source %d %q", n, src)
	}
	if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM kv_store WHERE key=?", kvNodeWeekStopPct); err != nil {
		t.Fatal(err)
	}
	if n, src := a.seatPolicyStopSource(ctx); n != 95 || src != "local "+f {
		t.Fatalf("local source %d %q", n, src)
	}
}

func noSeatPolicyConf(t *testing.T) string {
	t.Helper()
	old := SeatPolicyConfFiles
	t.Cleanup(func() { SeatPolicyConfFiles = old })
	f := t.TempDir() + "/seat-selfcheck.conf"
	SeatPolicyConfFiles = []string{f}
	return f
}

// 1.0.18: an account stopped at 95 comes back as soon as the line is
// raised above its use (95 -> 100 with 95 used), and upstream.json says ok.
func TestSeatPolicyLineRaisedResumes(t *testing.T) {
	noSeatPolicyConf(t)
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	a.PlatformOrdersDir = t.TempDir()
	now := a.Now()
	src := gwaSeats(a)
	run := func(on bool, week float64) map[string]familylimits.Pause {
		accounts = upstreamJSON(now, on, 10, week)
		src.at = time.Time{}
		return a.applySeatPolicy(ctx, freshCaps())
	}
	if err := a.Store.KVSet(ctx, kvNodeWeekStopPct, "95", 1); err != nil {
		t.Fatal(err)
	}
	if p := run(true, 95); len(calls) != 1 || calls[0] != "accounts disable claude lucy@example.com" || p["claude"].Pct != 95 {
		t.Fatalf("stop at 95: %v %v", p, calls)
	}
	if p := run(false, 95); len(calls) != 1 || p["claude"].Until == 0 {
		t.Fatalf("still stopped at 95: %v %v", p, calls)
	}
	if err := a.Store.KVSet(ctx, kvNodeWeekStopPct, "100", 2); err != nil {
		t.Fatal(err)
	}
	if p := run(false, 95); len(p) != 0 || len(calls) != 2 || calls[1] != "accounts enable claude lucy@example.com" {
		t.Fatalf("line raised to 100: %v %v", p, calls)
	}
	if n := countRows(t, a, "SELECT count(*) FROM audit_log WHERE action='seat_policy.resume' AND detail LIKE '%line_raised'"); n != 1 {
		t.Fatalf("resume audit: %d", n)
	}
	// the gateway shows it on again: nothing more to do, report ok
	if p := run(true, 95); len(p) != 0 || len(calls) != 2 {
		t.Fatalf("after resume: %v %v", p, calls)
	}
	if err := a.WriteUpstreamState(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(a.PlatformOrdersDir + "/" + upstreamStateName)
	if err != nil || !strings.Contains(string(raw), `"status":"ok"`) || strings.Contains(string(raw), "exhausted") {
		t.Fatalf("upstream.json: %s %v", raw, err)
	}
	// an account the owner switched off stays untouched under any line
	if p := run(false, 99); len(p) != 0 || len(calls) != 2 {
		t.Fatalf("owner's own off account: %v %v", p, calls)
	}
}

// The guard's UPSTREAM_WEEK_RESUME is the resume line.
func TestSeatPolicyGuardResumeLine(t *testing.T) {
	f := noSeatPolicyConf(t)
	if err := os.WriteFile(f, []byte("UPSTREAM_WEEK_STOP=100\nUPSTREAM_WEEK_RESUME=99\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	now := a.Now()
	src := gwaSeats(a)
	run := func(on bool, week float64) map[string]familylimits.Pause {
		accounts = upstreamJSON(now, on, 10, week)
		src.at = time.Time{}
		return a.applySeatPolicy(ctx, freshCaps())
	}
	if p := run(true, 100); len(calls) != 1 || p["claude"].Pct != 100 {
		t.Fatalf("stop at 100: %v %v", p, calls)
	}
	if p := run(false, 99.5); len(calls) != 1 || len(p) != 1 {
		t.Fatalf("99.5 with resume 99: %v %v", p, calls)
	}
	if p := run(false, 98.5); len(p) != 0 || len(calls) != 2 || calls[1] != "accounts enable claude lucy@example.com" {
		t.Fatalf("98.5 with resume 99: %v %v", p, calls)
	}
	if n := countRows(t, a, "SELECT count(*) FROM audit_log WHERE action='seat_policy.resume' AND detail LIKE '%below_resume'"); n != 1 {
		t.Fatalf("resume audit: %d", n)
	}
	// clamped to [50, stop-1]; no guard value: stop-5
	for _, c := range []struct {
		conf       string
		stop, want int
	}{
		{"UPSTREAM_WEEK_RESUME=99\n", 100, 99},
		{"UPSTREAM_WEEK_RESUME=100\n", 100, 99},
		{"UPSTREAM_WEEK_RESUME=99\n", 92, 91},
		{"UPSTREAM_WEEK_RESUME=40\n", 92, 87},
		{"", 92, 87},
		{"", 53, 50},
	} {
		if err := os.WriteFile(f, []byte(c.conf), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := seatPolicyResume(c.stop); got != c.want {
			t.Fatalf("%q stop %d: resume %d, want %d", c.conf, c.stop, got, c.want)
		}
	}
}

// An entry stopped before 1.0.18 ({key: reset} only, no recorded line)
// still pauses, gets today's line recorded, and resumes when the line rises.
func TestSeatPolicyOldStoppedEntry(t *testing.T) {
	noSeatPolicyConf(t)
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	now := a.Now()
	src := gwaSeats(a)
	key := "claude\x00lucy@example.com"
	a.kvPutJSON(ctx, kvSeatPolicyStopped, map[string]int64{key: now.Add(48 * time.Hour).Unix()})
	run := func(week float64) map[string]familylimits.Pause {
		accounts = upstreamJSON(now, false, 10, week)
		src.at = time.Time{}
		return a.applySeatPolicy(ctx, freshCaps())
	}
	if p := run(95); len(calls) != 0 || p["claude"].Until != now.Add(48*time.Hour).Unix() {
		t.Fatalf("old entry at 95, line 92: %v %v", p, calls)
	}
	lines := map[string]int{}
	a.kvJSON(ctx, kvSeatPolicyStoppedLine, &lines)
	if lines[key] != 92 {
		t.Fatalf("line not recorded: %v", lines)
	}
	if err := a.Store.KVSet(ctx, kvNodeWeekStopPct, "100", 2); err != nil {
		t.Fatal(err)
	}
	if p := run(95); len(p) != 0 || len(calls) != 1 || calls[0] != "accounts enable claude lucy@example.com" {
		t.Fatalf("old entry, line raised: %v %v", p, calls)
	}
	stopped := map[string]int64{}
	a.kvJSON(ctx, kvSeatPolicyStopped, &stopped)
	lines = map[string]int{}
	a.kvJSON(ctx, kvSeatPolicyStoppedLine, &lines)
	if len(stopped) != 0 || len(lines) != 0 {
		t.Fatalf("state left: %v %v", stopped, lines)
	}
}
