package instanceweb

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/familylimits"
)

// weekJSON is one Claude account with a 7-day window at week% resetting at
// reset (zero: no reset given), read at readAt.
func weekJSON(on bool, readAt time.Time, week float64, reset time.Time) string {
	rs := ""
	if !reset.IsZero() {
		rs = reset.Format(time.RFC3339)
	}
	return fmt.Sprintf(`[{"agent":"claude","user":"lucy@example.com","on":%v,"readAt":%q,"windows":[{"name":"7 days","used":%v,"resetsAt":%q}]}]`,
		on, readAt.Format(time.RFC3339), week, rs)
}

// Incident 2026-12-05 (a production node): last week's 96% with its reset already
// passed, stale data, account stopped by us until that reset: no pause, the
// account is switched back on, and nothing is stopped again.
func TestSeatPolicyIncidentStaleWeekAfterReset(t *testing.T) {
	noSeatPolicyConf(t)
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	now := a.Now()
	src := gwaSeats(a)
	if err := a.Store.KVSet(ctx, kvNodeWeekStopPct, "95", 1); err != nil {
		t.Fatal(err)
	}
	reset := now.Add(-24 * time.Hour) // 12-04 08:00 seen on 12-05
	key := "claude\x00lucy@example.com"
	a.kvPutJSON(ctx, kvSeatPolicyStopped, map[string]int64{key: reset.Unix()})
	a.kvPutJSON(ctx, kvSeatPolicyStoppedLine, map[string]int{key: 95})
	accounts = weekJSON(false, now.Add(-30*time.Hour), 96, reset)
	src.at = time.Time{}
	if p := a.applySeatPolicy(ctx, freshCaps()); len(p) != 0 {
		t.Fatalf("paused on a passed reset: %v", p)
	}
	if len(calls) != 1 || calls[0] != "accounts enable claude lucy@example.com" {
		t.Fatalf("not switched back on: %v", calls)
	}
	stopped := map[string]int64{}
	a.kvJSON(ctx, kvSeatPolicyStopped, &stopped)
	if len(stopped) != 0 {
		t.Fatalf("entry kept: %v", stopped)
	}
	// still the same stale 96% (now on): never stopped again
	accounts = weekJSON(true, now.Add(-30*time.Hour), 96, reset)
	src.at = time.Time{}
	if p := a.applySeatPolicy(ctx, freshCaps()); len(p) != 0 || len(calls) != 1 {
		t.Fatalf("stopped on stale data: %v %v", p, calls)
	}
}

// (a) a window whose reset has passed counts as 0: an on account is not
// stopped, an account someone else left off does not pause the family.
func TestSeatPolicyPassedResetCountsZero(t *testing.T) {
	noSeatPolicyConf(t)
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	now := a.Now()
	src := gwaSeats(a)
	for _, on := range []bool{true, false} {
		accounts = weekJSON(on, now, 99, now.Add(-time.Minute))
		src.at = time.Time{}
		if p := a.applySeatPolicy(ctx, freshCaps()); len(p) != 0 || len(calls) != 0 {
			t.Fatalf("on=%v: %v %v", on, p, calls)
		}
	}
	// stale data with no reset is no data
	accounts = weekJSON(true, now.Add(-2*time.Hour), 99, time.Time{})
	src.at = time.Time{}
	if p := a.applySeatPolicy(ctx, freshCaps()); len(p) != 0 || len(calls) != 0 {
		t.Fatalf("stale no-reset: %v %v", p, calls)
	}
	// fresh data with a future reset still stops (unchanged)
	accounts = weekJSON(true, now, 99, now.Add(time.Hour))
	src.at = time.Time{}
	if p := a.applySeatPolicy(ctx, freshCaps()); p["claude"].Until != now.Add(time.Hour).Unix() || p["claude"].NoDate || len(calls) != 1 {
		t.Fatalf("future reset: %v %v", p, calls)
	}
}

// (b) at the reset the stop lifts even with no fresh data and even when the
// switch-on fails (retried next round, never pausing).
func TestSeatPolicyResetLiftsWithoutFreshData(t *testing.T) {
	noSeatPolicyConf(t)
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	now := a.Now()
	src := gwaSeats(a)
	fail := true
	src.cli = func(args []string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		if fail {
			return "", errors.New("gateway busy")
		}
		return "", nil
	}
	key := "claude\x00lucy@example.com"
	a.kvPutJSON(ctx, kvSeatPolicyStopped, map[string]int64{key: now.Unix()})
	// stale read from before the reset, reset not given in this payload
	accounts = weekJSON(false, now.Add(-3*time.Hour), 97, time.Time{})
	src.at = time.Time{}
	if p := a.applySeatPolicy(ctx, freshCaps()); len(p) != 0 || len(calls) != 1 {
		t.Fatalf("failed switch-on still paused: %v %v", p, calls)
	}
	fail = false
	src.at = time.Time{}
	if p := a.applySeatPolicy(ctx, freshCaps()); len(p) != 0 || len(calls) != 2 || calls[1] != "accounts enable claude lucy@example.com" {
		t.Fatalf("retry: %v %v", p, calls)
	}
	stopped := map[string]int64{}
	a.kvJSON(ctx, kvSeatPolicyStopped, &stopped)
	if len(stopped) != 0 {
		t.Fatalf("entry kept: %v", stopped)
	}
}

// (c) a pause whose resume time is unknown or past carries no date.
func TestSeatPolicyPauseNeverPastDate(t *testing.T) {
	noSeatPolicyConf(t)
	var accounts string
	var calls []string
	a := seatPolicyRig(t, &accounts, &calls)
	ctx := context.Background()
	now := a.Now()
	src := gwaSeats(a)
	key := "claude\x00lucy@example.com"
	a.kvPutJSON(ctx, kvSeatPolicyStopped, map[string]int64{key: 0})
	a.kvPutJSON(ctx, kvSeatPolicyStoppedLine, map[string]int{key: 92})
	accounts = weekJSON(false, now, 96, time.Time{}) // fresh, reset unknown
	src.at = time.Time{}
	p := a.applySeatPolicy(ctx, freshCaps())
	if !p["claude"].NoDate || p["claude"].Until <= now.Unix() {
		t.Fatalf("unknown reset: %+v", p)
	}
	var _ familylimits.Pause = p["claude"]
}
