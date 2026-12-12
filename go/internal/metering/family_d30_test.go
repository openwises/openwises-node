package metering

import (
	"context"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/familylimits"
)

// Rolling 30 days (owner 2026-11-13): a small allowance is used up by
// requests spread over several weeks (5-hour and weekly blocks never
// fill), the next request is refused, and the allowance frees up when the
// oldest charge leaves the 30 days.
func TestFamilyRolling30DaysRefuses(t *testing.T) {
	// $0.50 per request (opus-4-5 input $5/MTok, 100k tokens); 30 days: $1.20.
	r := newFamRig(t, ModeEnforce, map[string]familylimits.Allowance{"claude": {H5: 10_000_000, Week: 10_000_000, D30: 1_200_000}})
	first := r.now
	for i, id := range []string{"msg_a", "msg_b"} {
		if ref := r.spend(t, "claude-opus-4-5", 100_000, id); ref != nil {
			t.Fatalf("request %d refused: %+v", i, ref)
		}
		r.now = r.now.Add(8 * 24 * time.Hour)
	}
	// $1.00 spent in the last 30 days; this $0.50 request would cross
	// $1.20 only once spent, so it is still admitted...
	if ref := r.spend(t, "claude-opus-4-5", 100_000, "msg_c"); ref != nil {
		t.Fatalf("third: %+v", ref)
	}
	// ...and now $1.50 >= $1.20: refused, with the time the oldest charge
	// leaves the window.
	ref := r.spend(t, "claude-opus-4-5", 10, "msg_d")
	if ref == nil || ref.Status != 429 || !strings.Contains(ref.Message, "Claude 近 30 天额度已用完") {
		t.Fatalf("refusal: %+v", ref)
	}
	wantReset := first.Add(30 * 24 * time.Hour).Sub(r.now)
	if got := time.Duration(ref.RetryAfter-1) * time.Second; got != wantReset {
		t.Fatalf("retry after %v want %v", got, wantReset)
	}
	us, err := r.m.FamilyUsage(context.Background(), 1)
	if err != nil || len(us) != 3 || us[2].Window != "d30" || us[2].Percent() != 100 || !us[2].ResetsAt.Equal(first.Add(30*24*time.Hour)) {
		t.Fatalf("usage: %+v %v", us, err)
	}
	// once the first charge is older than 30 days, $1.00 is left: admitted
	r.now = first.Add(30*24*time.Hour + time.Second)
	if ref := r.spend(t, "claude-opus-4-5", 10, "msg_e"); ref != nil {
		t.Fatalf("after the oldest left: %+v", ref)
	}
}
