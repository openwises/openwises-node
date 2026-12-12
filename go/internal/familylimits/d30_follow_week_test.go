package familylimits

import "testing"

// node 1.0.45: a centre weekly override lifts the 30 days to week x 30/7.
func TestD30FollowsWeekOverride(t *testing.T) {
	capacity := map[string]Allowance{"claude": {H5: 20e6, Week: 300e6, D30: int64(300e6) * 30 / 7}}
	plans := []Plan{{ID: 15, Models: "claude", SeatCap: 5, Overrides: map[string]map[string]int64{"claude": {Week: 1300e6, H5: 1300e6}}},
		{ID: 16, Models: "claude", SeatCap: 5},
		{ID: 17, Models: "claude", SeatCap: 5, Overrides: map[string]map[string]int64{"claude": {Week: 1300e6, D30: 100e6}}}}
	out := Compute(plans, capacity)
	if got := out[15]["claude"].D30; got != int64(1300e6)*30/7 {
		t.Fatalf("plan 15 d30 %d", got)
	}
	if got := out[16]["claude"].D30; got != int64(300e6)*30/7/5 {
		t.Fatalf("plan 16 d30 %d", got)
	}
	if got := out[17]["claude"].D30; got != 100e6 {
		t.Fatalf("own d30 must win: %d", got)
	}
}
