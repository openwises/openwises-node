package familylimits

import "testing"

// A node-local plan's own cost (owner plancost 12/180) is its per-seat
// allowance instead of capacity / seats, bounded by the capacity; an
// override still wins; plans without a cost keep the old rule.
func TestComputePlanCost(t *testing.T) {
	capacity := map[string]Allowance{"claude": {H5: 20_000_000, Week: 300_000_000, D30: 1_200_000_000}}
	plans := []Plan{
		{ID: 4, Models: "claude-*", Users: 3, Cost: map[string]int64{H5: 12_000_000, Week: 180_000_000}},
		{ID: 5, Models: "claude-*", Users: 0, Cost: map[string]int64{H5: 50_000_000}},
		{ID: 6, Models: "claude-*", Users: 0, Cost: map[string]int64{H5: 12_000_000}, Overrides: map[string]map[string]int64{"claude": {H5: 5_000_000}}},
	}
	got := Compute(plans, capacity)
	if a := got[4]["claude"]; a.H5 != 12_000_000 || a.Week != 180_000_000 || a.D30 != 1_200_000_000/3 {
		t.Fatalf("plan 4: %+v", a)
	}
	if a := got[5]["claude"]; a.H5 != 20_000_000 {
		t.Fatalf("plan 5 not bounded by capacity: %+v", a)
	}
	if a := got[6]["claude"]; a.H5 != 5_000_000 {
		t.Fatalf("plan 6 override lost: %+v", a)
	}
	// unknown capacity: the plan cost alone
	if a := Compute(plans[:1], map[string]Allowance{})[4]["claude"]; a.H5 != 12_000_000 || a.Week != 180_000_000 {
		t.Fatalf("no capacity: %+v", a)
	}
}
