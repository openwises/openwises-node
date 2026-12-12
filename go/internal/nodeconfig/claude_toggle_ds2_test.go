package nodeconfig

import "testing"

// Walkthrough 2026-11-29: 上架 (toggle) must obey the node-wide Claude seat
// rule like saving the plan does.
func TestSetEnabledObeysClaudeRule(t *testing.T) {
	s := testService(t)
	capacityTables(t, s)
	owner, iid := "owner", "inst-a"
	if err := s.SavePlan(owner, iid, Plan{Name: "A", AICategory: "claude", Seats: 1, PriceMinor: 2000, Currency: "USD", Period: "month", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePlan(owner, iid, Plan{Name: "B", AICategory: "claude", Seats: 1, PriceMinor: 2500, Currency: "USD", Period: "month"}); err != nil {
		t.Fatal(err)
	}
	plans, err := loadPlans(s.DB, iid)
	if err != nil {
		t.Fatal(err)
	}
	var a, b string
	for _, p := range plans {
		switch p.Name {
		case "A":
			a = p.Ref
		case "B":
			b = p.Ref
		}
	}
	if err := s.SetEnabled(owner, iid, b, true); err == nil || err.Error() != ErrSeatRule.Code {
		t.Fatalf("enable B while A holds the limit: %v", err)
	}
	if err := s.SetEnabled(owner, iid, a, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEnabled(owner, iid, b, true); err != nil {
		t.Fatalf("enable B after A is withdrawn: %v", err)
	}
	if err := s.SetEnabled(owner, iid, b, false); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
}
