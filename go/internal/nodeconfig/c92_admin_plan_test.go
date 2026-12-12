package nodeconfig

import "testing"

// c92a nodeadmin.plan: an administrator creates, edits and archives the
// plans of any node under its bound owner's rules; allowances are a percent
// of the node capacity per agent (stored as the setting); archive only
// when unused (ErrPlanInUse carries the use for 「先结束这些席位再归档」).
func TestAdminPlanCRUD(t *testing.T) {
	s := testService(t)
	capacityTables(t, s)
	pct := map[string]PctWindow{}
	for _, f := range Families {
		pct[f] = PctWindow{H5: 25, Week: 10}
	}
	ref, _, err := s.AdminSavePlan("inst-a", Plan{Name: "Admin plan", AICategory: "Claude", Seats: 1, PriceMinor: 0, Currency: "USD", Period: "month"}, pct)
	if err != nil || ref == "" {
		t.Fatalf("create: %q %v", ref, err)
	}
	got := s.PlanPct("inst-a")[ref]
	for _, f := range Families {
		if got[f].H5 != 25 || got[f].Week != 10 {
			t.Fatalf("pct %s: %+v", f, got[f])
		}
	}
	if _, _, err := s.AdminSavePlan("inst-a", Plan{Ref: ref, Name: "Admin plan 2", AICategory: "Claude", Seats: 1, Currency: "USD", Period: "month"}, nil); err != nil {
		t.Fatalf("edit: %v", err)
	}
	plans, err := s.AdminPlans("inst-a")
	if err != nil || len(plans) != 1 || plans[0].Name != "Admin plan 2" {
		t.Fatalf("list: %+v %v", plans, err)
	}
	if _, _, err := s.AdminSavePlan("inst-none", Plan{Name: "x", Seats: 1, Currency: "USD", Period: "month"}, nil); err != ErrNotOwner {
		t.Fatalf("unbound node: %v", err)
	}
	if _, err := s.DB.Exec(`UPDATE node_plans SET plan_id=3 WHERE ref=?`, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO instance_seat_reports VALUES('inst-a','{"used":1,"cap":0,"verified":false,"plans":{"3":1}}',?)`, testNow); err != nil {
		t.Fatal(err)
	}
	use, err := s.AdminArchivePlan("inst-a", ref)
	if err != ErrPlanInUse || !use.InUse() {
		t.Fatalf("in use: %+v %v", use, err)
	}
	if _, err := s.DB.Exec(`DELETE FROM instance_seat_reports`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AdminArchivePlan("inst-a", ref); err != nil {
		t.Fatalf("archive: %v", err)
	}
	if plans, _ := s.AdminPlans("inst-a"); len(plans) != 0 {
		t.Fatalf("archived plan listed: %+v", plans)
	}
}
