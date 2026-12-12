package nodeconfig

import (
	"context"
	"errors"
	"testing"

	"openwises/platform/internal/nodeplace"
)

// -18: no plan goes on sale without a city of the list; every path that
// puts one on sale refuses with location_required, taking one off never.
func TestLocationRequiredForSale(t *testing.T) {
	s := testService(t)
	ctx := context.Background()
	codex := Plan{Name: "Codex Month", AICategory: "codex", Seats: 1, PriceMinor: 2900, Currency: "USD", Period: "month"}
	on := codex
	on.Enabled = true
	if err := s.SavePlan("owner", "inst-a", on); err != nil {
		t.Fatal(err)
	}
	if err := s.PauseSales("owner", "inst-a"); err != nil {
		t.Fatal(err)
	}
	if err := nodeplace.ClearCity(ctx, s.DB, "inst-a", testNow); err != nil {
		t.Fatal(err)
	}
	want := func(what string, err error) {
		t.Helper()
		var ce *Error
		if !errors.As(err, &ce) || ce.Code != "location_required" {
			t.Errorf("%s: %v, want location_required", what, err)
		}
	}
	want("resume", s.ResumeSales("owner", "inst-a"))
	on2 := on
	on2.Name = "Codex Year"
	want("save on sale", s.SavePlan("owner", "inst-a", on2))
	st, err := s.Load("owner", "inst-a")
	if err != nil || len(st.Plans) != 1 {
		t.Fatalf("plans: %v %v", st, err)
	}
	want("enable", s.SetEnabled("owner", "inst-a", st.Plans[0].Ref, true))
	if err := s.SetPlanDelegation("owner", "inst-a", true); err != nil {
		t.Fatal(err)
	}
	id, err := s.CreatePlanDraft("inst-a", "admin-1", codex, "")
	if err != nil {
		t.Fatal(err)
	}
	want("admin draft publish", s.PublishPlanDraft("owner", "inst-a", id, "admin-1", true))
	// Off sale stays possible; a city of the list opens the gate again.
	off := codex
	off.Name = "Codex Off"
	if err := s.SavePlan("owner", "inst-a", off); err != nil {
		t.Fatalf("off-sale plan refused: %v", err)
	}
	if _, err := nodeplace.SetCity(ctx, s.DB, "inst-a", "vn-hanoi", "t", testNow); err != nil {
		t.Fatal(err)
	}
	if err := s.ResumeSales("owner", "inst-a"); err != nil {
		t.Fatalf("resume with a city: %v", err)
	}
}
