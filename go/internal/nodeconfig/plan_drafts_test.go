package nodeconfig

import (
	"errors"
	"testing"
)

// TestPlanDraftOwnerPublishAndDelegation: an admin draft is validated with
// the sharer rules, the owner publishes it as a new plan, and an admin
// cannot publish directly while delegation is off.
func TestPlanDraftOwnerPublishAndDelegation(t *testing.T) {
	s, owner, iid := testService(t), "owner", "inst-a"
	if _, err := s.CreatePlanDraft(iid, "admin-1", Plan{Name: "x", Seats: 0, PriceMinor: 100, Currency: "USD", Period: "month"}, ""); err == nil {
		t.Fatal("invalid draft accepted")
	}
	id, err := s.CreatePlanDraft(iid, "admin-1", Plan{Name: "Codex Year", AICategory: "codex", Seats: 1, PriceMinor: 900, Currency: "usd", Period: "year"}, "suggested")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublishPlanDraft(owner, iid, id, "admin-1", true); !errors.Is(err, ErrDelegationOff) {
		t.Fatalf("delegation off: %v", err)
	}
	if err := s.PublishPlanDraft(owner, iid, id, "owner", false); err != nil {
		t.Fatal(err)
	}
	var en, price int64
	if err := s.DB.QueryRow(`SELECT enabled,price_minor FROM node_plans WHERE instance_id=? AND name='Codex Year'`, iid).Scan(&en, &price); err != nil || en != 1 || price != 900 {
		t.Fatalf("published plan %d %d %v", en, price, err)
	}
	if err := s.PublishPlanDraft(owner, iid, id, "owner", false); !errors.Is(err, ErrDraftNotFound) {
		t.Fatal("published twice")
	}
	// Delegation on: the admin may publish directly.
	if err := s.SetPlanDelegation(owner, iid, true); err != nil {
		t.Fatal(err)
	}
	id2, _ := s.CreatePlanDraft(iid, "admin-1", Plan{Name: "Codex Month", AICategory: "codex", Seats: 1, PriceMinor: 2900, Currency: "USD", Period: "month"}, "")
	if err := s.PublishPlanDraft(owner, iid, id2, "admin-1", true); err != nil {
		t.Fatal(err)
	}
	if d := s.PlanDrafts(iid); len(d) != 2 || d[0].State != "published" {
		t.Fatalf("drafts %v", d)
	}
}
