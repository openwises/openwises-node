package liveentry

import (
	"context"
	"testing"
)

// c92a: 归档 hides an ended seat from the admin lists (rows kept, audited);
// an active seat is refused with state "active" (the page offers
// 「先结束再归档」).
func TestSeatAdminArchiveOnlyEnded(t *testing.T) {
	a := nodeSeatAccounts(t)
	s := seatAdmin{accounts: a}
	ctx := context.Background()
	if r, err := s.Perform(ctx, "archive", map[string]any{"seat_ref": "seat-1"}, "actor"); err != nil || r["state"] != "active" {
		t.Fatalf("active seat archived: %v %v", r, err)
	}
	if _, err := a.DB().Exec(`UPDATE seat_subscriptions SET status='canceled',revoked_at=5 WHERE seat_ref='seat-1'`); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Perform(ctx, "archive", map[string]any{"seat_ref": "seat-1"}, "actor"); err != nil || r["state"] != "archived" {
		t.Fatalf("archive: %v %v", r, err)
	}
	if r, _ := s.Perform(ctx, "archive", map[string]any{"seat_ref": "seat-1"}, "actor"); r["state"] != "already" {
		t.Fatalf("second archive: %v", r)
	}
	if r, _ := s.Perform(ctx, "archive", map[string]any{"seat_ref": "nope"}, "actor"); r["state"] != "not_found" {
		t.Fatalf("missing: %v", r)
	}
	r, err := s.Perform(ctx, "list", map[string]any{"view": "subscriptions", "status": "", "offset": int64(0)}, "actor")
	if err != nil || len(r["rows"].([]any)) != 0 {
		t.Fatalf("archived seat still listed: %v %v", r, err)
	}
	var kept, audited int
	_ = a.DB().QueryRow(`SELECT count(*) FROM seat_subscriptions WHERE seat_ref='seat-1'`).Scan(&kept)
	_ = a.DB().QueryRow(`SELECT count(*) FROM auth_audit WHERE action='seat.archive:seat-1'`).Scan(&audited)
	if kept != 1 || audited != 1 {
		t.Fatalf("kept %d audited %d", kept, audited)
	}
}
