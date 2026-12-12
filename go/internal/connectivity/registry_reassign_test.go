package connectivity

import "testing"

// Admin node transfer: the onboarding row moves to the new binding,
// hostname kept; a foreign owner and an unknown row are handled.
func TestRegistryReassign(t *testing.T) {
	rt := newRegistryTest(t, "direct")
	row, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	host := row["hostname"]
	if err := rt.reg.Reassign("instance-A", "someone-else", "owner-new", "order-new", "license-new", 9); err == nil {
		t.Fatal("foreign owner accepted")
	}
	if err := rt.reg.Reassign("instance-A", testOwnerID, "owner-new", "order-new", "license-new", 9); err != nil {
		t.Fatal(err)
	}
	row, _ = rt.reg.Row("instance-A")
	if row["owner_id"] != "owner-new" || row["order_id"] != "order-new" || row["license_id"] != "license-new" || row["revision"] != int64(9) || row["hostname"] != host {
		t.Fatalf("row %v", row)
	}
	// Reverting (a failed accounts commit) is allowed from the new owner.
	if err := rt.reg.Reassign("instance-A", "owner-new", testOwnerID, "order-A", "license-A", 9); err != nil {
		t.Fatal(err)
	}
	if err := rt.reg.Reassign("instance-none", testOwnerID, "owner-new", "o", "l", 1); err != nil {
		t.Fatal("unknown row:", err)
	}
	if err := rt.reg.Reassign("instance-A", testOwnerID, "", "o", "l", 1); err == nil {
		t.Fatal("incomplete binding accepted")
	}
}
