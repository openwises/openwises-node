package licensing

// Tests translated from tests/integration/test_instance_enrollment.py::
// test_authority_storage_and_preview_share_verified_owner and
// test_authority_concurrent_revision_update_has_one_winner (the authority
// storage halves; the InstanceService preview halves port with the
// identity slice).

import (
	"database/sql"
	"path/filepath"
	"sync"
	"testing"
)

func authorityFixture(t *testing.T, accounts map[string]bool) *Authority {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authority.db")
	return &Authority{
		Open: func() (*sql.DB, error) {
			db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)")
			if err == nil {
				db.SetMaxOpenConns(1)
			}
			return db, err
		},
		AccountExists: func(uid string) bool { return accounts[uid] },
	}
}

func loadSnapshot(t *testing.T, a *Authority, instanceID string) *AuthoritySnapshot {
	t.Helper()
	db, err := a.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	snap, err := a.Load(db, instanceID)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func int64Ptr(v int64) *int64 { return &v }

func TestAuthorityStorageAndVerifiedOwner(t *testing.T) {
	accounts := map[string]bool{"owner-1": true, "owner-2": true}
	a := authorityFixture(t, accounts)
	if err := a.Initialize(); err != nil {
		t.Fatal(err)
	}
	snapA := &AuthoritySnapshot{Binding: Binding{"owner-1", "order-A", "license-A", "instance-A"},
		Revision: 3, EntitlementEnd: testNow + 3600, Status: "active"}
	snapB := &AuthoritySnapshot{Binding: Binding{"owner-2", "order-B", "license-B", "instance-B"},
		Revision: 3, EntitlementEnd: testNow + 3600, Status: "active"}
	for _, snap := range []*AuthoritySnapshot{snapA, snapB} {
		if err := a.InstallApproved(snap, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := loadSnapshot(t, a, "instance-A"); got == nil || *got != *snapA {
		t.Fatalf("load A = %+v", got)
	}
	if got := loadSnapshot(t, a, "instance-B"); got == nil || *got != *snapB {
		t.Fatalf("load B = %+v", got)
	}
	if got := loadSnapshot(t, a, "instance-unknown"); got != nil {
		t.Fatalf("load unknown = %+v", got)
	}
	// Revision advances only with the exact expected revision.
	revoked := &AuthoritySnapshot{Binding: snapA.Binding, Revision: 4,
		EntitlementEnd: testNow + 3600, Status: "revoked"}
	if err := a.InstallApproved(revoked, int64Ptr(3)); err != nil {
		t.Fatal(err)
	}
	if got := loadSnapshot(t, a, "instance-A"); got == nil || got.Revision != 4 || got.Status != "revoked" {
		t.Fatalf("after revoke = %+v", got)
	}
	if err := a.InstallApproved(snapA, int64Ptr(4)); err == nil {
		t.Fatal("stale snapshot reinstalled")
	}
	// Insert with a non-nil expected revision conflicts.
	fresh := &AuthoritySnapshot{Binding: Binding{"owner-1", "order-C", "license-C", "instance-C"},
		Revision: 1, EntitlementEnd: testNow + 3600, Status: "active"}
	if err := a.InstallApproved(fresh, int64Ptr(0)); err == nil {
		t.Fatal("insert with expected revision accepted")
	}
	// Reassignment to another owner/order/license is denied.
	reassign := &AuthoritySnapshot{Binding: Binding{"owner-2", "order-A", "license-A", "instance-A"},
		Revision: 5, EntitlementEnd: testNow + 3600, Status: "active"}
	if err := a.InstallApproved(reassign, int64Ptr(4)); err == nil {
		t.Fatal("reassignment accepted")
	}
	// Unknown owners can neither install nor be loaded.
	ghost := &AuthoritySnapshot{Binding: Binding{"ghost", "order-G", "license-G", "instance-G"},
		Revision: 1, EntitlementEnd: testNow + 3600, Status: "active"}
	if err := a.InstallApproved(ghost, nil); err == nil {
		t.Fatal("ghost owner installed")
	}
	delete(accounts, "owner-2")
	if got := loadSnapshot(t, a, "instance-B"); got != nil {
		t.Fatalf("load with vanished owner = %+v", got)
	}
	// Invalid status is rejected before storage.
	bad := &AuthoritySnapshot{Binding: snapA.Binding, Revision: 9,
		EntitlementEnd: testNow + 3600, Status: "suspended"}
	if err := a.InstallApproved(bad, int64Ptr(4)); err == nil {
		t.Fatal("invalid status accepted")
	}
}

func TestAuthorityConcurrentRevisionUpdateHasOneWinner(t *testing.T) {
	accounts := map[string]bool{"owner-1": true}
	a := authorityFixture(t, accounts)
	if err := a.Initialize(); err != nil {
		t.Fatal(err)
	}
	base := &AuthoritySnapshot{Binding: Binding{"owner-1", "order-A", "license-A", "instance-A"},
		Revision: 3, EntitlementEnd: testNow + 3600, Status: "active"}
	if err := a.InstallApproved(base, nil); err != nil {
		t.Fatal(err)
	}
	next := &AuthoritySnapshot{Binding: base.Binding, Revision: 4,
		EntitlementEnd: testNow + 3600, Status: "active"}
	results := make([]bool, 2)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = a.InstallApproved(next, int64Ptr(3)) == nil
		}(i)
	}
	wg.Wait()
	wins := 0
	for _, ok := range results {
		if ok {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("winners = %d, want exactly 1 (results %v)", wins, results)
	}
	if got := loadSnapshot(t, a, "instance-A"); got == nil || got.Revision != 4 {
		t.Fatalf("final = %+v", got)
	}
}
