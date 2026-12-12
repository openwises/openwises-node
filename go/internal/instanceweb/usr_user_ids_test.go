package instanceweb

import (
	"context"
	"testing"
)

func createdID(t *testing.T, a *App, name string) int64 {
	t.Helper()
	if _, err := a.usrCreateUser(context.Background(), name, "", "1", "", "admin", "all", true); err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	var id int64
	if err := a.Store.DB.QueryRow("SELECT id FROM users WHERE username=?", name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// A deleted user's id is never handed out again, also when it was the newest
// id (plain SQLite INTEGER PRIMARY KEY would reuse max(id)+1).
func TestUserIDsAreNeverReused(t *testing.T) {
	a := deleteApp(t) // users 41 and 42, metering rows for both
	UsrSetHostOps(a, &deleteHost{})
	a.PlatformOrdersDir = t.TempDir()
	ctx := context.Background()
	first := createdID(t, a, "newone")
	if first != 43 {
		t.Fatalf("first id %d want 43", first)
	}
	if _, err := a.usrDeleteUser(ctx, first, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.usrDeleteUser(ctx, 42, "admin"); err != nil {
		t.Fatal(err)
	}
	seen := map[int64]bool{41: true, 42: true, 43: true}
	for _, name := range []string{"second", "third"} {
		id := createdID(t, a, name)
		if seen[id] || id <= 43 {
			t.Fatalf("%s got reused or lower id %d", name, id)
		}
		seen[id] = true
	}
}

// A node upgraded from a release without the mark: the newest user was
// deleted earlier but its billing rows (payment_orders.user_id) stay; the
// seed covers that id. A user created before the mark and deleted after it
// raises the mark too.
func TestUserIDHighWaterSeedAndLegacyDelete(t *testing.T) {
	a := deleteApp(t)
	UsrSetHostOps(a, &deleteHost{})
	a.PlatformOrdersDir = t.TempDir()
	ctx := context.Background()
	if _, err := a.Store.DB.Exec("CREATE TABLE IF NOT EXISTS ledger_probe(user_id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store.DB.Exec("INSERT INTO ledger_probe VALUES(57),('x'),(NULL)"); err != nil {
		t.Fatal(err)
	}
	if id := createdID(t, a, "after57"); id != 58 {
		t.Fatalf("seeded id %d want 58", id)
	}
	// A row inserted behind the mark's back (older code path) and deleted.
	if _, err := a.Store.DB.Exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(90,'legacy','','active',1,9999999999,'x',1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.usrDeleteUser(ctx, 90, "admin"); err != nil {
		t.Fatal(err)
	}
	if id := createdID(t, a, "after90"); id != 91 {
		t.Fatalf("id after legacy delete %d want 91", id)
	}
}
