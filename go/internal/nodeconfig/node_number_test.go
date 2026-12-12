package nodeconfig

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"openwises/platform/internal/storage/pgcompat"
)

func nodeNumberDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "accounts.db")+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func seedNodeNumberTables(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS license_authority_bindings(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,order_id TEXT NOT NULL,license_id TEXT NOT NULL,revision INTEGER NOT NULL,entitlement_end INTEGER NOT NULL,status TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS instance_registrations(instance_id TEXT NOT NULL,device_id TEXT NOT NULL,last_issued_at INTEGER,PRIMARY KEY(instance_id,device_id))`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	bind := func(id string) {
		if _, err := db.Exec(`INSERT INTO license_authority_bindings VALUES(?,?,?,?,1,9999999999,'active')`, id, "u", "o-"+id, "l-"+id); err != nil {
			t.Fatal(err)
		}
	}
	reg := func(id, dev string, at int64) {
		if _, err := db.Exec(`INSERT INTO instance_registrations VALUES(?,?,?)`, id, dev, at); err != nil {
			t.Fatal(err)
		}
	}
	// inst-c first seen earliest (two devices: the minimum counts),
	// inst-a next, inst-b and inst-z never seen (by id), inst-r only
	// registered.
	bind("inst-a")
	bind("inst-b")
	bind("inst-c")
	bind("inst-z")
	reg("inst-a", "d1", 200)
	reg("inst-c", "d1", 500)
	reg("inst-c", "d2", 100)
	reg("inst-r", "d1", 300)
}

func checkNodeNumbers(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := context.Background()
	if err := EnsureNodeNumbers(ctx, db, 1000); err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"inst-c": 1, "inst-a": 2, "inst-r": 3, "inst-b": 4, "inst-z": 5}
	got, err := NodeNumbers(ctx, db, []string{"inst-a", "inst-b", "inst-c", "inst-r", "inst-z", "inst-none"})
	if err != nil {
		t.Fatal(err)
	}
	for id, n := range want {
		if got[id] != n {
			t.Fatalf("backfill %s = %d, want %d (all %v)", id, got[id], n, got)
		}
	}
	if _, ok := got["inst-none"]; ok {
		t.Fatal("unknown node got a number")
	}
	// Idempotent.
	if err := EnsureNodeNumbers(ctx, db, 2000); err != nil {
		t.Fatal(err)
	}
	again, _ := NodeNumbers(ctx, db, []string{"inst-a", "inst-z"})
	if again["inst-a"] != 2 || again["inst-z"] != 5 {
		t.Fatalf("second backfill moved numbers: %v", again)
	}
	// Assign once; a deleted node's number is never reused.
	n, err := NodeNumber(ctx, db, "inst-new", 3000)
	if err != nil || n != 6 {
		t.Fatalf("assign = %d %v, want 6", n, err)
	}
	if n2, _ := NodeNumber(ctx, db, "inst-new", 4000); n2 != 6 {
		t.Fatalf("second read = %d, want 6", n2)
	}
	if _, err := db.Exec(`DELETE FROM license_authority_bindings WHERE instance_id='inst-z'`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureNodeNumbers(ctx, db, 5000); err != nil {
		t.Fatal(err)
	}
	if n, _ := NodeNumber(ctx, db, "inst-next", 6000); n != 7 {
		t.Fatalf("after removal next = %d, want 7", n)
	}
	if z, _ := NodeNumbers(ctx, db, []string{"inst-z"}); z["inst-z"] != 5 {
		t.Fatalf("removed node lost its number: %v", z)
	}
	// Concurrent first reads of different nodes get distinct numbers.
	var wg sync.WaitGroup
	nums := make([]int64, 8)
	errs := make([]error, 8)
	for i := range nums {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			nums[i], errs[i] = NodeNumber(ctx, db, fmt.Sprintf("inst-par-%d", i), 7000)
		}(i)
	}
	wg.Wait()
	seen := map[int64]bool{}
	for i, n := range nums {
		if errs[i] != nil || n < 8 || seen[n] {
			t.Fatalf("concurrent assign %d = %d %v (all %v)", i, n, errs[i], nums)
		}
		seen[n] = true
	}
	if FormatNodeNumber(123) != "#123" || FormatNodeNumber(0) != "" {
		t.Fatal("FormatNodeNumber")
	}
}

func TestNodeNumbersSQLite(t *testing.T) {
	db := nodeNumberDB(t)
	seedNodeNumberTables(t, db)
	checkNodeNumbers(t, db)
}

func TestNodeNumbersWithoutTables(t *testing.T) {
	db := nodeNumberDB(t)
	if err := EnsureNodeNumbers(context.Background(), db, 1); err != nil {
		t.Fatalf("store without bindings: %v", err)
	}
	if got, err := NodeNumbers(context.Background(), db, []string{"x"}); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestNodeNumbersPostgres(t *testing.T) {
	dsn := os.Getenv("OPENWISES_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("integration: set OPENWISES_TEST_PG_DSN to a dedicated test PostgreSQL")
	}
	db, err := pgcompat.Open(context.Background(), dsn, fmt.Sprintf("t_nodeno_%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seedNodeNumberTables(t, db)
	checkNodeNumbers(t, db)
}
