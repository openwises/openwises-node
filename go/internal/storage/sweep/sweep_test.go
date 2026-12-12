package sweep

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"openwises/platform/internal/storage/pgcompat"
)

// The instance-profile DDL of the six TTL tables (as created by the
// identity store, licensing enrollment and hub handoff).
const ddl = `
CREATE TABLE instance_identity_devices (id TEXT PRIMARY KEY, issuer TEXT NOT NULL);
CREATE TABLE instance_identity_codes (digest TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES instance_identity_devices(id) ON DELETE CASCADE,
 challenge TEXT NOT NULL, redirect_uri TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);
CREATE TABLE instance_identity_proofs (issuer TEXT NOT NULL, site_id TEXT NOT NULL, jkt TEXT NOT NULL, digest TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(issuer,site_id,jkt,digest));
CREATE TABLE instance_identity_rate_limits (bucket TEXT PRIMARY KEY, "window" INTEGER NOT NULL, count INTEGER NOT NULL);
CREATE TABLE instance_identity_consents (digest TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
CREATE TABLE instance_enrollments(request_id TEXT PRIMARY KEY,issuer TEXT NOT NULL,site_id TEXT NOT NULL,instance_id TEXT NOT NULL,parameters TEXT NOT NULL,expires_at INTEGER NOT NULL,used_at INTEGER);
CREATE TABLE instance_authorization_handoffs(request_id TEXT PRIMARY KEY,envelope TEXT NOT NULL,expires_at INTEGER NOT NULL);`

const now = int64(1762600000)

func seed(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec(ddl); err != nil {
		t.Fatal(err)
	}
	ins := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	ins(`INSERT INTO instance_identity_devices VALUES('d','i')`)
	// for each table: one row past expiry, one exactly at the boundary, one live
	for i, e := range []int64{now - 1, now, now + 1} {
		ins(`INSERT INTO instance_identity_codes VALUES(?,?,?,?,?,NULL)`, fmt.Sprint("c", i), "d", "ch", "u", e)
		ins(`INSERT INTO instance_identity_proofs VALUES('i','s','j',?,?)`, fmt.Sprint("p", i), e)
		ins(`INSERT INTO instance_identity_rate_limits VALUES(?,?,1)`, fmt.Sprint("b", i), e-3600)
		ins(`INSERT INTO instance_identity_consents VALUES(?,?)`, fmt.Sprint("k", i), e)
		ins(`INSERT INTO instance_enrollments VALUES(?,'i','s','x','{}',?,NULL)`, fmt.Sprint("r", i), e)
		ins(`INSERT INTO instance_authorization_handoffs VALUES(?,'env',?)`, fmt.Sprint("h", i), e)
	}
}

// want: rows deleted per table = the in-code purge semantics
// (<= now for codes/enrollments/handoffs, < now for proofs/consents,
// "window" < now-3600 for rate limits).
var want = map[string]int64{
	"instance_identity_codes": 2, "instance_enrollments": 2, "instance_authorization_handoffs": 2,
	"instance_identity_proofs": 1, "instance_identity_consents": 1, "instance_identity_rate_limits": 1,
}

func check(t *testing.T, db *sql.DB) {
	t.Helper()
	got, err := Run(context.Background(), db, now)
	if err != nil {
		t.Fatal(err)
	}
	for table, n := range want {
		if got[table] != n {
			t.Errorf("%s: swept %d, want %d", table, got[table], n)
		}
		var left int64
		db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&left)
		if left != 3-n {
			t.Errorf("%s: %d rows left, want %d", table, left, 3-n)
		}
	}
	again, err := Run(context.Background(), db, now)
	if err != nil {
		t.Fatal(err)
	}
	for table, n := range again {
		if n != 0 {
			t.Errorf("second sweep deleted %d from %s", n, table)
		}
	}
}

func TestSweepSQLite(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "accounts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seed(t, db)
	check(t, db)
}

func TestSweepSkipsAbsentTables(t *testing.T) {
	db, _ := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "accounts.db"))
	defer db.Close()
	got, err := Run(context.Background(), db, now)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty database: %v %v", got, err)
	}
}

func TestSweepPostgresLive(t *testing.T) {
	dsn := os.Getenv("OPENWISES_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("integration: set OPENWISES_TEST_PG_DSN to a dedicated test PostgreSQL")
	}
	schema := fmt.Sprintf("t_sweep_%d", time.Now().UnixNano())
	db, err := pgcompat.Open(context.Background(), dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seed(t, db)
	check(t, db)
}
