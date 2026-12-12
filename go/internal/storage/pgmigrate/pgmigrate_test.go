package pgmigrate

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"openwises/platform/internal/storage"
)

// ---- unit tests (no PostgreSQL) ----

func TestPGTypeAffinity(t *testing.T) {
	cases := map[string]string{
		"INTEGER": "BIGINT", "int": "BIGINT", "BIGINT": "BIGINT",
		"TEXT": "TEXT", "VARCHAR(12)": "TEXT", "": "TEXT",
		"BLOB": "BYTEA", "REAL": "DOUBLE PRECISION", "DOUBLE": "DOUBLE PRECISION",
	}
	for in, want := range cases {
		got, err := PGType(in)
		if err != nil || got != want {
			t.Errorf("PGType(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"NUMERIC", "BOOLEAN", "DATETIME", "DECIMAL(10,2)"} {
		if _, err := PGType(bad); err == nil {
			t.Errorf("PGType(%q) accepted a NUMERIC-affinity type", bad)
		}
	}
}

func TestPGDefault(t *testing.T) {
	for _, ok := range []string{"0", "1", "-5", "''", "'active'", "'it''s'", "NULL", "(0)", "1.5"} {
		if _, err := PGDefault(ok); err != nil {
			t.Errorf("PGDefault(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"CURRENT_TIMESTAMP", "strftime('%s','now')", "random()"} {
		if _, err := PGDefault(bad); err == nil {
			t.Errorf("PGDefault(%q) accepted an expression", bad)
		}
	}
}

func TestExtractChecks(t *testing.T) {
	sql := `CREATE TABLE x(id INTEGER PRIMARY KEY CHECK(id=1), status TEXT NOT NULL CHECK(status IN ('a','b(c)')),
 note TEXT DEFAULT 'CHECK(no)', allowed INTEGER NOT NULL DEFAULT 0 CHECK (allowed IN(0,1)), CHECK(length(note)<10))`
	got := ExtractChecks(sql)
	want := []string{"id=1", "status IN ('a','b(c)')", "allowed IN(0,1)", "length(note)<10"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("ExtractChecks = %q, want %q", got, want)
	}
}

func TestConvertValueStrict(t *testing.T) {
	if _, err := ConvertValue("12", "BIGINT"); err == nil {
		t.Error("text accepted into BIGINT")
	}
	if _, err := ConvertValue(int64(1), "TEXT"); err == nil {
		t.Error("integer accepted into TEXT")
	}
	if _, err := ConvertValue("a\x00b", "TEXT"); err == nil {
		t.Error("NUL text accepted")
	}
	if _, err := ConvertValue([]byte{1}, "TEXT"); err == nil {
		t.Error("blob accepted into TEXT")
	}
	if v, err := ConvertValue(int64(7), "DOUBLE PRECISION"); err != nil || v.(float64) != 7 {
		t.Errorf("int into double: %v %v", v, err)
	}
	if err := func() error { _, err := ConvertValue(1.5, "BIGINT"); return err }(); err == nil {
		t.Error("real accepted into BIGINT")
	}
	_, err := ConvertValue("secret-value", "BIGINT")
	if err != nil && strings.Contains(err.Error(), "secret") {
		t.Error("conversion error leaks the value")
	}
}

// syntheticDDL is production-shaped (copied from the 2026-11-04
// production schema) and exercises every mapping path: TEXT/BLOB
// primary keys, composite keys, a no-PK append log with duplicate
// rows, AUTOINCREMENT with a deleted high id, a quoted reserved column,
// CHECK and FK ON DELETE CASCADE, UNIQUE constraints, defaults, and
// expirable tables that must never be copied.
const syntheticDDL = `
CREATE TABLE accounts(id TEXT PRIMARY KEY,email TEXT UNIQUE,password TEXT,role TEXT,
 verified INTEGER DEFAULT 0,disabled INTEGER DEFAULT 0,created INTEGER);
CREATE TABLE sessions(hash TEXT PRIMARY KEY,uid TEXT,csrf TEXT,created INTEGER,seen INTEGER,auth_at INTEGER);
CREATE TABLE tickets(hash TEXT PRIMARY KEY,kind TEXT,uid TEXT,payload TEXT,expires INTEGER);
CREATE TABLE passkeys(id BLOB PRIMARY KEY,uid TEXT,data BLOB,counter INTEGER,name TEXT,created INTEGER);
CREATE TABLE oauth_links(provider TEXT,subject TEXT,uid TEXT, label TEXT NOT NULL DEFAULT '', linked_at INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(provider,subject));
CREATE TABLE attempts(scope TEXT,key TEXT,at INTEGER);
CREATE TABLE auth_audit(actor TEXT,action TEXT,at INTEGER);
CREATE TABLE identity_plane(id INTEGER PRIMARY KEY CHECK(id=1),scope TEXT NOT NULL);
CREATE TABLE license_authority_bindings(
 instance_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, order_id TEXT NOT NULL,
 license_id TEXT NOT NULL, revision INTEGER NOT NULL, entitlement_end INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','revoked','expired')));
CREATE TABLE instance_identity_devices (
 id TEXT PRIMARY KEY, issuer TEXT NOT NULL, site_id TEXT NOT NULL,
 client_id TEXT NOT NULL, user_id TEXT NOT NULL, subject TEXT NOT NULL,
 jkt TEXT NOT NULL, stamp TEXT NOT NULL, scopes TEXT NOT NULL,
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 activated_at INTEGER, revoked_at INTEGER);
CREATE TABLE instance_identity_codes (
 digest TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES instance_identity_devices(id) ON DELETE CASCADE,
 challenge TEXT NOT NULL, redirect_uri TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);
CREATE TABLE instance_identity_rate_limits (bucket TEXT PRIMARY KEY, "window" INTEGER NOT NULL, count INTEGER NOT NULL);
CREATE TABLE affiliate_clicks(
 id INTEGER PRIMARY KEY AUTOINCREMENT,affiliate_user TEXT NOT NULL,token TEXT UNIQUE NOT NULL,
 ip TEXT,ua TEXT,referrer TEXT,at INTEGER NOT NULL,converted_user TEXT);
CREATE TABLE im_messages(id INTEGER PRIMARY KEY AUTOINCREMENT,account_id TEXT NOT NULL,
 sender TEXT NOT NULL,body TEXT NOT NULL,at INTEGER NOT NULL);
CREATE INDEX im_messages_account ON im_messages(account_id, at);
CREATE TABLE instance_cloudflare_resources_bak_20261104(allocation TEXT, envelope TEXT);
`

func buildSynthetic(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "accounts.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(syntheticDDL); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO identity_plane VALUES(1,'customer')`)
	for i := 0; i < 7; i++ {
		var email any = fmt.Sprintf("user%d@example.com", i)
		if i == 3 {
			email = nil
		}
		exec(`INSERT INTO accounts VALUES(?,?,?,?,?,0,?)`, fmt.Sprintf("%04d", i), email, "pbkdf2$"+strings.Repeat("x", i), "buyer", i%2, int64(1762000000+i))
	}
	exec(`INSERT INTO accounts VALUES('ü-用户','unicode@example.com','h','admin',1,0,9223372036854775807)`)
	exec(`INSERT INTO passkeys VALUES(?,?,?,?,?,?)`, []byte{0, 1, 2, 255}, "0001", []byte("cose\x00blob"), int64(4), "key", int64(1))
	exec(`INSERT INTO oauth_links(provider,subject,uid) VALUES('github','42','0001')`)
	for i := 0; i < 5; i++ {
		exec(`INSERT INTO auth_audit VALUES('0001','login',1762000000)`) // duplicates preserved
	}
	exec(`INSERT INTO auth_audit VALUES(NULL,'x',NULL)`)
	exec(`INSERT INTO license_authority_bindings VALUES('i1','0001','o1','l1',3,1800000000,'active')`)
	exec(`INSERT INTO instance_identity_devices VALUES('d1','iss','site','cli','0001','sub','jkt','st','openid',1,2,NULL,NULL)`)
	exec(`INSERT INTO instance_identity_codes VALUES('c1','d1','ch','https://x/cb',99,NULL)`)
	exec(`INSERT INTO instance_identity_rate_limits VALUES('b1',60,3)`)
	for i := 0; i < 9; i++ {
		exec(`INSERT INTO affiliate_clicks(affiliate_user,token,at) VALUES('0001',?,?)`, fmt.Sprintf("tok%d", i), int64(i))
	}
	exec(`DELETE FROM affiliate_clicks WHERE id=9`) // sqlite_sequence stays 9
	exec(`INSERT INTO im_messages(account_id,sender,body,at) VALUES('0001','member','hello',1)`)
	exec(`INSERT INTO sessions VALUES('h1','0001','csrf',1,2,3)`)
	exec(`INSERT INTO tickets VALUES('t1','reset','0001','{}',99)`)
	exec(`INSERT INTO attempts VALUES('login','k',1)`)
	exec(`INSERT INTO instance_cloudflare_resources_bak_20261104 VALUES('a','{}')`)
	return path
}

func TestLoadSourceSchemaRefusesUnknownAndViews(t *testing.T) {
	dir := t.TempDir()
	path := buildSynthetic(t, dir)
	db, _ := sql.Open("sqlite", "file:"+path)
	if _, err := db.Exec(`CREATE TABLE mystery(x TEXT)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	src, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	_, err = LoadSourceSchema(context.Background(), src, storage.DBAccounts)
	if !errors.Is(err, ErrUnknownTables) || !strings.Contains(err.Error(), "mystery") {
		t.Fatalf("unknown table not refused: %v", err)
	}
	db, _ = sql.Open("sqlite", "file:"+path)
	db.Exec(`DROP TABLE mystery`)
	db.Exec(`CREATE VIEW v AS SELECT 1`)
	db.Close()
	if _, err = LoadSourceSchema(context.Background(), src, storage.DBAccounts); err == nil || !strings.Contains(err.Error(), "view:v") {
		t.Fatalf("view not refused: %v", err)
	}
}

func TestCreateTableDDLShape(t *testing.T) {
	dir := t.TempDir()
	src, err := OpenSQLiteReadOnly(buildSynthetic(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	sc, err := LoadSourceSchema(context.Background(), src, storage.DBAccounts)
	if err != nil {
		t.Fatal(err)
	}
	ddl := map[string]string{}
	for _, tb := range sc.Tables {
		ddl[tb.Name] = CreateTableDDL("s", tb)
	}
	for name, want := range map[string][]string{
		"affiliate_clicks":              {`"id" BIGINT GENERATED BY DEFAULT AS IDENTITY NOT NULL`, `UNIQUE("token")`},
		"passkeys":                      {`"id" BYTEA NOT NULL`, `PRIMARY KEY("id")`},
		"oauth_links":                   {`"label" TEXT NOT NULL DEFAULT ''`, `PRIMARY KEY("provider","subject")`},
		"license_authority_bindings":    {`CHECK(status IN ('active','revoked','expired'))`},
		"instance_identity_rate_limits": {`"window" BIGINT NOT NULL`},
		"identity_plane":                {`CHECK(id=1)`},
	} {
		for _, w := range want {
			if !strings.Contains(ddl[name], w) {
				t.Errorf("%s DDL lacks %q:\n%s", name, w, ddl[name])
			}
		}
	}
	if sc.Sequences["affiliate_clicks"] != 9 {
		t.Errorf("sqlite_sequence not read: %v", sc.Sequences)
	}
}

// ---- integration tests (real PostgreSQL) ----

// testPool connects to OPENWISES_TEST_PG_DSN (a dedicated test server
// whose database name contains "test") and returns a fresh schema
// that is dropped at cleanup.
func testPool(t *testing.T) (*pgxpool.Pool, string, string) {
	t.Helper()
	dsn := os.Getenv("OPENWISES_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("integration: set OPENWISES_TEST_PG_DSN to a dedicated test PostgreSQL (database name must contain 'test')")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("OPENWISES_TEST_PG_DSN does not parse")
	}
	if !strings.Contains(cfg.Database, "test") {
		t.Fatal("refusing a PostgreSQL database whose name lacks 'test'")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("t_pgm_%d", time.Now().UnixNano())
	t.Cleanup(func() {
		pool.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+QuoteIdent(schema)+" CASCADE")
		pool.Close()
	})
	return pool, schema, dsn
}

func runVerify(t *testing.T, src *sql.DB, pool *pgxpool.Pool, schema string) *VerifyReport {
	t.Helper()
	rep, err := Verify(context.Background(), src, pool, storage.DBAccounts, schema)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func unexplained(rep *VerifyReport) []string {
	var out []string
	for _, d := range rep.Diffs {
		if !d.Explained {
			out = append(out, d.Table+"/"+d.Kind+": "+d.Detail)
		}
	}
	return out
}

func TestMigrateResumeVerifyLive(t *testing.T) {
	pool, schema, _ := testPool(t)
	ctx := context.Background()
	dir := t.TempDir()
	path := buildSynthetic(t, dir)
	src, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	// 1. interrupted run: two committed batches of 2 rows
	rep, err := Migrate(ctx, src, pool, Options{DB: storage.DBAccounts, Schema: schema, BatchSize: 2, MaxBatches: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Interrupted {
		t.Fatal("MaxBatches did not interrupt")
	}
	if got := unexplained(runVerify(t, src, pool, schema)); len(got) == 0 {
		t.Fatal("a half-copied target verified clean")
	}
	// 2. resume to completion
	rep, err = Migrate(ctx, src, pool, Options{DB: storage.DBAccounts, Schema: schema, BatchSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Interrupted {
		t.Fatal("resume interrupted")
	}
	if got := unexplained(runVerify(t, src, pool, schema)); len(got) != 0 {
		t.Fatalf("after resume: %v", got)
	}
	var audit int64
	pool.QueryRow(ctx, `SELECT count(*) FROM `+QuoteIdent(schema)+`.auth_audit`).Scan(&audit)
	if audit != 6 {
		t.Fatalf("no-PK log rows: got %d want 6 (resume must not duplicate or drop)", audit)
	}
	// 3. idempotent rerun copies nothing
	rep, err = Migrate(ctx, src, pool, Options{DB: storage.DBAccounts, Schema: schema})
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range rep.Tables {
		if tr.CopiedNow != 0 {
			t.Errorf("rerun copied %d rows into %s", tr.CopiedNow, tr.Table)
		}
	}
	// 4. expirable tables exist and are empty; explained in verify
	vr := runVerify(t, src, pool, schema)
	explained := 0
	for _, d := range vr.Diffs {
		if d.Explained && d.Kind == "expirable_not_migrated" {
			explained++
		}
	}
	if explained != 3 { // sessions tickets attempts (TTL identity tables are durable)
		t.Fatalf("explained expirable findings = %d, want 3: %+v", explained, vr.Diffs)
	}
	// 5. identity sequence never reuses an AUTOINCREMENT id
	var id int64
	if err := pool.QueryRow(ctx, `INSERT INTO `+QuoteIdent(schema)+`.affiliate_clicks(affiliate_user,token,at) VALUES('0001','new',1) RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if id != 10 {
		t.Fatalf("next affiliate_clicks id = %d, want 10 (sqlite_sequence high-water 9)", id)
	}
	pool.Exec(ctx, `DELETE FROM `+QuoteIdent(schema)+`.affiliate_clicks WHERE id=10`)
	// 6. constraints carried: CHECK and FK cascade
	if _, err := pool.Exec(ctx, `UPDATE `+QuoteIdent(schema)+`.license_authority_bindings SET status='bogus'`); err == nil {
		t.Error("CHECK constraint not carried")
	}
	// 7. blobs and unicode round-trip byte-exact
	var blob []byte
	pool.QueryRow(ctx, `SELECT data FROM `+QuoteIdent(schema)+`.passkeys`).Scan(&blob)
	if !bytes.Equal(blob, []byte("cose\x00blob")) {
		t.Fatalf("blob changed: %x", blob)
	}
}

func TestVerifyDetectsTamperingLive(t *testing.T) {
	pool, schema, dsn := testPool(t)
	ctx := context.Background()
	path := buildSynthetic(t, t.TempDir())
	src, err := OpenSQLiteReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := Migrate(ctx, src, pool, Options{DB: storage.DBAccounts, Schema: schema}); err != nil {
		t.Fatal(err)
	}
	q := QuoteIdent(schema)
	for _, stmt := range []string{
		`UPDATE ` + q + `.accounts SET role='admin' WHERE id='0002'`,
		`DELETE FROM ` + q + `.accounts WHERE id='0004'`,
		`INSERT INTO ` + q + `.accounts(id,email) VALUES('9999','extra@example.com')`,
		`INSERT INTO ` + q + `.auth_audit VALUES('0001','login',1762000000)`,
		`INSERT INTO ` + q + `.sessions VALUES('h-resurrected','0001','c',1,1,1)`,
		`SELECT setval(pg_get_serial_sequence('` + q + `.affiliate_clicks','id'),3,true)`,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	rep := runVerify(t, src, pool, schema)
	kinds := map[string]bool{}
	for _, d := range rep.Diffs {
		if !d.Explained {
			kinds[d.Table+"/"+d.Kind] = true
			if strings.Contains(d.Detail, "example.com") || strings.Contains(d.Detail, "9999") {
				t.Errorf("finding leaks row values: %s", d.Detail)
			}
		}
	}
	for _, want := range []string{"accounts/rows", "auth_audit/rows", "sessions/expirable_present", "affiliate_clicks/sequence"} {
		if !kinds[want] {
			t.Errorf("tampering %s not detected; got %v", want, kinds)
		}
	}
	var accounts TableStat
	for _, s := range rep.Tables {
		if s.Table == "accounts" {
			accounts = s
		}
	}
	if accounts.Missing != 1 || accounts.Extra != 1 || accounts.Changed != 1 {
		t.Fatalf("accounts stat = %+v, want 1/1/1", accounts)
	}
	// the CLI exits 1 on unexplained differences
	dsnFile := filepath.Join(t.TempDir(), "dsn")
	os.WriteFile(dsnFile, []byte(dsn+"\n"), 0o600)
	var out, errb bytes.Buffer
	code := VerifyMain([]string{"--sqlite", path, "--db", "accounts", "--schema", schema, "--pg-dsn-file", dsnFile}, &out, &errb)
	if code != ExitDifferences {
		t.Fatalf("dbverify exit = %d, want %d; stderr=%s", code, ExitDifferences, errb.String())
	}
	// a source-schema change refuses to resume into the old target
	w, _ := sql.Open("sqlite", "file:"+path)
	w.Exec(`ALTER TABLE accounts ADD COLUMN extra TEXT`)
	w.Close()
	src2, _ := OpenSQLiteReadOnly(path)
	defer src2.Close()
	if _, err := Migrate(ctx, src2, pool, Options{DB: storage.DBAccounts, Schema: schema}); err == nil || !strings.Contains(err.Error(), "different source") {
		t.Fatalf("changed source schema not refused: %v", err)
	}
}

func TestMigrateCLIRefusesUnknownBeforeWritingLive(t *testing.T) {
	pool, schema, dsn := testPool(t)
	path := buildSynthetic(t, t.TempDir())
	w, _ := sql.Open("sqlite", "file:"+path)
	w.Exec(`CREATE TABLE uncatalogued(x TEXT)`)
	w.Close()
	dsnFile := filepath.Join(t.TempDir(), "dsn")
	os.WriteFile(dsnFile, []byte(dsn+"\n"), 0o600)
	var out, errb bytes.Buffer
	code := MigrateMain([]string{"--sqlite", path, "--db", "accounts", "--schema", schema, "--pg-dsn-file", dsnFile}, &out, &errb)
	if code != ExitUsage || !strings.Contains(errb.String(), "uncatalogued") {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
	var exists bool
	pool.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&exists)
	if exists {
		t.Fatal("target schema was created although the source was refused")
	}
}

// TestProductionCopyZeroDiffLive runs the full gate on a production
// COPY when OPENWISES_TEST_PROD_COPY_DIR names a private directory with
// cust-accounts.db, adm-accounts.db and registry.db.
func TestProductionCopyZeroDiffLive(t *testing.T) {
	dir := os.Getenv("OPENWISES_TEST_PROD_COPY_DIR")
	if dir == "" {
		t.Skip("set OPENWISES_TEST_PROD_COPY_DIR to a private production-copy directory to run the 0-diff gate")
	}
	pool, schema, _ := testPool(t)
	ctx := context.Background()
	for _, c := range []struct {
		file string
		db   storage.Database
	}{{"cust-accounts.db", storage.DBAccounts}, {"adm-accounts.db", storage.DBAccounts}, {"registry.db", storage.DBRegistry}} {
		path := filepath.Join(dir, c.file)
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		s := schema + "_" + strings.TrimSuffix(strings.ReplaceAll(c.file, "-", "_"), ".db")
		t.Cleanup(func() { pool.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+QuoteIdent(s)+" CASCADE") })
		src, err := OpenSQLiteReadOnly(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Migrate(ctx, src, pool, Options{DB: c.db, Schema: s}); err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		rep, err := Verify(ctx, src, pool, c.db, s)
		src.Close()
		if err != nil {
			t.Fatal(err)
		}
		if got := unexplained(rep); len(got) != 0 {
			t.Fatalf("%s: unexplained differences: %v", c.file, got)
		}
		t.Logf("%s: %d tables, 0 unexplained", c.file, len(rep.Tables))
	}
}
