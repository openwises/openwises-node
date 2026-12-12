package pgcompat

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func openTestDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("OPENWISES_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("integration: set OPENWISES_TEST_PG_DSN to a dedicated test PostgreSQL")
	}
	schema := fmt.Sprintf("t_compat_%d", time.Now().UnixNano())
	db, err := Open(context.Background(), dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Exec("SELECT 1")
		raw, _ := Open(context.Background(), dsn, schema)
		if raw != nil {
			c, _ := raw.Conn(context.Background())
			c.Raw(func(dc any) error {
				return dc.(*conn).rawExec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
			})
			c.Close()
			raw.Close()
		}
		db.Close()
	})
	return db, schema
}

func TestSplitAndTranslate(t *testing.T) {
	got := splitStatements("CREATE TABLE a(x TEXT DEFAULT ';');\n-- c;\nINSERT INTO a VALUES('it''s;');")
	if len(got) != 2 || !strings.Contains(got[1], "'it''s;'") {
		t.Fatalf("split: %q", got)
	}
	cn := &conn{}
	q, err := cn.translate(`SELECT a FROM main.t WHERE x=? AND y LIKE '?' AND CAST(z AS INTEGER)==? AND IFNULL(w,0)=?`)
	if err != nil {
		t.Fatal(err)
	}
	want := `SELECT a FROM t WHERE x=$1 AND y ILIKE '?' AND CAST(z AS BIGINT)=$2 AND COALESCE(w,0)=$3`
	if q != want {
		t.Fatalf("translate:\n got %s\nwant %s", q, want)
	}
	if got := rewriteIs(`SELECT 1 FROM t WHERE state IS NOT 'draft' AND x IS ? AND y IS NOT NULL AND z IS 'IS NOT'`); got != `SELECT 1 FROM t WHERE state IS DISTINCT FROM 'draft' AND x IS NOT DISTINCT FROM ? AND y IS NOT NULL AND z IS NOT DISTINCT FROM 'IS NOT'` {
		t.Fatalf("IS rewrite: %s", got)
	}
	if got := rewriteTotal("SELECT total(amount*(1)) FROM x"); got != "SELECT COALESCE(SUM(amount*(1)),0)::float8 FROM x" {
		t.Fatalf("total: %s", got)
	}
}

func TestCompatLive(t *testing.T) {
	db, _ := openTestDB(t)
	ctx := context.Background()
	mustExec := func(q string, args ...any) sql.Result {
		t.Helper()
		r, err := db.Exec(q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return r
	}
	mustExec(`CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY,email TEXT UNIQUE,verified INTEGER DEFAULT 0,created INTEGER);
CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY AUTOINCREMENT,body TEXT NOT NULL,at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS kv(name TEXT PRIMARY KEY,value TEXT);`)
	mustExec(`CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY)`) // no-op
	// in-place upgrade through the PRAGMA guard path
	rows, err := db.Query(`PRAGMA table_info(accounts)`)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for rows.Next() {
		n++
	}
	rows.Close()
	if n != 4 {
		t.Fatalf("table_info columns = %d", n)
	}
	mustExec(`ALTER TABLE accounts ADD COLUMN label TEXT NOT NULL DEFAULT ''`)
	var cnt int
	if err := db.QueryRow(`SELECT count(*) FROM main.sqlite_master WHERE type='table' AND name=?`, "accounts").Scan(&cnt); err != nil || cnt != 1 {
		t.Fatalf("sqlite_master via shadow: %d %v", cnt, err)
	}
	mustExec(`INSERT INTO accounts VALUES(?,?,?,?,?)`, "u1", "a@x", 1, int64(1762000000), "")
	r := mustExec(`INSERT INTO msgs(body,at) VALUES(?,?)`, "hi", 5)
	if id, _ := r.LastInsertId(); id != 1 {
		t.Fatalf("LastInsertId = %d", id)
	}
	r = mustExec(`INSERT INTO msgs(body,at) VALUES(?,?)`, "again", 6)
	if id, _ := r.LastInsertId(); id != 2 {
		t.Fatalf("LastInsertId = %d", id)
	}
	var body string
	if err := db.QueryRow(`SELECT body FROM msgs WHERE rowid=?`, 2).Scan(&body); err != nil || body != "again" {
		t.Fatalf("rowid: %q %v", body, err)
	}
	mustExec(`INSERT OR REPLACE INTO kv VALUES('a','1')`)
	mustExec(`INSERT OR REPLACE INTO kv VALUES('a','2')`)
	mustExec(`INSERT OR IGNORE INTO kv VALUES('a','3')`)
	var v string
	db.QueryRow(`SELECT value FROM kv WHERE name='a'`).Scan(&v)
	if v != "2" {
		t.Fatalf("replace/ignore: %q", v)
	}
	var b, sum int64
	if err := db.QueryRow(`SELECT verified=1, (SELECT SUM(at) FROM msgs) FROM accounts WHERE id=?`, "u1").Scan(&b, &sum); err != nil || b != 1 || sum != 11 {
		t.Fatalf("bool/numeric conversion: %d %d %v", b, sum, err)
	}
	var tot float64
	if err := db.QueryRow(`SELECT total(at) FROM msgs WHERE at>100`).Scan(&tot); err != nil || tot != 0 {
		t.Fatalf("total: %v %v", tot, err)
	}
	// explicit BEGIN IMMEDIATE on a dedicated conn, rolled back
	c, _ := db.Conn(ctx)
	c.ExecContext(ctx, "BEGIN IMMEDIATE")
	c.ExecContext(ctx, "DELETE FROM msgs")
	c.ExecContext(ctx, "ROLLBACK")
	c.Close()
	db.QueryRow(`SELECT count(*) FROM msgs`).Scan(&cnt)
	if cnt != 2 {
		t.Fatalf("rollback lost rows: %d", cnt)
	}
	// database_list identity is stable across handles of one schema
	var seq int
	var name, file string
	if err := db.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &file); err != nil || !strings.HasPrefix(file, "postgres:") {
		t.Fatalf("database_list: %v %q", err, file)
	}
	// a commit-time fault: AFTER trigger inserting a deferred-FK orphan
	if _, err := db.Exec(`CREATE TABLE fp(id INTEGER PRIMARY KEY); CREATE TABLE fc(pid INTEGER REFERENCES fp(id) DEFERRABLE INITIALLY DEFERRED);
CREATE TRIGGER cf AFTER INSERT ON kv WHEN NEW.name='late' BEGIN INSERT INTO fc VALUES(999); END`); err != nil {
		t.Fatal(err)
	}
	cc, _ := db.Conn(ctx)
	cc.ExecContext(ctx, "BEGIN IMMEDIATE")
	if _, err := cc.ExecContext(ctx, `INSERT INTO kv VALUES('late','x')`); err != nil {
		t.Fatalf("deferred FK failed before COMMIT: %v", err)
	}
	if _, err := cc.ExecContext(ctx, "COMMIT"); err == nil {
		t.Fatal("deferred FK violation committed")
	}
	cc.Close()
}

// Writers serialize like SQLite: concurrent read-modify-write under
// BEGIN IMMEDIATE never loses an update.
func TestCompatWriterSerializationLive(t *testing.T) {
	db, _ := openTestDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`CREATE TABLE ctr(id INTEGER PRIMARY KEY, n INTEGER NOT NULL); INSERT INTO ctr VALUES(1,0)`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				c, err := db.Conn(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				c.ExecContext(ctx, "BEGIN IMMEDIATE")
				var n int
				c.QueryRowContext(ctx, "SELECT n FROM ctr WHERE id=1").Scan(&n)
				c.ExecContext(ctx, "UPDATE ctr SET n=? WHERE id=1", n+1)
				if _, err := c.ExecContext(ctx, "COMMIT"); err != nil {
					t.Error(err)
				}
				c.Close()
			}
		}()
	}
	wg.Wait()
	var n int
	db.QueryRow("SELECT n FROM ctr WHERE id=1").Scan(&n)
	if n != 160 {
		t.Fatalf("lost updates: %d of 160", n)
	}
}

func TestCompatRowidWithoutIntegerKeyLive(t *testing.T) {
	db, _ := openTestDB(t)
	if _, err := db.Exec(`CREATE TABLE auth_audit(actor TEXT,action TEXT,at INTEGER)`); err != nil {
		t.Fatal(err)
	}
	db.Exec(`INSERT INTO auth_audit VALUES('a','x',1)`)
	r, err := db.Exec(`INSERT INTO auth_audit VALUES(?,?,?)`, "b", "y", 2)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := r.LastInsertId()
	var actor string
	if err := db.QueryRow(`SELECT actor FROM main.auth_audit WHERE rowid=?`, id).Scan(&actor); err != nil || actor != "b" {
		t.Fatalf("rowid read-back: %q %v", actor, err)
	}
}

func TestCompatFaultTriggerRenameAndTempLive(t *testing.T) {
	db, schema := openTestDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`CREATE TABLE kv(name TEXT PRIMARY KEY, value TEXT, n INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER f BEFORE INSERT ON kv WHEN NEW.name='bad' BEGIN SELECT RAISE(ABORT,'fault'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO kv(name) VALUES('ok')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO kv(name) VALUES('bad')`); err == nil || !strings.Contains(err.Error(), "fault") {
		t.Fatalf("fault trigger: %v", err)
	}
	var n int
	db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='trigger'`).Scan(&n)
	if n != 1 {
		t.Fatalf("shadow trigger count %d", n)
	}
	if _, err := db.Exec(`DROP TRIGGER f`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO kv(name) VALUES('bad')`); err != nil {
		t.Fatalf("dropped trigger still fires: %v", err)
	}
	if _, err := db.Exec(`ALTER TABLE kv RENAME COLUMN value TO v2`); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('kv') WHERE name='v2'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rename not in shadow: %d %v", n, err)
	}
	if _, err := db.Exec(`SELECT v2 FROM kv`); err != nil {
		t.Fatalf("rename not in PG: %v", err)
	}
	// a temporary table can never shadow the schema table
	c, _ := db.Conn(ctx)
	defer c.Close()
	c.Raw(func(dc any) error {
		return dc.(*conn).rawExec(ctx, "CREATE TEMP TABLE kv(name TEXT)")
	})
	if err := c.QueryRowContext(ctx, `SELECT count(*) FROM main.kv`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("temp table shadowed %s.kv: n=%d err=%v", schema, n, err)
	}
	// deferred BEGIN pins a read snapshot like SQLite
	r, _ := db.Conn(ctx)
	defer r.Close()
	r.ExecContext(ctx, "BEGIN")
	r.QueryRowContext(ctx, "SELECT count(*) FROM kv").Scan(&n)
	db.Exec(`INSERT INTO kv(name) VALUES('later')`)
	var m int
	r.QueryRowContext(ctx, "SELECT count(*) FROM kv").Scan(&m)
	r.ExecContext(ctx, "COMMIT")
	if m != n {
		t.Fatalf("read transaction saw a later commit: %d then %d", n, m)
	}
}

// A deferred transaction that read before another writer committed
// cannot write on that stale read (SQLite: SQLITE_BUSY_SNAPSHOT).
func TestCompatStaleSnapshotUpgradeFailsLive(t *testing.T) {
	db, _ := openTestDB(t)
	ctx := context.Background()
	db.Exec(`CREATE TABLE ctr(id INTEGER PRIMARY KEY, n INTEGER NOT NULL); INSERT INTO ctr VALUES(1,0)`)
	c, _ := db.Conn(ctx)
	defer c.Close()
	c.ExecContext(ctx, "BEGIN")
	var n int
	c.QueryRowContext(ctx, "SELECT n FROM ctr WHERE id=1").Scan(&n)
	if _, err := db.Exec(`UPDATE ctr SET n=5 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecContext(ctx, "UPDATE ctr SET n=? WHERE id=1", n+1); err == nil {
		t.Fatal("write on a stale snapshot accepted")
	}
	c.ExecContext(ctx, "ROLLBACK")
	db.QueryRow(`SELECT n FROM ctr WHERE id=1`).Scan(&n)
	if n != 5 {
		t.Fatalf("lost update: %d", n)
	}
}

// BEGIN on a pooled *sql.DB stays open across Exec calls (as on SQLite).
func TestCompatPooledTransactionSpansExecsLive(t *testing.T) {
	db, _ := openTestDB(t)
	db.SetMaxOpenConns(1)
	db.Exec(`CREATE TABLE kv(name TEXT PRIMARY KEY, n INTEGER)`)
	db.Exec(`INSERT INTO kv VALUES('a',0)`)
	if _, err := db.Exec("BEGIN IMMEDIATE; UPDATE kv SET n=1 WHERE name='a'"); err != nil {
		t.Fatal(err)
	}
	other := sql.OpenDB(mustConnector(t, db))
	defer other.Close()
	var n int
	other.QueryRow(`SELECT n FROM kv WHERE name='a'`).Scan(&n)
	if n != 0 {
		t.Fatalf("uncommitted write visible: %d", n)
	}
	if _, err := db.Exec("COMMIT"); err != nil {
		t.Fatal(err)
	}
	other.QueryRow(`SELECT n FROM kv WHERE name='a'`).Scan(&n)
	if n != 1 {
		t.Fatalf("committed write lost: %d", n)
	}
}

func mustConnector(t *testing.T, db *sql.DB) *Connector {
	t.Helper()
	c, ok := db.Driver().(drv)
	_ = c
	if !ok {
		t.Fatal("not a pgcompat handle")
	}
	cn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out *Connector
	cn.Raw(func(dc any) error { out = dc.(*conn).c; return nil })
	cn.Close()
	return out
}
