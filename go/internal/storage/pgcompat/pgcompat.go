// Package pgcompat runs the central accounts.db repositories, written
// in the SQLite dialect, on PostgreSQL. It is a database/sql driver
// that wraps pgx and translates at one place instead of forking ~600
// call sites across 13 packages:
//
//   - Transactions: SQLite has one writer per database. BEGIN IMMEDIATE
//     becomes BEGIN (READ COMMITTED) + a transaction-scoped advisory
//     lock per schema; a deferred BEGIN takes the same lock at its first
//     write; an autocommit write runs as BEGIN; lock; stmt; COMMIT. All
//     writers are therefore serialized exactly like on SQLite, and each
//     statement after the lock reads the latest committed state.
//   - Schema: every DDL statement is applied twice — to PostgreSQL
//     (derived from the SQLite text with the same mapping cmd/migrate-pg
//     uses: INTEGER->BIGINT, BLOB->BYTEA, rowid alias->IDENTITY, CHECK,
//     UNIQUE, FK) and to an in-memory SQLite "shadow" — and recorded in
//     the explicit migration log table _ow_schema. The repositories'
//     fail-closed schema guards (sqlite_master, PRAGMA table_xinfo /
//     index_list / index_info / foreign_key_list) are answered by the
//     shadow, i.e. by the recorded schema the PG tables were built from.
//   - DML: ? -> $n, main. qualifiers dropped, INSERT OR IGNORE/REPLACE
//     -> ON CONFLICT, rowid -> the table's INTEGER PRIMARY KEY, CAST AS
//     INTEGER -> BIGINT, total() -> COALESCE(SUM()), and LastInsertId
//     through RETURNING. PostgreSQL bool/numeric results are returned as
//     int64/float64 so scans behave as on SQLite.
//
// Anything outside that set fails loudly (PostgreSQL syntax error),
// never silently.
package pgcompat

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"openwises/platform/internal/storage"
	"openwises/platform/internal/storage/pgmigrate"
)

// SchemaLog is the explicit migration log (one row per DDL statement,
// SQLite text, in application order).
const SchemaLog = "_ow_schema"

// WriteStamp is a one-row table every writer transaction updates right
// after taking the writer lock. A deferred transaction that read first
// (REPEATABLE READ snapshot) and then writes fails with a serialization
// error when another writer committed since its snapshot — PostgreSQL's
// form of SQLite's SQLITE_BUSY_SNAPSHOT on lock upgrade, so no write is
// ever based on a stale read.
const WriteStamp = "_ow_wstamp"

// Open returns a database/sql handle on schema (created if missing).
// Handles opened for the same dsn+schema share one shadow schema.
func Open(ctx context.Context, dsn, schema string) (*sql.DB, error) {
	c, err := NewConnector(dsn, schema)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(c)
	if err := db.PingContext(ctx); err != nil { // dials, which bootstraps
		db.Close()
		return nil, err
	}
	return db, nil
}

// Connector is the driver.Connector; sql.OpenDB(c) gives additional
// handles over the same schema (cheap: they share the shadow).
type Connector struct {
	readOnly bool
	boot     sync.Once
	bootErr  error
	base     driver.Connector
	schema   string
	key      int64
	ident    string
	sh       *shadow
}

var (
	shadowsMu sync.Mutex
	shadows   = map[string]*shadow{}
)

// NewConnector builds a connector without dialing.
func NewConnector(dsn, schema string) (*Connector, error) { return newConnector(dsn, schema, false) }

// NewReadOnlyConnector is NewConnector whose sessions default to
// read-only transactions (default_transaction_read_only=on), the
// PostgreSQL form of opening an SQLite file with mode=ro.
func NewReadOnlyConnector(dsn, schema string) (*Connector, error) {
	return newConnector(dsn, schema, true)
}

func newConnector(dsn, schema string, readOnly bool) (*Connector, error) {
	if !storage.ValidIdentifier(schema) {
		return nil, fmt.Errorf("pgcompat: invalid schema %q", schema)
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("pgcompat: dsn does not parse")
	}
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = map[string]string{}
	}
	// pg_temp last: a temporary table can never shadow a schema table
	// (the role main.-qualified names play on SQLite, whose qualifier
	// this driver drops).
	cfg.RuntimeParams["search_path"] = schema + ",pg_temp"
	if readOnly {
		cfg.RuntimeParams["default_transaction_read_only"] = "on"
	}
	// SQLite waits busy_timeout for the writer lock and then fails;
	// the same bound applies to the advisory writer lock here.
	if _, ok := cfg.RuntimeParams["lock_timeout"]; !ok {
		cfg.RuntimeParams["lock_timeout"] = "10000"
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = 5 * time.Second
	}
	h := fnv.New64a()
	h.Write([]byte("openwises-writer:" + schema))
	ident := fmt.Sprintf("postgres:%s@%s:%d/%s/%s", cfg.User, cfg.Host, cfg.Port, cfg.Database, schema)
	shadowsMu.Lock()
	sh := shadows[ident]
	if sh == nil {
		sh = &shadow{version: -1}
		shadows[ident] = sh
	}
	shadowsMu.Unlock()
	return &Connector{readOnly: readOnly, base: stdlib.GetConnector(*cfg), schema: schema, key: int64(h.Sum64() >> 1), ident: ident, sh: sh}, nil
}

// Identity is the pseudo file path PRAGMA database_list reports: two
// handles are the same database iff their identities are equal.
func (c *Connector) Identity() string { return c.ident }

func (c *Connector) Driver() driver.Driver { return drv{} }

type drv struct{}

func (drv) Open(string) (driver.Conn, error) {
	return nil, errors.New("pgcompat: use pgcompat.Open")
}

func (c *Connector) Connect(ctx context.Context) (driver.Conn, error) {
	// Every writable connector bootstraps its schema objects once, so a
	// handle opened through NewConnector works like one from Open.
	if !c.readOnly {
		c.boot.Do(func() { c.bootErr = c.bootstrap(ctx) })
		if c.bootErr != nil {
			return nil, c.bootErr
		}
	}
	return c.connect(ctx)
}

func (c *Connector) connect(ctx context.Context) (driver.Conn, error) {
	raw, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &conn{raw: raw, c: c}, nil
}

func (c *Connector) bootstrap(ctx context.Context) error {
	dc, err := c.connect(ctx)
	if err != nil {
		return err
	}
	defer dc.Close()
	cn := dc.(*conn)
	// Already bootstrapped (the normal case): no lock at all, so opening
	// a handle never waits on a writer holding the writer lock.
	rows, err := cn.rawQuery(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_schema=$1 AND table_name IN ('"+SchemaLog+"','"+WriteStamp+"')", []driver.NamedValue{{Ordinal: 1, Value: c.schema}})
	if err != nil {
		return err
	}
	dest := make([]driver.Value, 1)
	err = rows.Next(dest)
	rows.Close()
	if err == nil {
		if n, _ := dest[0].(int64); n == 2 {
			return nil
		}
	}
	// First creation is serialized on a bootstrap key distinct from the
	// writer lock.
	if err := cn.rawExec(ctx, "SELECT pg_advisory_lock($1)", c.key^0x5bd1e995); err != nil {
		return err
	}
	defer cn.rawExec(context.Background(), "SELECT pg_advisory_unlock($1)", c.key^0x5bd1e995)
	for _, q := range append([]string{
		"CREATE SCHEMA IF NOT EXISTS " + pgmigrate.QuoteIdent(c.schema),
		"CREATE TABLE IF NOT EXISTS " + pgmigrate.QuoteIdent(c.schema) + "." + SchemaLog + " (id BIGSERIAL PRIMARY KEY, sql TEXT NOT NULL)",
		"CREATE TABLE IF NOT EXISTS " + pgmigrate.QuoteIdent(c.schema) + "." + WriteStamp + " (id INTEGER PRIMARY KEY, n BIGINT NOT NULL)",
		"INSERT INTO " + pgmigrate.QuoteIdent(c.schema) + "." + WriteStamp + " VALUES(1,0) ON CONFLICT DO NOTHING",
	}, pgmigrate.CompatFunctionsDDL(c.schema)...) {
		if err := cn.rawExec(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// ---- connection ----

type conn struct {
	raw       driver.Conn
	c         *Connector
	inTx      bool
	pending   bool // deferred BEGIN not yet sent (SQLite starts lazily)
	locked    bool
	ddlInTx   bool
	queryOnly bool
}

func (cn *conn) Prepare(query string) (driver.Stmt, error) {
	return &stmt{cn: cn, query: query}, nil
}

func (cn *conn) Close() error { return cn.raw.Close() }

func (cn *conn) Begin() (driver.Tx, error) {
	return cn.BeginTx(context.Background(), driver.TxOptions{})
}

// BeginTx serves database/sql's own transactions (db.BeginTx).
func (cn *conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if _, err := cn.ExecContext(ctx, "BEGIN", nil); err != nil {
		return nil, err
	}
	if opts.ReadOnly {
		if err := cn.rawExec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
			return nil, err
		}
	}
	return tx{cn: cn}, nil
}

type tx struct{ cn *conn }

func (t tx) Commit() error {
	_, err := t.cn.ExecContext(context.Background(), "COMMIT", nil)
	return err
}

func (t tx) Rollback() error {
	_, err := t.cn.ExecContext(context.Background(), "ROLLBACK", nil)
	return err
}

func (cn *conn) Ping(ctx context.Context) error {
	if p, ok := cn.raw.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (cn *conn) ResetSession(ctx context.Context) error {
	// Like a pooled SQLite connection, an open transaction survives
	// between uses of the same pooled connection (callers that BEGIN on
	// a *sql.DB rely on it); nothing is rolled back here.
	// pgx would discard a connection with an open transaction, so its
	// reset is skipped while one is open.
	if cn.inTx {
		return nil
	}
	if r, ok := cn.raw.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (cn *conn) IsValid() bool {
	if v, ok := cn.raw.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (cn *conn) rawExec(ctx context.Context, q string, args ...any) error {
	nv := make([]driver.NamedValue, len(args))
	for i, a := range args {
		nv[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	_, err := cn.raw.(driver.ExecerContext).ExecContext(ctx, q, nv)
	return err
}

func (cn *conn) rawQuery(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	return cn.raw.(driver.QueryerContext).QueryContext(ctx, q, args)
}

// startPending sends a deferred BEGIN before the first real statement.
func (cn *conn) startPending(ctx context.Context, write bool) error {
	if !cn.pending {
		return nil
	}
	cn.pending = false
	level := "REPEATABLE READ"
	if write {
		level = "READ COMMITTED"
	}
	if err := cn.rawExec(ctx, "BEGIN ISOLATION LEVEL "+level); err != nil {
		cn.inTx = false
		return err
	}
	if cn.queryOnly {
		if err := cn.rawExec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
			return err
		}
	}
	if write {
		return cn.lockWriter(ctx)
	}
	return nil
}

func (cn *conn) endTx() {
	cn.inTx, cn.pending, cn.locked = false, false, false
	if cn.ddlInTx {
		cn.c.sh.invalidate()
		cn.ddlInTx = false
	}
}

func (cn *conn) lockWriter(ctx context.Context) error {
	if cn.locked {
		return nil
	}
	if err := cn.rawExec(ctx, "SELECT pg_advisory_xact_lock($1)", cn.c.key); err != nil {
		return err
	}
	if err := cn.rawExec(ctx, "UPDATE "+pgmigrate.QuoteIdent(cn.c.schema)+"."+WriteStamp+" SET n=n+1 WHERE id=1"); err != nil {
		return fmt.Errorf("pgcompat: database is locked (snapshot changed before write): %w", err)
	}
	cn.locked = true
	return nil
}

// ---- statement routing ----

type kind int

const (
	kRead kind = iota
	kWrite
	kDDL
	kBegin
	kBeginImmediate
	kCommit
	kRollback
	kSavepoint
	kPragma
	kShadow
	kTrigger
)

var (
	reLead        = regexp.MustCompile(`^\s*([A-Za-z]+)(?:\s+([A-Za-z]+))?(?:\s+([A-Za-z]+))?`)
	reShadowQuery = regexp.MustCompile(`(?i)\bsqlite_(master|schema|temp_master)\b|\bpragma_[a-z_]+\s*\(`)
)

func classify(q string) kind {
	m := reLead.FindStringSubmatch(q)
	if m == nil {
		return kRead
	}
	w1, w2, w3 := strings.ToUpper(m[1]), strings.ToUpper(m[2]), strings.ToUpper(m[3])
	switch w1 {
	case "BEGIN":
		if w2 == "IMMEDIATE" || w2 == "EXCLUSIVE" {
			return kBeginImmediate
		}
		return kBegin
	case "COMMIT", "END":
		return kCommit
	case "ROLLBACK":
		if w2 == "TO" {
			return kSavepoint
		}
		return kRollback
	case "SAVEPOINT", "RELEASE":
		return kSavepoint
	case "PRAGMA":
		return kPragma
	case "CREATE":
		if w2 == "TRIGGER" || w3 == "TRIGGER" {
			return kTrigger
		}
		return kDDL
	case "ALTER", "DROP":
		if w2 == "TRIGGER" {
			return kTrigger
		}
		return kDDL
	case "INSERT", "UPDATE", "DELETE", "REPLACE":
		return kWrite
	}
	if reShadowQuery.MatchString(q) {
		return kShadow
	}
	return kRead
}

// compatError carries a PostgreSQL constraint violation with SQLite's
// wording in front ("UNIQUE constraint failed", ...), so callers and
// tests that read the message keep working; errors.As still reaches the
// *pgconn.PgError.
type compatError struct {
	prefix string
	pg     *pgconn.PgError
}

func (e *compatError) Error() string { return e.prefix + ": " + e.pg.Error() }
func (e *compatError) Unwrap() error { return e.pg }

func wrapErr(err error) error {
	var pg *pgconn.PgError
	if err == nil || !errors.As(err, &pg) {
		return err
	}
	prefix := map[string]string{"23505": "UNIQUE constraint failed", "23503": "FOREIGN KEY constraint failed",
		"23514": "CHECK constraint failed", "23502": "NOT NULL constraint failed",
		"55P03": "database is locked", "40001": "database is locked"}[pg.Code]
	if prefix == "" {
		return err
	}
	return &compatError{prefix: prefix, pg: pg}
}

// ExecContext executes one or more statements.
func (cn *conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	r, err := cn.execContext(ctx, query, args)
	return r, wrapErr(err)
}

// QueryContext runs a query.
func (cn *conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	r, err := cn.queryContext(ctx, query, args)
	return r, wrapErr(err)
}

func (cn *conn) execContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	stmts := splitStatements(query)
	if len(stmts) > 1 {
		// SQLite binds the arguments to the statements in order.
		var last driver.Result = result{}
		used := 0
		for _, s := range stmts {
			n := countPlaceholders(s)
			if used+n > len(args) {
				return nil, errors.New("pgcompat: too few arguments for multi-statement exec")
			}
			part := make([]driver.NamedValue, n)
			for i := range part {
				part[i] = driver.NamedValue{Ordinal: i + 1, Value: args[used+i].Value}
			}
			used += n
			r, err := cn.execOne(ctx, s, part)
			if err != nil {
				return nil, err
			}
			last = r
		}
		return last, nil
	}
	if len(stmts) == 0 {
		return result{}, nil
	}
	return cn.execOne(ctx, stmts[0], args)
}

func (cn *conn) execOne(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	switch classify(q) {
	case kBegin:
		// SQLite's deferred BEGIN takes no snapshot and no lock until
		// the first statement: a first read pins a snapshot
		// (REPEATABLE READ), a first write takes the writer lock and
		// reads the latest committed state (READ COMMITTED).
		cn.inTx, cn.pending, cn.locked = true, true, false
		return result{}, nil
	case kBeginImmediate:
		if err := cn.rawExec(ctx, "BEGIN ISOLATION LEVEL READ COMMITTED"); err != nil {
			return nil, err
		}
		cn.inTx, cn.locked = true, false
		if err := cn.lockWriter(ctx); err != nil {
			return nil, err
		}
		return result{}, nil
	case kCommit:
		if cn.pending {
			cn.endTx()
			return result{}, nil
		}
		err := cn.rawExec(ctx, "COMMIT")
		cn.endTx()
		return result{}, err
	case kRollback:
		if cn.pending {
			cn.endTx()
			return result{}, nil
		}
		err := cn.rawExec(ctx, "ROLLBACK")
		cn.endTx()
		return result{}, err
	case kSavepoint:
		if err := cn.startPending(ctx, false); err != nil {
			return nil, err
		}
		return result{}, cn.rawExec(ctx, q)
	case kPragma:
		_, err := cn.pragma(ctx, q, args, false)
		return result{}, err
	case kTrigger, kDDL:
		return result{}, cn.writeWrapped(ctx, func() error { return cn.ddl(ctx, q) })
	case kWrite:
		var res driver.Result
		err := cn.writeWrapped(ctx, func() error {
			var err error
			res, err = cn.dml(ctx, q, args)
			return err
		})
		return res, err
	case kShadow:
		return result{}, nil
	}
	if err := cn.startPending(ctx, false); err != nil {
		return nil, err
	}
	tq, err := cn.translate(q)
	if err != nil {
		return nil, err
	}
	r, err := cn.raw.(driver.ExecerContext).ExecContext(ctx, tq, args)
	if err != nil {
		return nil, err
	}
	n, _ := r.RowsAffected()
	return result{rows: n}, nil
}

// writeWrapped runs fn holding the writer lock: inside the caller's
// transaction, or in its own BEGIN/COMMIT when in autocommit.
func (cn *conn) writeWrapped(ctx context.Context, fn func() error) error {
	if cn.inTx {
		if err := cn.startPending(ctx, true); err != nil {
			return err
		}
		if err := cn.lockWriter(ctx); err != nil {
			return err
		}
		return fn()
	}
	if err := cn.rawExec(ctx, "BEGIN ISOLATION LEVEL READ COMMITTED"); err != nil {
		return err
	}
	cn.inTx = true
	if err := cn.lockWriter(ctx); err != nil {
		cn.rawExec(context.Background(), "ROLLBACK")
		cn.endTx()
		return err
	}
	if err := fn(); err != nil {
		cn.rawExec(context.Background(), "ROLLBACK")
		cn.endTx()
		return err
	}
	err := cn.rawExec(ctx, "COMMIT")
	cn.endTx()
	return err
}

func (cn *conn) queryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	stmts := splitStatements(query)
	if len(stmts) != 1 {
		return nil, errors.New("pgcompat: query must be exactly one statement")
	}
	q := stmts[0]
	switch classify(q) {
	case kPragma:
		return cn.pragma(ctx, q, args, true)
	case kShadow:
		return cn.c.sh.query(ctx, cn, q, args)
	case kWrite:
		var rows driver.Rows
		err := cn.writeWrapped(ctx, func() error {
			tq, err := cn.translateWrite(ctx, q, false)
			if err != nil {
				return err
			}
			r, err := cn.rawQuery(ctx, tq, args)
			if err != nil {
				return err
			}
			rows, err = materialize(r)
			return err
		})
		return rows, err
	case kRead:
		if err := cn.startPending(ctx, false); err != nil {
			return nil, err
		}
		tq, err := cn.translate(q)
		if err != nil {
			return nil, err
		}
		r, err := cn.rawQuery(ctx, tq, args)
		if err != nil {
			return nil, err
		}
		return &convRows{Rows: r}, nil
	}
	_, err := cn.execOne(ctx, q, args)
	if err != nil {
		return nil, err
	}
	return &memRows{}, nil
}

// ---- PRAGMA ----

var rePragma = regexp.MustCompile(`(?is)^\s*PRAGMA\s+(?:(main|temp)\.)?([a-z_]+)\s*(?:=\s*(.+?)|\((.*)\))?\s*;?\s*$`)

func (cn *conn) pragma(ctx context.Context, q string, args []driver.NamedValue, wantRows bool) (driver.Rows, error) {
	m := rePragma.FindStringSubmatch(q)
	if m == nil {
		return nil, fmt.Errorf("pgcompat: unsupported PRAGMA")
	}
	name, value, call := strings.ToLower(m[2]), strings.TrimSpace(m[3]), m[4] != ""
	one := func(col string, v any) driver.Rows { return &memRows{cols: []string{col}, data: [][]driver.Value{{v}}} }
	switch name {
	case "table_info", "table_xinfo", "index_list", "index_info", "index_xinfo", "foreign_key_list":
		if !call {
			return nil, fmt.Errorf("pgcompat: PRAGMA %s needs an argument", name)
		}
		return cn.c.sh.query(ctx, cn, q, args)
	case "busy_timeout", "journal_mode", "synchronous", "foreign_keys", "read_uncommitted", "cache_size", "temp_store":
		if value != "" && name == "busy_timeout" {
			// the writer-lock wait: SQLite 0 = fail at once, PG 0 = forever
			ms, err := strconv.Atoi(value)
			if err != nil || ms < 0 {
				return nil, fmt.Errorf("pgcompat: bad busy_timeout")
			}
			if ms == 0 {
				ms = 1
			}
			if err := cn.rawExec(ctx, fmt.Sprintf("SET lock_timeout = %d", ms)); err != nil {
				return nil, err
			}
			return &memRows{}, nil
		}
		if value != "" {
			return &memRows{}, nil // settings: PostgreSQL always enforces FKs and waits on locks
		}
		switch name {
		case "foreign_keys":
			return one("foreign_keys", int64(1)), nil
		case "read_uncommitted":
			return one("read_uncommitted", int64(0)), nil
		case "busy_timeout":
			return one("timeout", int64(5000)), nil
		case "journal_mode":
			return one("journal_mode", "delete"), nil
		}
		return &memRows{}, nil
	case "query_only":
		if value != "" {
			on := strings.EqualFold(value, "on") || value == "1" || strings.EqualFold(value, "true")
			setting := "off"
			if on {
				setting = "on"
			}
			if err := cn.rawExec(ctx, "SET default_transaction_read_only = "+setting); err != nil {
				return nil, err
			}
			cn.queryOnly = on
			return &memRows{}, nil
		}
		v := int64(0)
		if cn.queryOnly {
			v = 1
		}
		return one("query_only", v), nil
	case "database_list":
		return &memRows{cols: []string{"seq", "name", "file"}, data: [][]driver.Value{{int64(0), "main", cn.c.ident}}}, nil
	}
	return nil, fmt.Errorf("pgcompat: unsupported PRAGMA %s", name)
}

// ---- result / rows ----

type result struct{ id, rows int64 }

func (r result) LastInsertId() (int64, error) { return r.id, nil }
func (r result) RowsAffected() (int64, error) { return r.rows, nil }

type memRows struct {
	cols []string
	data [][]driver.Value
	i    int
}

func (m *memRows) Columns() []string { return m.cols }
func (m *memRows) Close() error      { return nil }
func (m *memRows) Next(dest []driver.Value) error {
	if m.i >= len(m.data) {
		return io.EOF
	}
	copy(dest, m.data[m.i])
	m.i++
	return nil
}

// convRows maps PostgreSQL-only result types onto SQLite's: bool ->
// int64 0/1, numeric -> int64 when integral else float64.
type convRows struct {
	driver.Rows
	types []string
}

func (r *convRows) Next(dest []driver.Value) error {
	if err := r.Rows.Next(dest); err != nil {
		return err
	}
	if r.types == nil {
		r.types = make([]string, len(dest))
		if t, ok := r.Rows.(driver.RowsColumnTypeDatabaseTypeName); ok {
			for i := range dest {
				r.types[i] = t.ColumnTypeDatabaseTypeName(i)
			}
		}
	}
	for i, v := range dest {
		dest[i] = convValue(v, r.types[i])
	}
	return nil
}

func convValue(v any, typ string) any {
	switch x := v.(type) {
	case bool:
		if x {
			return int64(1)
		}
		return int64(0)
	case string:
		if typ == "NUMERIC" {
			if n, err := strconv.ParseInt(x, 10, 64); err == nil {
				return n
			}
			if f, err := strconv.ParseFloat(x, 64); err == nil {
				return f
			}
		}
	}
	return v
}

func materialize(r driver.Rows) (driver.Rows, error) {
	defer r.Close()
	out := &memRows{cols: r.Columns()}
	cr := &convRows{Rows: r}
	for {
		dest := make([]driver.Value, len(out.cols))
		if err := cr.Next(dest); err != nil {
			if err == io.EOF {
				return out, nil
			}
			return nil, err
		}
		out.data = append(out.data, dest)
	}
}

type stmt struct {
	cn    *conn
	query string
}

func (s *stmt) Close() error  { return nil }
func (s *stmt) NumInput() int { return -1 }
func (s *stmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.cn.ExecContext(context.Background(), s.query, named(args))
}
func (s *stmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.cn.QueryContext(context.Background(), s.query, named(args))
}
func (s *stmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.cn.ExecContext(ctx, s.query, args)
}
func (s *stmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.cn.QueryContext(ctx, s.query, args)
}

func named(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, a := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	return out
}
