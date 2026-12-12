package pgmigrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"openwises/platform/internal/storage"
)

// Options configures one migration run.
type Options struct {
	DB        storage.Database
	Schema    string
	BatchSize int
	// MaxBatches stops after this many committed batches (0 = no
	// limit). Tests use it to simulate an interrupted run; the next
	// run resumes from the committed progress.
	MaxBatches int
	Log        io.Writer
}

// TableReport is the per-table result of a run.
type TableReport struct {
	Table       string
	Class       storage.Class
	SourceRows  int64
	CopiedNow   int64
	CopiedTotal int64
	Skipped     string
	SequenceSet bool
}

// Report is the outcome of Migrate.
type Report struct {
	Tables      []TableReport
	Interrupted bool
	Fingerprint string
}

// Progress bookkeeping lives beside the data in the target schema.
const (
	metaTable     = "_ow_migration_meta"
	progressTable = "_ow_migration_progress"
)

// ErrUnknownTables: the source holds tables the catalog does not list.
var ErrUnknownTables = errors.New("pgmigrate: source has tables missing from the storage catalog")

// SourceSchema is the introspected, catalog-checked source.
type SourceSchema struct {
	Tables      []*Table
	Specs       map[string]storage.TableSpec
	Sequences   map[string]int64 // sqlite_sequence
	Fingerprint string
}

// LoadSourceSchema introspects the source inside the caller's read
// snapshot and checks it against the catalog. It fails closed on views,
// triggers and uncatalogued tables.
func LoadSourceSchema(ctx context.Context, q querier, db storage.Database) (*SourceSchema, error) {
	names, others, err := SchemaObjects(ctx, q)
	if err != nil {
		return nil, err
	}
	if len(others) > 0 {
		return nil, fmt.Errorf("pgmigrate: source has non-table objects (views/triggers not supported): %s", strings.Join(others, ", "))
	}
	out := &SourceSchema{Specs: map[string]storage.TableSpec{}, Sequences: map[string]int64{}}
	var unknown []string
	for _, n := range names {
		spec, ok := storage.LookupTable(db, n)
		if !ok {
			unknown = append(unknown, n)
			continue
		}
		out.Specs[n] = spec
		if spec.Class == storage.ClassInternal {
			continue
		}
		t, err := Introspect(ctx, q, n)
		if err != nil {
			return nil, err
		}
		for _, c := range t.Columns {
			switch strings.ToLower(c.Name) {
			case "rowid", "oid", "_rowid_":
				if c.Name != t.Identity {
					return nil, fmt.Errorf("pgmigrate: table %s has a column shadowing rowid", n)
				}
			}
		}
		out.Tables = append(out.Tables, t)
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrUnknownTables, strings.Join(unknown, ", "))
	}
	if _, ok := out.Specs["sqlite_sequence"]; ok {
		rows, err := q.QueryContext(ctx, `SELECT name,seq FROM main.sqlite_sequence`)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var n string
			var s int64
			if err := rows.Scan(&n, &s); err != nil {
				rows.Close()
				return nil, err
			}
			out.Sequences[n] = s
		}
		rows.Close()
	}
	// fingerprint over the whole schema text (tables + indexes)
	rows, err := q.QueryContext(ctx, `SELECT type,name,COALESCE(sql,'') FROM main.sqlite_master ORDER BY type,name`)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	for rows.Next() {
		var a, b, c string
		if err := rows.Scan(&a, &b, &c); err != nil {
			rows.Close()
			return nil, err
		}
		fmt.Fprintf(h, "%s\x1f%s\x1f%s\x1e", a, b, c)
	}
	rows.Close()
	out.Fingerprint = hex.EncodeToString(h.Sum(nil))
	return out, nil
}

// Migrate copies every durable table of src into opts.Schema. It is
// idempotent (a rerun copies nothing new) and resumable (each batch
// commits together with its progress row, so an interrupted run
// continues after the last committed batch without duplicates).
// Expirable tables are created empty and never filled.
func Migrate(ctx context.Context, src *sql.DB, pool *pgxpool.Pool, opts Options) (*Report, error) {
	if !storage.ValidIdentifier(opts.Schema) {
		return nil, fmt.Errorf("pgmigrate: invalid schema name %q", opts.Schema)
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 500
	}
	logf := func(format string, args ...any) {
		if opts.Log != nil {
			fmt.Fprintf(opts.Log, format+"\n", args...)
		}
	}
	sc, err := src.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	// One read transaction = one consistent source snapshot.
	if _, err := sc.ExecContext(ctx, "BEGIN"); err != nil {
		return nil, err
	}
	defer sc.ExecContext(context.Background(), "ROLLBACK")
	schema, err := LoadSourceSchema(ctx, sc, opts.DB)
	if err != nil {
		return nil, err
	}
	report := &Report{Fingerprint: schema.Fingerprint}

	lock, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer lock.Release()
	// One migrator per target schema at a time.
	var got bool
	if err := lock.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtext('openwises-migrate:'||$1))`, opts.Schema).Scan(&got); err != nil {
		return nil, err
	}
	if !got {
		return nil, errors.New("pgmigrate: another migration holds this target schema")
	}
	defer lock.Exec(context.Background(), `SELECT pg_advisory_unlock(hashtext('openwises-migrate:'||$1))`, opts.Schema)

	qs := QuoteIdent(opts.Schema)
	for _, stmt := range []string{
		"CREATE SCHEMA IF NOT EXISTS " + qs,
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s.%s (k TEXT PRIMARY KEY, v TEXT NOT NULL)", qs, metaTable),
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s.%s (table_name TEXT PRIMARY KEY, class TEXT NOT NULL, last_rowid BIGINT NOT NULL DEFAULT 0, rows_copied BIGINT NOT NULL DEFAULT 0)", qs, progressTable),
		fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s.%s (id BIGSERIAL PRIMARY KEY, sql TEXT NOT NULL)", qs, SchemaLogTable),
	} {
		if _, err := lock.Exec(ctx, stmt); err != nil {
			return nil, err
		}
	}
	for _, stmt := range CompatFunctionsDDL(opts.Schema) {
		if _, err := lock.Exec(ctx, stmt); err != nil {
			return nil, err
		}
	}
	if err := checkMeta(ctx, lock.Conn(), qs, "source_db", string(opts.DB)); err != nil {
		return nil, err
	}
	if err := checkMeta(ctx, lock.Conn(), qs, "source_fingerprint", schema.Fingerprint); err != nil {
		return nil, err
	}

	// Tables (data constraints inline; FKs and indexes after the load).
	for _, t := range schema.Tables {
		if _, err := lock.Exec(ctx, CreateTableDDL(opts.Schema, t)); err != nil {
			return nil, fmt.Errorf("pgmigrate: create %s: %w", t.Name, err)
		}
		if err := checkTargetColumns(ctx, lock.Conn(), opts.Schema, t); err != nil {
			return nil, err
		}
	}

	// The schema log lets the services' SQLite-dialect driver
	// (storage/pgcompat) answer schema guards from the exact source DDL.
	if err := writeSchemaLog(ctx, lock.Conn(), sc, qs); err != nil {
		return nil, err
	}

	batches := 0
	for _, t := range schema.Tables {
		spec := schema.Specs[t.Name]
		tr := TableReport{Table: t.Name, Class: spec.Class}
		if err := sc.QueryRowContext(ctx, fmt.Sprintf(`SELECT count(*) FROM main.%s`, QuoteIdent(t.Name))).Scan(&tr.SourceRows); err != nil {
			return nil, err
		}
		if _, err := lock.Exec(ctx, fmt.Sprintf(`INSERT INTO %s.%s(table_name,class) VALUES($1,$2) ON CONFLICT (table_name) DO NOTHING`, qs, progressTable), t.Name, string(spec.Class)); err != nil {
			return nil, err
		}
		if spec.Class == storage.ClassExpirable {
			var n int64
			if err := lock.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s.%s`, qs, QuoteIdent(t.Name))).Scan(&n); err != nil {
				return nil, err
			}
			if n != 0 {
				return nil, fmt.Errorf("pgmigrate: expirable table %s holds %d rows in the target; refusing (old sessions/tokens must not resurrect)", t.Name, n)
			}
			tr.Skipped = "expirable: Valkey-class, created empty, never copied"
			report.Tables = append(report.Tables, tr)
			logf("%-44s expirable  source=%d copied=0 (by design)", t.Name, tr.SourceRows)
			continue
		}
		var last int64
		if err := lock.QueryRow(ctx, fmt.Sprintf(`SELECT last_rowid,rows_copied FROM %s.%s WHERE table_name=$1`, qs, progressTable), t.Name).Scan(&last, &tr.CopiedTotal); err != nil {
			return nil, err
		}
		cols := make([]string, len(t.Columns))
		for i, c := range t.Columns {
			cols[i] = c.Name
		}
		selectSQL := fmt.Sprintf(`SELECT rowid,%s FROM main.%s WHERE rowid>? ORDER BY rowid LIMIT ?`, quoteList(cols), QuoteIdent(t.Name))
		for {
			if opts.MaxBatches > 0 && batches >= opts.MaxBatches {
				report.Interrupted = true
				report.Tables = append(report.Tables, tr)
				return report, nil
			}
			batch, maxRowID, err := readBatch(ctx, sc, selectSQL, t, last, opts.BatchSize)
			if err != nil {
				return nil, err
			}
			if len(batch) == 0 {
				break
			}
			if err := copyBatch(ctx, pool, opts.Schema, t, cols, batch, maxRowID); err != nil {
				return nil, err
			}
			batches++
			last = maxRowID
			tr.CopiedNow += int64(len(batch))
			tr.CopiedTotal += int64(len(batch))
		}
		if t.Identity != "" {
			if err := setSequence(ctx, lock.Conn(), opts.Schema, t, schema.Sequences[t.Name]); err != nil {
				return nil, err
			}
			tr.SequenceSet = true
		}
		report.Tables = append(report.Tables, tr)
		logf("%-44s durable    source=%d copied_now=%d copied_total=%d", t.Name, tr.SourceRows, tr.CopiedNow, tr.CopiedTotal)
	}

	// Indexes and foreign keys after the load: they validate the data.
	for _, t := range schema.Tables {
		for _, stmt := range PostIndexDDL(opts.Schema, t) {
			if _, err := lock.Exec(ctx, stmt); err != nil {
				return nil, fmt.Errorf("pgmigrate: index on %s: %w", t.Name, err)
			}
		}
	}
	for _, t := range schema.Tables {
		for _, fk := range ForeignKeyDDL(opts.Schema, t) {
			var exists bool
			if err := lock.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint c JOIN pg_namespace n ON n.oid=c.connamespace WHERE n.nspname=$1 AND c.conname=$2)`, opts.Schema, fk.Name).Scan(&exists); err != nil {
				return nil, err
			}
			if exists {
				continue
			}
			if _, err := lock.Exec(ctx, fk.SQL); err != nil {
				return nil, fmt.Errorf("pgmigrate: foreign key %s: %w", fk.Name, err)
			}
		}
	}
	return report, nil
}

func checkMeta(ctx context.Context, c *pgx.Conn, qs, key, want string) error {
	var got string
	err := c.QueryRow(ctx, fmt.Sprintf(`SELECT v FROM %s.%s WHERE k=$1`, qs, metaTable), key).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = c.Exec(ctx, fmt.Sprintf(`INSERT INTO %s.%s(k,v) VALUES($1,$2)`, qs, metaTable), key, want)
		return err
	}
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("pgmigrate: target was started from a different source (%s mismatch); use a fresh schema", key)
	}
	return nil
}

func checkTargetColumns(ctx context.Context, c *pgx.Conn, schema string, t *Table) error {
	got, err := targetColumns(ctx, c, schema, t.Name)
	if err != nil {
		return err
	}
	if len(got) != len(t.Columns) {
		return fmt.Errorf("pgmigrate: target %s has %d columns, source %d", t.Name, len(got), len(t.Columns))
	}
	for i, col := range t.Columns {
		if got[i].Name != col.Name || got[i].Type != col.PGType {
			return fmt.Errorf("pgmigrate: target %s column %d is %s %s, source %s %s", t.Name, i+1, got[i].Name, got[i].Type, col.Name, col.PGType)
		}
	}
	return nil
}

type targetColumn struct {
	Name, Type string
	NotNull    bool
}

func targetColumns(ctx context.Context, c *pgx.Conn, schema, table string) ([]targetColumn, error) {
	rows, err := c.Query(ctx, `SELECT column_name,data_type,is_nullable FROM information_schema.columns WHERE table_schema=$1 AND table_name=$2 ORDER BY ordinal_position`, schema, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []targetColumn
	for rows.Next() {
		var tc targetColumn
		var nullable string
		if err := rows.Scan(&tc.Name, &tc.Type, &nullable); err != nil {
			return nil, err
		}
		tc.Type = strings.ToUpper(tc.Type)
		tc.NotNull = nullable == "NO"
		out = append(out, tc)
	}
	return out, rows.Err()
}

func readBatch(ctx context.Context, sc *sql.Conn, query string, t *Table, after int64, limit int) ([][]any, int64, error) {
	rows, err := sc.QueryContext(ctx, query, after, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out [][]any
	var maxRowID int64
	for rows.Next() {
		vals := make([]any, len(t.Columns)+1)
		ptrs := make([]any, len(vals))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, 0, err
		}
		rowid, ok := vals[0].(int64)
		if !ok {
			return nil, 0, fmt.Errorf("pgmigrate: %s: non-integer rowid", t.Name)
		}
		row := make([]any, len(t.Columns))
		for i, c := range t.Columns {
			v, err := ConvertValue(vals[i+1], c.PGType)
			if err != nil {
				return nil, 0, fmt.Errorf("pgmigrate: %s rowid %d column %s: %w", t.Name, rowid, c.Name, err)
			}
			row[i] = v
		}
		out = append(out, row)
		maxRowID = rowid
	}
	return out, maxRowID, rows.Err()
}

// ConvertValue checks a SQLite value against the mapped PG type. Only
// lossless pairs pass; the error never contains the value itself.
func ConvertValue(v any, pgType string) (any, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case int64:
		switch pgType {
		case "BIGINT":
			return x, nil
		case "DOUBLE PRECISION":
			return float64(x), nil
		}
		return nil, fmt.Errorf("integer value in %s column", pgType)
	case float64:
		if pgType == "DOUBLE PRECISION" {
			return x, nil
		}
		return nil, fmt.Errorf("real value in %s column", pgType)
	case string:
		if pgType != "TEXT" {
			return nil, fmt.Errorf("text value in %s column", pgType)
		}
		if strings.IndexByte(x, 0) >= 0 {
			return nil, errors.New("text value contains NUL (not representable in PostgreSQL text)")
		}
		return x, nil
	case []byte:
		if pgType != "BYTEA" {
			return nil, fmt.Errorf("blob value in %s column", pgType)
		}
		return append([]byte(nil), x...), nil
	}
	return nil, fmt.Errorf("unsupported SQLite value type %T", v)
}

func copyBatch(ctx context.Context, pool *pgxpool.Pool, schema string, t *Table, cols []string, batch [][]any, maxRowID int64) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	n, err := tx.CopyFrom(ctx, pgx.Identifier{schema, t.Name}, cols, pgx.CopyFromRows(batch))
	if err != nil {
		return fmt.Errorf("pgmigrate: copy %s: %w", t.Name, err)
	}
	if n != int64(len(batch)) {
		return fmt.Errorf("pgmigrate: copy %s: %d of %d rows", t.Name, n, len(batch))
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE %s.%s SET last_rowid=$2, rows_copied=rows_copied+$3 WHERE table_name=$1`, QuoteIdent(schema), progressTable), t.Name, maxRowID, n); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func setSequence(ctx context.Context, c *pgx.Conn, schema string, t *Table, sqliteSeq int64) error {
	target := QuoteIdent(schema) + "." + QuoteIdent(t.Name)
	var maxID int64
	if err := c.QueryRow(ctx, fmt.Sprintf(`SELECT COALESCE(MAX(%s),0) FROM %s`, QuoteIdent(t.Identity), target)).Scan(&maxID); err != nil {
		return err
	}
	hw := maxID
	if t.AutoInc && sqliteSeq > hw {
		hw = sqliteSeq // AUTOINCREMENT never reuses ids, even deleted ones
	}
	if hw < 1 {
		_, err := c.Exec(ctx, `SELECT setval(pg_get_serial_sequence($1,$2),1,false)`, target, t.Identity)
		return err
	}
	_, err := c.Exec(ctx, `SELECT setval(pg_get_serial_sequence($1,$2),$3,true)`, target, t.Identity, hw)
	return err
}

// SortedTableNames is a helper for stable reports.
func SortedTableNames(ts []*Table) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Name
	}
	sort.Strings(out)
	return out
}

// SchemaLogTable is pgcompat's migration log (kept in sync by name).
const SchemaLogTable = "_ow_schema"

func writeSchemaLog(ctx context.Context, c *pgx.Conn, sc *sql.Conn, qs string) error {
	var n int64
	if err := c.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s.%s`, qs, SchemaLogTable)).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	rows, err := sc.QueryContext(ctx, `SELECT sql FROM main.sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND type IN ('table','index') ORDER BY rowid`)
	if err != nil {
		return err
	}
	var stmts []string
	for rows.Next() {
		var q string
		if err := rows.Scan(&q); err != nil {
			rows.Close()
			return err
		}
		stmts = append(stmts, q)
	}
	rows.Close()
	for _, q := range stmts {
		if _, err := c.Exec(ctx, fmt.Sprintf(`INSERT INTO %s.%s(sql) VALUES($1)`, qs, SchemaLogTable), q); err != nil {
			return err
		}
	}
	return nil
}
