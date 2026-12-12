package pgmigrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"openwises/platform/internal/storage"
)

// Diff is one verification finding. Explained findings are the
// by-design differences (expirable tables not copied); every other
// finding is unexplained and fails the verification.
type Diff struct {
	Table     string `json:"table"`
	Kind      string `json:"kind"`
	Detail    string `json:"detail"`
	Explained bool   `json:"explained"`
}

// TableStat is the per-table row accounting of a verification.
type TableStat struct {
	Table      string        `json:"table"`
	Class      storage.Class `json:"class"`
	SourceRows int64         `json:"source_rows"`
	TargetRows int64         `json:"target_rows"`
	Missing    int64         `json:"missing"`
	Extra      int64         `json:"extra"`
	Changed    int64         `json:"changed"`
}

// VerifyReport is the outcome of Verify.
type VerifyReport struct {
	DB          storage.Database `json:"db"`
	Schema      string           `json:"schema"`
	Tables      []TableStat      `json:"tables"`
	Diffs       []Diff           `json:"diffs"`
	Unexplained int              `json:"unexplained"`
}

func (r *VerifyReport) add(d Diff) {
	r.Diffs = append(r.Diffs, d)
	if !d.Explained {
		r.Unexplained++
	}
}

const maxSamples = 5

// Verify compares the SQLite source with the PostgreSQL target table by
// table and row by row. Keys in findings are reported as short SHA-256
// digests, never as values (rows hold customer data).
func Verify(ctx context.Context, src *sql.DB, pool *pgxpool.Pool, db storage.Database, schema string) (*VerifyReport, error) {
	if !storage.ValidIdentifier(schema) {
		return nil, fmt.Errorf("pgmigrate: invalid schema name %q", schema)
	}
	rep := &VerifyReport{DB: db, Schema: schema}
	sc, err := src.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	if _, err := sc.ExecContext(ctx, "BEGIN"); err != nil {
		return nil, err
	}
	defer sc.ExecContext(context.Background(), "ROLLBACK")

	names, others, err := SchemaObjects(ctx, sc)
	if err != nil {
		return nil, err
	}
	for _, o := range others {
		rep.add(Diff{Table: o, Kind: "source_object", Detail: "view/trigger in source; not migrated"})
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()
	ptx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer ptx.Rollback(context.Background())

	targetSet := map[string]bool{}
	trows, err := ptx.Query(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema=$1 AND table_type='BASE TABLE'`, schema)
	if err != nil {
		return nil, err
	}
	for trows.Next() {
		var n string
		if err := trows.Scan(&n); err != nil {
			trows.Close()
			return nil, err
		}
		if n != metaTable && n != progressTable && n != SchemaLogTable && n != "_ow_wstamp" {
			targetSet[n] = true
		}
	}
	trows.Close()
	if len(targetSet) == 0 {
		rep.add(Diff{Table: "*", Kind: "target_missing", Detail: "target schema has no tables"})
	}

	sourceSet := map[string]bool{}
	var seqs map[string]int64
	for _, n := range names {
		sourceSet[n] = true
		spec, ok := storage.LookupTable(db, n)
		if !ok {
			rep.add(Diff{Table: n, Kind: "uncatalogued", Detail: "source table missing from the storage catalog"})
			continue
		}
		if spec.Class == storage.ClassInternal {
			if n == "sqlite_sequence" {
				seqs, err = readSequences(ctx, sc)
				if err != nil {
					return nil, err
				}
			}
			continue
		}
		t, err := Introspect(ctx, sc, n)
		if err != nil {
			rep.add(Diff{Table: n, Kind: "source_schema", Detail: err.Error()})
			continue
		}
		if !targetSet[n] {
			rep.add(Diff{Table: n, Kind: "target_missing", Detail: "table absent in target"})
			continue
		}
		if !verifyColumns(ctx, ptx, schema, t, rep) {
			continue
		}
		stat, err := compareTable(ctx, sc, ptx, schema, t, spec, rep)
		if err != nil {
			return nil, err
		}
		rep.Tables = append(rep.Tables, stat)
		if t.Identity != "" {
			if err := verifySequence(ctx, ptx, schema, t, seqs, rep); err != nil {
				return nil, err
			}
		}
	}
	var extra []string
	for n := range targetSet {
		if !sourceSet[n] {
			extra = append(extra, n)
		}
	}
	sort.Strings(extra)
	for _, n := range extra {
		rep.add(Diff{Table: n, Kind: "target_extra", Detail: "table present in target but not in source"})
	}
	return rep, nil
}

func readSequences(ctx context.Context, sc *sql.Conn) (map[string]int64, error) {
	out := map[string]int64{}
	rows, err := sc.QueryContext(ctx, `SELECT name,seq FROM main.sqlite_sequence`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		var s int64
		if err := rows.Scan(&n, &s); err != nil {
			return nil, err
		}
		out[n] = s
	}
	return out, rows.Err()
}

func verifyColumns(ctx context.Context, ptx pgx.Tx, schema string, t *Table, rep *VerifyReport) bool {
	got, err := targetColumns(ctx, ptx.Conn(), schema, t.Name)
	if err != nil {
		rep.add(Diff{Table: t.Name, Kind: "target_schema", Detail: err.Error()})
		return false
	}
	ok := true
	if len(got) != len(t.Columns) {
		rep.add(Diff{Table: t.Name, Kind: "columns", Detail: fmt.Sprintf("target has %d columns, source %d", len(got), len(t.Columns))})
		return false
	}
	pk := t.PKColumns()
	for i, c := range t.Columns {
		g := got[i]
		if g.Name != c.Name || g.Type != c.PGType {
			rep.add(Diff{Table: t.Name, Kind: "columns", Detail: fmt.Sprintf("column %d: target %s %s, source %s %s", i+1, g.Name, g.Type, c.Name, c.PGType)})
			ok = false
			continue
		}
		wantNN := c.NotNull || contains(pk, c.Name)
		if g.NotNull != wantNN {
			rep.add(Diff{Table: t.Name, Kind: "columns", Detail: fmt.Sprintf("column %s: NOT NULL target=%v source=%v", c.Name, g.NotNull, wantNN)})
			ok = false
		}
	}
	return ok
}

// EncodeValue is the canonical, type-tagged encoding both sides share.
func EncodeValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "n"
	case int64:
		return "i" + strconv.FormatInt(x, 10)
	case int32:
		return "i" + strconv.FormatInt(int64(x), 10)
	case float64:
		return "f" + strconv.FormatUint(math.Float64bits(x), 16)
	case string:
		return "s" + strconv.Itoa(len(x)) + ":" + x
	case []byte:
		return "b" + hex.EncodeToString(x)
	}
	return fmt.Sprintf("?%T", v)
}

func encodeRow(vals []any) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = EncodeValue(v)
	}
	return strings.Join(parts, "\x1f")
}

func keyDigest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func compareTable(ctx context.Context, sc *sql.Conn, ptx pgx.Tx, schema string, t *Table, spec storage.TableSpec, rep *VerifyReport) (TableStat, error) {
	stat := TableStat{Table: t.Name, Class: spec.Class}
	cols := make([]string, len(t.Columns))
	for i, c := range t.Columns {
		cols[i] = c.Name
	}
	pkIdx := []int{}
	for _, p := range t.PKColumns() {
		for i, c := range cols {
			if c == p {
				pkIdx = append(pkIdx, i)
			}
		}
	}
	type side struct {
		keyed map[string]string // key -> row encoding (PK tables)
		multi map[string]int64  // row encoding -> count (no PK)
		rows  int64
	}
	load := func(next func() ([]any, bool, error)) (*side, error) {
		s := &side{keyed: map[string]string{}, multi: map[string]int64{}}
		for {
			vals, ok, err := next()
			if err != nil {
				return nil, err
			}
			if !ok {
				return s, nil
			}
			s.rows++
			enc := encodeRow(vals)
			if len(pkIdx) == 0 {
				s.multi[enc]++
				continue
			}
			kv := make([]any, len(pkIdx))
			for i, idx := range pkIdx {
				kv[i] = vals[idx]
			}
			s.keyed[encodeRow(kv)] = enc
		}
	}
	srows, err := sc.QueryContext(ctx, fmt.Sprintf(`SELECT %s FROM main.%s`, quoteList(cols), QuoteIdent(t.Name)))
	if err != nil {
		return stat, err
	}
	srcSide, err := load(func() ([]any, bool, error) {
		if !srows.Next() {
			return nil, false, srows.Err()
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := srows.Scan(ptrs...); err != nil {
			return nil, false, err
		}
		for i, c := range t.Columns {
			// Normalise exactly like the copy does, so a value the copy
			// would have refused is reported as changed, not hidden.
			if cv, err := ConvertValue(vals[i], c.PGType); err == nil {
				vals[i] = cv
			}
		}
		return vals, true, nil
	})
	srows.Close()
	if err != nil {
		return stat, err
	}
	prows, err := ptx.Query(ctx, fmt.Sprintf(`SELECT %s FROM %s.%s`, quoteList(cols), QuoteIdent(schema), QuoteIdent(t.Name)))
	if err != nil {
		return stat, err
	}
	tgtSide, err := load(func() ([]any, bool, error) {
		if !prows.Next() {
			return nil, false, prows.Err()
		}
		vals, err := prows.Values()
		if err != nil {
			return nil, false, err
		}
		return vals, true, nil
	})
	prows.Close()
	if err != nil {
		return stat, err
	}
	stat.SourceRows, stat.TargetRows = srcSide.rows, tgtSide.rows

	if spec.Class == storage.ClassExpirable {
		if tgtSide.rows != 0 {
			rep.add(Diff{Table: t.Name, Kind: "expirable_present", Detail: fmt.Sprintf("%d expirable rows in target (would resurrect sessions/tokens)", tgtSide.rows)})
		}
		if srcSide.rows != 0 {
			rep.add(Diff{Table: t.Name, Kind: "expirable_not_migrated", Detail: fmt.Sprintf("%d source rows intentionally not copied (Valkey-class, TTL data)", srcSide.rows), Explained: true})
		}
		return stat, nil
	}
	var samples []string
	sample := func(kind, key string) {
		if len(samples) < maxSamples {
			samples = append(samples, kind+":"+keyDigest(key))
		}
	}
	if len(pkIdx) > 0 {
		for k, v := range srcSide.keyed {
			tv, ok := tgtSide.keyed[k]
			switch {
			case !ok:
				stat.Missing++
				sample("missing", k)
			case tv != v:
				stat.Changed++
				sample("changed", k)
			}
		}
		for k := range tgtSide.keyed {
			if _, ok := srcSide.keyed[k]; !ok {
				stat.Extra++
				sample("extra", k)
			}
		}
	} else {
		for enc, n := range srcSide.multi {
			if m := tgtSide.multi[enc]; m < n {
				stat.Missing += n - m
				sample("missing", enc)
			}
		}
		for enc, n := range tgtSide.multi {
			if m := srcSide.multi[enc]; m < n {
				stat.Extra += n - m
				sample("extra", enc)
			}
		}
	}
	if stat.Missing+stat.Extra+stat.Changed > 0 {
		sort.Strings(samples)
		rep.add(Diff{Table: t.Name, Kind: "rows", Detail: fmt.Sprintf("missing=%d extra=%d changed=%d samples(key sha256/48)=%s", stat.Missing, stat.Extra, stat.Changed, strings.Join(samples, ","))})
	}
	return stat, nil
}

func verifySequence(ctx context.Context, ptx pgx.Tx, schema string, t *Table, seqs map[string]int64, rep *VerifyReport) error {
	target := QuoteIdent(schema) + "." + QuoteIdent(t.Name)
	var last *int64
	if err := ptx.QueryRow(ctx, `SELECT pg_sequence_last_value(pg_get_serial_sequence($1,$2)::regclass)`, target, t.Identity).Scan(&last); err != nil {
		rep.add(Diff{Table: t.Name, Kind: "sequence", Detail: "identity sequence unreadable: " + err.Error()})
		return nil
	}
	var maxID int64
	if err := ptx.QueryRow(ctx, fmt.Sprintf(`SELECT COALESCE(MAX(%s),0) FROM %s`, QuoteIdent(t.Identity), target)).Scan(&maxID); err != nil {
		return err
	}
	need := maxID
	if t.AutoInc && seqs[t.Name] > need {
		need = seqs[t.Name]
	}
	have := int64(0)
	if last != nil {
		have = *last
	}
	if have < need {
		rep.add(Diff{Table: t.Name, Kind: "sequence", Detail: fmt.Sprintf("identity sequence at %d, needs >= %d (ids would be reused)", have, need)})
	}
	return nil
}
