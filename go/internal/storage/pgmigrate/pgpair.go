package pgmigrate

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

// PGQuerier is satisfied by pgx.Tx and *pgx.Conn.
type PGQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PairStat is the per-table accounting of a PostgreSQL-to-PostgreSQL
// comparison (live database vs. its restored copy).
type PairStat struct {
	Schema     string `json:"schema"`
	Table      string `json:"table"`
	SourceRows int64  `json:"source_rows"`
	TargetRows int64  `json:"target_rows"`
	Missing    int64  `json:"missing"`
	Extra      int64  `json:"extra"`
	Changed    int64  `json:"changed"` // column layout differences
}

// PairReport is the outcome of VerifyPGPair.
type PairReport struct {
	Schemas     []string   `json:"schemas"`
	Tables      []PairStat `json:"tables"`
	Diffs       []Diff     `json:"diffs"`
	Unexplained int        `json:"unexplained"`
}

func (r *PairReport) add(d Diff) {
	r.Diffs = append(r.Diffs, d)
	if !d.Explained {
		r.Unexplained++
	}
}

// UserSchemas lists the non-system schemas of a database.
func UserSchemas(ctx context.Context, q PGQuerier) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT nspname FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','pg_toast','public') AND nspname NOT LIKE 'pg_temp_%' AND nspname NOT LIKE 'pg_toast_temp_%' ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func pgTables(ctx context.Context, q PGQuerier, schema string) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema=$1 AND table_type='BASE TABLE' ORDER BY 1`, schema)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func pgColumns(ctx context.Context, q PGQuerier, schema, table string) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT column_name||' '||data_type||' '||is_nullable||' '||COALESCE(column_default,'') FROM information_schema.columns WHERE table_schema=$1 AND table_name=$2 ORDER BY ordinal_position`, schema, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func pgRowMultiset(ctx context.Context, q PGQuerier, schema, table string, cols []string) (map[string]int64, int64, error) {
	names := make([]string, len(cols))
	for i, c := range cols {
		names[i] = QuoteIdent(strings.Fields(c)[0])
	}
	rows, err := q.Query(ctx, fmt.Sprintf(`SELECT %s FROM %s.%s`, strings.Join(names, ","), QuoteIdent(schema), QuoteIdent(table)))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := map[string]int64{}
	var n int64
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return nil, 0, err
		}
		out[encodeRow(vals)]++
		n++
	}
	return out, n, rows.Err()
}

func pgSequences(ctx context.Context, q PGQuerier, schema string) (map[string]string, error) {
	rows, err := q.Query(ctx, `SELECT sequencename, COALESCE(last_value::text,'null') FROM pg_sequences WHERE schemaname=$1`, schema)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var n, v string
		if err := rows.Scan(&n, &v); err != nil {
			return nil, err
		}
		out[n] = v
	}
	return out, rows.Err()
}

// VerifyPGPair compares every user schema of src (read inside the
// caller's snapshot) with the same schema in dst: table sets, column
// layouts, every row (as a multiset of canonical row encodings, so
// tables without a primary key are covered too) and sequence positions.
// Findings carry key digests only, never values.
func VerifyPGPair(ctx context.Context, src, dst PGQuerier) (*PairReport, error) {
	rep := &PairReport{}
	srcSchemas, err := UserSchemas(ctx, src)
	if err != nil {
		return nil, err
	}
	dstSchemas, err := UserSchemas(ctx, dst)
	if err != nil {
		return nil, err
	}
	rep.Schemas = srcSchemas
	if strings.Join(srcSchemas, ",") != strings.Join(dstSchemas, ",") {
		rep.add(Diff{Table: "*", Kind: "schemas", Detail: fmt.Sprintf("source %v, target %v", srcSchemas, dstSchemas)})
	}
	for _, schema := range srcSchemas {
		st, err := pgTables(ctx, src, schema)
		if err != nil {
			return nil, err
		}
		dt, err := pgTables(ctx, dst, schema)
		if err != nil {
			return nil, err
		}
		dset := map[string]bool{}
		for _, t := range dt {
			dset[t] = true
		}
		for _, t := range st {
			stat := PairStat{Schema: schema, Table: t}
			if !dset[t] {
				rep.add(Diff{Table: schema + "." + t, Kind: "target_missing", Detail: "table absent in target"})
				rep.Tables = append(rep.Tables, stat)
				continue
			}
			delete(dset, t)
			sc, err := pgColumns(ctx, src, schema, t)
			if err != nil {
				return nil, err
			}
			dc, err := pgColumns(ctx, dst, schema, t)
			if err != nil {
				return nil, err
			}
			if strings.Join(sc, "|") != strings.Join(dc, "|") {
				stat.Changed++
				rep.add(Diff{Table: schema + "." + t, Kind: "columns", Detail: "column layout differs"})
				rep.Tables = append(rep.Tables, stat)
				continue
			}
			sm, sn, err := pgRowMultiset(ctx, src, schema, t, sc)
			if err != nil {
				return nil, err
			}
			dm, dn, err := pgRowMultiset(ctx, dst, schema, t, sc)
			if err != nil {
				return nil, err
			}
			stat.SourceRows, stat.TargetRows = sn, dn
			var samples []string
			for enc, n := range sm {
				if m := dm[enc]; m < n {
					stat.Missing += n - m
					if len(samples) < maxSamples {
						samples = append(samples, "missing:"+keyDigest(enc))
					}
				}
			}
			for enc, n := range dm {
				if m := sm[enc]; m < n {
					stat.Extra += n - m
					if len(samples) < maxSamples {
						samples = append(samples, "extra:"+keyDigest(enc))
					}
				}
			}
			if stat.Missing+stat.Extra > 0 {
				sort.Strings(samples)
				rep.add(Diff{Table: schema + "." + t, Kind: "rows", Detail: fmt.Sprintf("missing=%d extra=%d samples(row sha256/48)=%s", stat.Missing, stat.Extra, strings.Join(samples, ","))})
			}
			rep.Tables = append(rep.Tables, stat)
		}
		for t := range dset {
			rep.add(Diff{Table: schema + "." + t, Kind: "target_extra", Detail: "table present only in target"})
		}
		ss, err := pgSequences(ctx, src, schema)
		if err != nil {
			return nil, err
		}
		ds, err := pgSequences(ctx, dst, schema)
		if err != nil {
			return nil, err
		}
		for n, v := range ss {
			tv, ok := ds[n]
			if !ok {
				rep.add(Diff{Table: schema + "." + n, Kind: "sequence", Detail: "sequence absent in target"})
				continue
			}
			if tv == v {
				continue
			}
			// Sequences are not transactional: pg_dump records them when
			// it reads them (after the snapshot) and the live value is
			// read later still, so live >= restored is expected.
			var lv, rv int64
			_, e1 := fmt.Sscan(v, &lv)
			_, e2 := fmt.Sscan(tv, &rv)
			explained := e1 == nil && e2 == nil && rv <= lv
			rep.add(Diff{Table: schema + "." + n, Kind: "sequence", Detail: fmt.Sprintf("live %s, restored %s", v, tv), Explained: explained})
		}
	}
	return rep, nil
}
