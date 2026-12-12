// Package pgmigrate implements the SQLite -> PostgreSQL copy and the
// row-by-row verification behind cmd/migrate-pg and cmd/dbverify.
//
// The PostgreSQL schema is derived from the SOURCE database's live
// schema (sqlite_master + PRAGMA), not from Go DDL constants, so
// columns added by in-place upgrades over the years are carried exactly.
// Every derivation step fails closed: an unknown table, a view or
// trigger, a WITHOUT ROWID table, an unsupported declared type or
// default, or a value whose SQLite storage class does not fit the
// mapped PostgreSQL type stops the run before or without committing.
package pgmigrate

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"sort"
	"strings"

	_ "modernc.org/sqlite"
)

// Column is one source column.
type Column struct {
	Name     string
	DeclType string
	NotNull  bool
	Default  sql.NullString
	PK       int // 1-based position in the primary key, 0 = not in it
	PGType   string
}

// Index is one source index (explicit or UNIQUE constraint).
type Index struct {
	Name    string
	Unique  bool
	Origin  string // c (CREATE INDEX), u (UNIQUE constraint), pk
	Columns []string
	Where   string // partial index predicate, verbatim
}

// ForeignKey is one source foreign key.
type ForeignKey struct {
	From, To []string
	Table    string
	OnUpdate string
	OnDelete string
	Deferred bool // DEFERRABLE INITIALLY DEFERRED
}

// Table is one source table.
type Table struct {
	Name     string
	SQL      string
	Columns  []Column
	Indexes  []Index
	FKs      []ForeignKey
	Checks   []string
	Identity string // rowid-alias INTEGER PRIMARY KEY column, if any
	AutoInc  bool
}

// PKColumns returns the primary-key columns in key order.
func (t *Table) PKColumns() []string {
	var pk []Column
	for _, c := range t.Columns {
		if c.PK > 0 {
			pk = append(pk, c)
		}
	}
	sort.Slice(pk, func(i, j int) bool { return pk[i].PK < pk[j].PK })
	out := make([]string, len(pk))
	for i, c := range pk {
		out[i] = c.Name
	}
	return out
}

// OpenSQLiteReadOnly opens a source database read-only on one
// connection (the snapshot transaction lives on it).
func OpenSQLiteReadOnly(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// querier is satisfied by *sql.DB, *sql.Conn and *sql.Tx.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// SchemaObjects returns every user object of the source (type, name)
// excluding SQLite autoindexes. Used to refuse views/triggers.
func SchemaObjects(ctx context.Context, q querier) (tables []string, others []string, err error) {
	rows, err := q.QueryContext(ctx, `SELECT type,name FROM main.sqlite_master WHERE name NOT LIKE 'sqlite_autoindex_%' ORDER BY name`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var typ, name string
		if err := rows.Scan(&typ, &name); err != nil {
			return nil, nil, err
		}
		switch typ {
		case "table":
			tables = append(tables, name)
		case "index":
		default:
			others = append(others, typ+":"+name)
		}
	}
	return tables, others, rows.Err()
}

var (
	reAutoInc  = regexp.MustCompile(`(?i)\bAUTOINCREMENT\b`)
	reNoRowID  = regexp.MustCompile(`(?i)\bWITHOUT\s+ROWID\b`)
	reWhere    = regexp.MustCompile(`(?is)\bWHERE\b(.*)$`)
	reDeferred = regexp.MustCompile(`(?i)\bDEFERRABLE\s+INITIALLY\s+DEFERRED\b`)
)

// Introspect reads one table's full structure; generated columns are
// refused (the migration cannot carry them).
func Introspect(ctx context.Context, q querier, name string) (*Table, error) {
	return introspect(ctx, q, name, false)
}

// IntrospectSkipGenerated is Introspect that leaves generated columns
// out of the result (they are never written), for the compatibility
// driver's statement metadata.
func IntrospectSkipGenerated(ctx context.Context, q querier, name string) (*Table, error) {
	return introspect(ctx, q, name, true)
}

func introspect(ctx context.Context, q querier, name string, skipGenerated bool) (*Table, error) {
	t := &Table{Name: name}
	if err := q.QueryRowContext(ctx, `SELECT sql FROM main.sqlite_master WHERE type='table' AND name=?`, name).Scan(&t.SQL); err != nil {
		return nil, fmt.Errorf("table %s: %w", name, err)
	}
	if reNoRowID.MatchString(t.SQL) {
		return nil, fmt.Errorf("table %s: WITHOUT ROWID tables are not supported", name)
	}
	t.AutoInc = reAutoInc.MatchString(t.SQL)
	rows, err := q.QueryContext(ctx, `SELECT name,type,"notnull",dflt_value,pk,hidden FROM pragma_table_xinfo(?)`, name)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c Column
		var nn, hidden int
		if err := rows.Scan(&c.Name, &c.DeclType, &nn, &c.Default, &c.PK, &hidden); err != nil {
			rows.Close()
			return nil, err
		}
		if hidden != 0 && skipGenerated {
			continue
		}
		if hidden != 0 {
			rows.Close()
			return nil, fmt.Errorf("table %s: generated/hidden column %s not supported", name, c.Name)
		}
		c.NotNull = nn != 0
		pg, err := PGType(c.DeclType)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("table %s column %s: %w", name, c.Name, err)
		}
		c.PGType = pg
		t.Columns = append(t.Columns, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if pk := t.PKColumns(); len(pk) == 1 {
		for _, c := range t.Columns {
			if c.Name == pk[0] && strings.EqualFold(strings.TrimSpace(c.DeclType), "INTEGER") {
				t.Identity = c.Name // rowid alias
			}
		}
	}
	for _, c := range t.Columns {
		if c.Default.Valid {
			if _, err := PGDefault(c.Default.String); err != nil {
				return nil, fmt.Errorf("table %s column %s: %w", name, c.Name, err)
			}
		}
	}
	// indexes
	irows, err := q.QueryContext(ctx, `SELECT name,"unique",origin,partial FROM pragma_index_list(?) ORDER BY name`, name)
	if err != nil {
		return nil, err
	}
	type rawIdx struct {
		name, origin string
		unique       bool
		partial      bool
	}
	var raws []rawIdx
	for irows.Next() {
		var r rawIdx
		var u, p int
		if err := irows.Scan(&r.name, &u, &r.origin, &p); err != nil {
			irows.Close()
			return nil, err
		}
		r.unique, r.partial = u != 0, p != 0
		raws = append(raws, r)
	}
	irows.Close()
	for _, r := range raws {
		if r.origin == "pk" {
			continue
		}
		ix := Index{Name: r.name, Unique: r.unique, Origin: r.origin}
		crows, err := q.QueryContext(ctx, `SELECT name FROM pragma_index_info(?) ORDER BY seqno`, r.name)
		if err != nil {
			return nil, err
		}
		for crows.Next() {
			var cn sql.NullString
			if err := crows.Scan(&cn); err != nil {
				crows.Close()
				return nil, err
			}
			if !cn.Valid {
				crows.Close()
				return nil, fmt.Errorf("table %s index %s: expression indexes not supported", name, r.name)
			}
			ix.Columns = append(ix.Columns, cn.String)
		}
		crows.Close()
		if r.partial {
			var text string
			if err := q.QueryRowContext(ctx, `SELECT sql FROM main.sqlite_master WHERE type='index' AND name=?`, r.name).Scan(&text); err != nil {
				return nil, err
			}
			m := reWhere.FindStringSubmatch(text)
			if m == nil {
				return nil, fmt.Errorf("table %s index %s: partial predicate unreadable", name, r.name)
			}
			ix.Where = strings.TrimSpace(m[1])
		}
		t.Indexes = append(t.Indexes, ix)
	}
	// foreign keys
	frows, err := q.QueryContext(ctx, `SELECT id,seq,"table","from","to",on_update,on_delete FROM pragma_foreign_key_list(?) ORDER BY id,seq`, name)
	if err != nil {
		return nil, err
	}
	fks := map[int]*ForeignKey{}
	var order []int
	for frows.Next() {
		var id, seq int
		var table, from, onU, onD string
		var to sql.NullString
		if err := frows.Scan(&id, &seq, &table, &from, &to, &onU, &onD); err != nil {
			frows.Close()
			return nil, err
		}
		fk, ok := fks[id]
		if !ok {
			fk = &ForeignKey{Table: table, OnUpdate: onU, OnDelete: onD}
			fks[id] = fk
			order = append(order, id)
		}
		fk.From = append(fk.From, from)
		if to.Valid {
			fk.To = append(fk.To, to.String)
		}
	}
	frows.Close()
	for _, id := range order {
		t.FKs = append(t.FKs, *fks[id])
	}
	if reDeferred.MatchString(t.SQL) {
		// PRAGMA foreign_key_list does not report deferrability; every
		// central table that uses it declares it on all its references.
		for i := range t.FKs {
			t.FKs[i].Deferred = true
		}
	}
	t.Checks = ExtractChecks(t.SQL)
	return t, nil
}

// PGType maps a SQLite declared type onto the PostgreSQL column type
// using SQLite's own affinity rules (datatype3 section 3.1). NUMERIC
// affinity has no lossless PG counterpart for SQLite's dynamic typing
// and is refused; no central table uses it.
func PGType(decl string) (string, error) {
	u := strings.ToUpper(strings.TrimSpace(decl))
	switch {
	case strings.Contains(u, "INT"):
		return "BIGINT", nil
	case strings.Contains(u, "CHAR"), strings.Contains(u, "CLOB"), strings.Contains(u, "TEXT"):
		return "TEXT", nil
	case u == "":
		// BLOB affinity by declaration, but every central untyped
		// column (sqlite_sequence.name, legacy backup tables) holds
		// text; values are checked row by row during the copy.
		return "TEXT", nil
	case strings.Contains(u, "BLOB"):
		return "BYTEA", nil
	case strings.Contains(u, "REAL"), strings.Contains(u, "FLOA"), strings.Contains(u, "DOUB"):
		return "DOUBLE PRECISION", nil
	}
	return "", fmt.Errorf("declared type %q has NUMERIC affinity; not supported", decl)
}

var reDefault = regexp.MustCompile(`^(NULL|-?[0-9]+|-?[0-9]+\.[0-9]+|'(?:[^']|'')*')$`)

// PGDefault validates and returns a column default literal. Only
// constant literals are carried; expressions are refused.
func PGDefault(v string) (string, error) {
	v = strings.TrimSpace(v)
	for strings.HasPrefix(v, "(") && strings.HasSuffix(v, ")") {
		v = strings.TrimSpace(v[1 : len(v)-1])
	}
	if !reDefault.MatchString(strings.ToUpper(v)) && !reDefault.MatchString(v) {
		return "", fmt.Errorf("default %q is not a constant literal", v)
	}
	return v, nil
}

// ExtractChecks returns every CHECK(...) expression of a CREATE TABLE
// statement (column- and table-level), balanced-paren aware and
// skipping string literals and quoted identifiers.
func ExtractChecks(createSQL string) []string {
	var out []string
	s := createSQL
	upper := strings.ToUpper(s)
	i := 0
	for i < len(s) {
		switch s[i] {
		case '\'', '"', '`':
			q := s[i]
			j := i + 1
			for j < len(s) && s[j] != q {
				j++
			}
			i = j + 1
			continue
		}
		if strings.HasPrefix(upper[i:], "CHECK") && (i == 0 || !isIdent(s[i-1])) && (i+5 >= len(s) || !isIdent(s[i+5])) {
			j := i + 5
			for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
				j++
			}
			if j < len(s) && s[j] == '(' {
				depth := 0
				k := j
				for ; k < len(s); k++ {
					c := s[k]
					if c == '\'' || c == '"' {
						q := c
						k++
						for k < len(s) && s[k] != q {
							k++
						}
						continue
					}
					if c == '(' {
						depth++
					} else if c == ')' {
						depth--
						if depth == 0 {
							break
						}
					}
				}
				if k < len(s) {
					out = append(out, strings.TrimSpace(s[j+1:k]))
					i = k + 1
					continue
				}
			}
		}
		i++
	}
	return out
}

func isIdent(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// QuoteIdent double-quotes a PostgreSQL identifier.
func QuoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func quoteList(cols []string) string {
	q := make([]string, len(cols))
	for i, c := range cols {
		q[i] = QuoteIdent(c)
	}
	return strings.Join(q, ",")
}
