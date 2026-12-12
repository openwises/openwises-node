package pgcompat

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"

	"openwises/platform/internal/storage/pgmigrate"
)

// splitStatements splits on ';' outside quotes and comments.
func splitStatements(s string) []string {
	var out []string
	var b strings.Builder
	flush := func() {
		if t := strings.TrimSpace(b.String()); t != "" {
			out = append(out, t)
		}
		b.Reset()
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\'' || ch == '"' || ch == '`':
			j := i + 1
			for j < len(s) {
				if s[j] == ch {
					if j+1 < len(s) && s[j+1] == ch {
						j += 2
						continue
					}
					break
				}
				j++
			}
			if j >= len(s) {
				j = len(s) - 1
			}
			b.WriteString(s[i : j+1])
			i = j
		case ch == '-' && i+1 < len(s) && s[i+1] == '-':
			for i < len(s) && s[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
		case ch == ';':
			if inTrigger(b.String()) {
				b.WriteByte(ch)
				continue
			}
			flush()
		default:
			b.WriteByte(ch)
		}
	}
	flush()
	return out
}

var (
	reTrigHead = regexp.MustCompile(`(?is)^\s*CREATE\s+(TEMP\s+|TEMPORARY\s+)?TRIGGER\b`)
	reTrigEnd  = regexp.MustCompile(`(?is)\bEND\s*$`)
)

// inTrigger reports whether the statement being accumulated is a
// CREATE TRIGGER whose BEGIN ... END body is still open.
func inTrigger(stmt string) bool {
	return reTrigHead.MatchString(stmt) && !reTrigEnd.MatchString(strings.TrimSpace(stmt))
}

// mapUnquoted applies fn to every segment outside string literals and
// quoted identifiers.
func mapUnquoted(s string, fn func(string) string) string {
	var b strings.Builder
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch != '\'' && ch != '"' && ch != '`' {
			continue
		}
		b.WriteString(fn(s[start:i]))
		j := i + 1
		for j < len(s) {
			if s[j] == ch {
				if j+1 < len(s) && s[j+1] == ch {
					j += 2
					continue
				}
				break
			}
			j++
		}
		if j >= len(s) {
			j = len(s) - 1
		}
		quoted := s[i : j+1]
		if ch == '`' {
			quoted = `"` + quoted[1:len(quoted)-1] + `"`
		}
		b.WriteString(quoted)
		i = j
		start = j + 1
	}
	if start < len(s) {
		b.WriteString(fn(s[start:]))
	}
	return b.String()
}

var (
	reMain      = regexp.MustCompile(`\bmain\.`)
	reCastInt   = regexp.MustCompile(`(?i)\bAS\s+INTEGER\s*\)`)
	reCastBlob  = regexp.MustCompile(`(?i)\bAS\s+BLOB\s*\)`)
	reIfnull    = regexp.MustCompile(`(?i)\bIFNULL\s*\(`)
	reCollBin   = regexp.MustCompile(`(?i)\s+COLLATE\s+BINARY\b`)
	reLike      = regexp.MustCompile(`(?i)\bLIKE\b`)
	reEqEq      = regexp.MustCompile(`==`)
	reRowid     = regexp.MustCompile(`(?i)\b(_rowid_|rowid|oid)\b`)
	reTotal     = regexp.MustCompile(`(?i)\btotal\s*\(`)
	reRowidEq   = regexp.MustCompile(`(?i)\b(?:_rowid_|rowid|oid)\s*=\s*\?`)
	reInsertOr  = regexp.MustCompile(`(?is)^\s*(?:INSERT\s+OR\s+(REPLACE|IGNORE)|(REPLACE))\s+INTO\s+((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s*(\(([^)]*)\))?`)
	reTarget    = regexp.MustCompile(`(?is)^\s*(?:INSERT(?:\s+OR\s+\w+)?\s+INTO|REPLACE\s+INTO|UPDATE|DELETE\s+FROM)\s+((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)`)
	reFromTable = regexp.MustCompile(`(?is)\bFROM\s+((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)`)
	reReturning = regexp.MustCompile(`(?i)\bRETURNING\b`)
)

func bareName(s string) string {
	s = strings.TrimPrefix(s, "main.")
	return strings.Trim(s, `"`)
}

// translate rewrites one SQLite statement into PostgreSQL.
func (cn *conn) translate(q string) (string, error) {
	return cn.translateCtx(context.Background(), q)
}

func (cn *conn) translateCtx(ctx context.Context, q string) (string, error) {
	rowidCol, useRowid := "", false
	if reRowid.MatchString(q) {
		useRowid = true
		table := ""
		if m := reTarget.FindStringSubmatch(q); m != nil {
			table = bareName(m[1])
		} else if m := reFromTable.FindStringSubmatch(q); m != nil {
			table = bareName(m[1])
		}
		if table != "" {
			t, err := cn.c.sh.table(ctx, cn, table)
			if err != nil {
				return "", err
			}
			if t == nil {
				return "", fmt.Errorf("pgcompat: rowid on unknown table %s", table)
			}
			rowidCol = t.Identity // "" = ctid emulation
		}
	}
	out := mapUnquoted(q, func(seg string) string {
		seg = reMain.ReplaceAllString(seg, "")
		seg = reCastInt.ReplaceAllString(seg, "AS BIGINT)")
		seg = reCastBlob.ReplaceAllString(seg, "AS BYTEA)")
		seg = reIfnull.ReplaceAllString(seg, "COALESCE(")
		seg = reCollBin.ReplaceAllString(seg, "")
		seg = reLike.ReplaceAllString(seg, "ILIKE")
		seg = reEqEq.ReplaceAllString(seg, "=")
		if useRowid && rowidCol != "" {
			seg = reRowid.ReplaceAllString(seg, pgmigrate.QuoteIdent(rowidCol))
		} else if useRowid {
			seg = reRowidEq.ReplaceAllString(seg, "ctid=ow_tid(?)")
			seg = reRowid.ReplaceAllString(seg, "ctid")
		}
		return seg
	})
	out = rewriteTotal(out)
	out = rewriteIs(out)
	return numberPlaceholders(out), nil
}

var reIs = regexp.MustCompile(`(?i)\bIS(\s+NOT)?\s+`)

// rewriteIs maps SQLite's value comparison "a IS [NOT] b" to
// PostgreSQL's IS [NOT] DISTINCT FROM; IS [NOT] NULL/TRUE/FALSE and an
// already-explicit DISTINCT stay as they are.
func rewriteIs(s string) string {
	quoted := quoteMask(s)
	var b strings.Builder
	last := 0
	for _, m := range reIs.FindAllStringSubmatchIndex(s, -1) {
		if quoted[m[0]] {
			continue
		}
		rest := strings.ToUpper(s[m[1]:])
		skip := false
		for _, w := range []string{"NULL", "TRUE", "FALSE", "DISTINCT", "NOT", "UNKNOWN"} {
			if strings.HasPrefix(rest, w) && (len(rest) == len(w) || !isWordByte(rest[len(w)])) {
				skip = true
			}
		}
		if skip {
			continue
		}
		b.WriteString(s[last:m[0]])
		if m[2] >= 0 {
			b.WriteString("IS DISTINCT FROM ")
		} else {
			b.WriteString("IS NOT DISTINCT FROM ")
		}
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

func isWordByte(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// quoteMask marks bytes inside string literals or quoted identifiers.
func quoteMask(s string) []bool {
	m := make([]bool, len(s)+1)
	var q byte
	for i := 0; i < len(s); i++ {
		if q != 0 {
			m[i] = true
			if s[i] == q {
				q = 0
			}
			continue
		}
		if s[i] == '\'' || s[i] == '"' {
			q = s[i]
			m[i] = true
		}
	}
	return m
}

// rewriteTotal turns total(x) into COALESCE(SUM(x),0)::float8.
func rewriteTotal(s string) string {
	for {
		loc := reTotal.FindStringIndex(s)
		if loc == nil {
			return s
		}
		depth, end := 0, -1
		for k := loc[1] - 1; k < len(s); k++ {
			if s[k] == '(' {
				depth++
			} else if s[k] == ')' {
				depth--
				if depth == 0 {
					end = k
					break
				}
			}
		}
		if end < 0 {
			return s
		}
		s = s[:loc[0]] + "COALESCE(SUM(" + s[loc[1]:end] + "),0)::float8" + s[end+1:]
	}
}

func countPlaceholders(s string) int {
	n := 0
	mapUnquoted(s, func(seg string) string { n += strings.Count(seg, "?"); return seg })
	return n
}

func numberPlaceholders(s string) string {
	n := 0
	return mapUnquoted(s, func(seg string) string {
		if !strings.Contains(seg, "?") {
			return seg
		}
		var b strings.Builder
		for i := 0; i < len(seg); i++ {
			if seg[i] == '?' {
				n++
				fmt.Fprintf(&b, "$%d", n)
				for i+1 < len(seg) && seg[i+1] >= '0' && seg[i+1] <= '9' {
					i++ // ?NNN: positional numbering is identical here
				}
				continue
			}
			b.WriteByte(seg[i])
		}
		return b.String()
	})
}

// translateWrite handles INSERT OR IGNORE/REPLACE and, for exec,
// RETURNING of the identity column (LastInsertId).
func (cn *conn) translateWrite(ctx context.Context, q string, forExec bool) (string, error) {
	tq, _, err := cn.translateWriteRet(ctx, q, forExec)
	return tq, err
}

func (cn *conn) translateWriteRet(ctx context.Context, q string, forExec bool) (string, string, error) {
	conflict := ""
	if m := reInsertOr.FindStringSubmatch(q); m != nil {
		mode := strings.ToUpper(m[1] + m[2])
		table := bareName(m[3])
		var cols []string
		if m[5] != "" {
			for _, c := range strings.Split(m[5], ",") {
				cols = append(cols, strings.Trim(strings.TrimSpace(c), `"`))
			}
		}
		q = "INSERT INTO " + m[3] + " " + m[4] + q[len(m[0]):]
		if mode == "IGNORE" {
			conflict = " ON CONFLICT DO NOTHING"
		} else {
			t, err := cn.c.sh.table(ctx, cn, table)
			if err != nil {
				return "", "", err
			}
			if t == nil {
				return "", "", fmt.Errorf("pgcompat: INSERT OR REPLACE into unknown table %s", table)
			}
			pk := t.PKColumns()
			if len(pk) == 0 {
				return "", "", fmt.Errorf("pgcompat: INSERT OR REPLACE into %s without primary key", table)
			}
			if cols == nil {
				for _, c := range t.Columns {
					cols = append(cols, c.Name)
				}
			}
			var sets []string
			for _, c := range cols {
				isPK := false
				for _, p := range pk {
					isPK = isPK || p == c
				}
				if !isPK {
					sets = append(sets, pgmigrate.QuoteIdent(c)+"=EXCLUDED."+pgmigrate.QuoteIdent(c))
				}
			}
			qpk := make([]string, len(pk))
			for i, p := range pk {
				qpk[i] = pgmigrate.QuoteIdent(p)
			}
			if len(sets) == 0 {
				conflict = " ON CONFLICT (" + strings.Join(qpk, ",") + ") DO NOTHING"
			} else {
				conflict = " ON CONFLICT (" + strings.Join(qpk, ",") + ") DO UPDATE SET " + strings.Join(sets, ",")
			}
		}
	}
	tq, err := cn.translateCtx(ctx, q)
	if err != nil {
		return "", "", err
	}
	tq += conflict
	ret := ""
	if forExec && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(tq)), "INSERT") && !reReturning.MatchString(tq) {
		if m := reTarget.FindStringSubmatch(q); m != nil {
			t, err := cn.c.sh.table(ctx, cn, bareName(m[1]))
			if err != nil {
				return "", "", err
			}
			if t != nil && t.Identity != "" {
				ret = t.Identity
				tq += " RETURNING " + pgmigrate.QuoteIdent(ret)
			} else if t != nil {
				ret = "ctid" // LastInsertId as an emulated rowid
				tq += " RETURNING ctid"
			}
		}
	}
	return tq, ret, nil
}

func (cn *conn) dml(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	tq, ret, err := cn.translateWriteRet(ctx, q, true)
	if err != nil {
		return nil, err
	}
	if ret == "" {
		r, err := cn.raw.(driver.ExecerContext).ExecContext(ctx, tq, args)
		if err != nil {
			return nil, err
		}
		n, _ := r.RowsAffected()
		return result{rows: n}, nil
	}
	rows, err := cn.rawQuery(ctx, tq, args)
	if err != nil {
		return nil, err
	}
	res, err := readReturning(rows)
	if err != nil {
		return nil, err
	}
	// SQLite assigns max(rowid)+1 after an explicit id; keep the
	// identity sequence ahead of explicitly inserted ids the same way.
	if res.rows > 0 && ret != "ctid" {
		if m := reTarget.FindStringSubmatch(q); m != nil {
			target := pgmigrate.QuoteIdent(cn.c.schema) + "." + pgmigrate.QuoteIdent(bareName(m[1]))
			if err := cn.rawExec(ctx, `SELECT setval(pg_get_serial_sequence($1,$2), GREATEST((SELECT COALESCE(max(`+pgmigrate.QuoteIdent(ret)+`),0) FROM `+target+`), (SELECT last_value FROM pg_sequences WHERE schemaname=$3 AND sequencename=split_part(pg_get_serial_sequence($1,$2),'.',2)), 1))`, target, ret, cn.c.schema); err != nil {
				return nil, err
			}
		}
	}
	return res, nil
}

func readReturning(rows driver.Rows) (result, error) {
	defer rows.Close()
	res := result{}
	dest := make([]driver.Value, 1)
	for {
		if err := rows.Next(dest); err != nil {
			if err == io.EOF {
				break
			}
			return res, err
		}
		res.rows++
		switch id := dest[0].(type) {
		case int64:
			res.id = id
		case string: // ctid "(block,offset)"
			var blk, off int64
			if _, err := fmt.Sscanf(id, "(%d,%d)", &blk, &off); err == nil {
				res.id = blk<<16 | off
			}
		}
	}
	return res, nil
}

// ---- DDL ----

var (
	reCreateTable  = regexp.MustCompile(`(?is)^\s*CREATE\s+(TEMP\s+|TEMPORARY\s+)?TABLE\s+(IF\s+NOT\s+EXISTS\s+)?((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)`)
	reCreateIndex  = regexp.MustCompile(`(?is)^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+(IF\s+NOT\s+EXISTS\s+)?((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s+ON\s+((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)`)
	reAlterAdd     = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s+ADD\s+(COLUMN\s+)?`)
	reDropTable    = regexp.MustCompile(`(?is)^\s*DROP\s+TABLE\s+(IF\s+EXISTS\s+)?((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s*$`)
	reRenameTable  = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s+RENAME\s+TO\s+("?[A-Za-z_][A-Za-z0-9_]*"?)\s*$`)
	reRenameCol    = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s+RENAME\s+(?:COLUMN\s+)?("?[A-Za-z_][A-Za-z0-9_]*"?)\s+TO\s+("?[A-Za-z_][A-Za-z0-9_]*"?)\s*$`)
	reDropCol      = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s+DROP\s+(?:COLUMN\s+)?("?[A-Za-z_][A-Za-z0-9_]*"?)\s*$`)
	reCreateView   = regexp.MustCompile(`(?is)^\s*CREATE\s+VIEW\s+(IF\s+NOT\s+EXISTS\s+)?((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s+AS\s+(.*)$`)
	reDropView     = regexp.MustCompile(`(?is)^\s*DROP\s+VIEW\s+(IF\s+EXISTS\s+)?((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s*$`)
	reCreateTrig   = regexp.MustCompile(`(?is)^\s*CREATE\s+TRIGGER\s+(IF\s+NOT\s+EXISTS\s+)?("?[A-Za-z_][A-Za-z0-9_]*"?)\s+(BEFORE|AFTER|INSTEAD\s+OF)\s+(INSERT|UPDATE(?:\s+OF\s+[A-Za-z0-9_,\s"]+?)?|DELETE)\s+ON\s+((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s+(?:FOR\s+EACH\s+ROW\s+)?(?:WHEN\s+(.+?)\s+)?BEGIN\s+(.*?)\s*END\s*$`)
	reRaise        = regexp.MustCompile(`(?is)^\s*SELECT\s+RAISE\s*\(\s*(ABORT|FAIL|ROLLBACK)\s*,\s*'((?:[^']|'')*)'\s*\)\s*$`)
	reRaiseIgnore  = regexp.MustCompile(`(?is)^\s*SELECT\s+RAISE\s*\(\s*IGNORE\s*\)\s*$`)
	reDropTrig     = regexp.MustCompile(`(?is)^\s*DROP\s+TRIGGER\s+(IF\s+EXISTS\s+)?("?[A-Za-z_][A-Za-z0-9_]*"?)\s*$`)
	reAddGenerated = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s+ADD\s+(?:COLUMN\s+)?("?[A-Za-z_][A-Za-z0-9_]*"?)\s+([A-Za-z]+)\s+GENERATED\s+ALWAYS\s+AS\s*\((.*)\)\s*(?:VIRTUAL|STORED)?\s*$`)
	reDropIndex    = regexp.MustCompile(`(?is)^\s*DROP\s+INDEX\s+(IF\s+EXISTS\s+)?((?:main\.)?"?[A-Za-z_][A-Za-z0-9_]*"?)\s*$`)
)

func (cn *conn) ddl(ctx context.Context, q string) error {
	sh := cn.c.sh
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if err := sh.ensureLocked(ctx, cn); err != nil {
		return err
	}
	schema := cn.c.schema
	qs := pgmigrate.QuoteIdent(schema)
	before, err := sh.fingerprintLocked(ctx)
	if err != nil {
		return err
	}
	var pg []string
	switch {
	case reCreateTable.MatchString(q):
		m := reCreateTable.FindStringSubmatch(q)
		if m[1] != "" {
			return errors.New("pgcompat: TEMP tables are not supported on PostgreSQL")
		}
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		after, _ := sh.fingerprintLocked(ctx)
		if after == before {
			return nil // IF NOT EXISTS on an existing table
		}
		t, err := pgmigrate.Introspect(ctx, sh.conn, bareName(m[3]))
		if err != nil {
			sh.version = -1
			return err
		}
		pg = append(pg, pgmigrate.CreateTableDDL(schema, t))
		for _, fk := range pgmigrate.ForeignKeyDDL(schema, t) {
			pg = append(pg, fk.SQL)
		}
	case reCreateIndex.MatchString(q):
		m := reCreateIndex.FindStringSubmatch(q)
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		after, _ := sh.fingerprintLocked(ctx)
		if after == before {
			return nil
		}
		t, err := pgmigrate.Introspect(ctx, sh.conn, bareName(m[4]))
		if err != nil {
			sh.version = -1
			return err
		}
		name := bareName(m[3])
		for _, ix := range t.Indexes {
			if ix.Name == name {
				one := *t
				one.Indexes = []pgmigrate.Index{ix}
				pg = append(pg, pgmigrate.PostIndexDDL(schema, &one)...)
			}
		}
	case reAddGenerated.MatchString(q):
		// VIRTUAL generated column: PostgreSQL has STORED ones only; the
		// shadow keeps the SQLite form so the schema guards see it.
		m := reAddGenerated.FindStringSubmatch(q)
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		typ, err := pgmigrate.PGType(m[3])
		if err != nil {
			sh.version = -1
			return err
		}
		expr, err := cn.translate(m[4])
		if err != nil {
			sh.version = -1
			return err
		}
		pg = append(pg, fmt.Sprintf("ALTER TABLE %s.%s ADD COLUMN %s %s GENERATED ALWAYS AS (%s) STORED", qs, pgmigrate.QuoteIdent(bareName(m[1])), pgmigrate.QuoteIdent(bareName(m[2])), typ, expr))
	case reAlterAdd.MatchString(q):
		m := reAlterAdd.FindStringSubmatch(q)
		table := bareName(m[1])
		old, err := pgmigrate.Introspect(ctx, sh.conn, table)
		if err != nil {
			return err
		}
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		t, err := pgmigrate.Introspect(ctx, sh.conn, table)
		if err != nil {
			sh.version = -1
			return err
		}
		if len(t.Columns) != len(old.Columns)+1 {
			sh.version = -1
			return errors.New("pgcompat: ALTER TABLE ADD did not add exactly one column")
		}
		c := t.Columns[len(t.Columns)-1]
		def := fmt.Sprintf("ALTER TABLE %s.%s ADD COLUMN %s %s", qs, pgmigrate.QuoteIdent(table), pgmigrate.QuoteIdent(c.Name), c.PGType)
		if c.NotNull {
			def += " NOT NULL"
		}
		if c.Default.Valid {
			lit, err := pgmigrate.PGDefault(c.Default.String)
			if err != nil {
				sh.version = -1
				return err
			}
			def += " DEFAULT " + lit
		}
		pg = append(pg, def)
		for _, ck := range t.Checks[len(old.Checks):] {
			pg = append(pg, fmt.Sprintf("ALTER TABLE %s.%s ADD CHECK(%s)", qs, pgmigrate.QuoteIdent(table), ck))
		}
	case reRenameTable.MatchString(q):
		m := reRenameTable.FindStringSubmatch(q)
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		pg = append(pg, fmt.Sprintf("ALTER TABLE %s.%s RENAME TO %s", qs, pgmigrate.QuoteIdent(bareName(m[1])), pgmigrate.QuoteIdent(bareName(m[2]))))
	case reRenameCol.MatchString(q):
		m := reRenameCol.FindStringSubmatch(q)
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		pg = append(pg, fmt.Sprintf("ALTER TABLE %s.%s RENAME COLUMN %s TO %s", qs, pgmigrate.QuoteIdent(bareName(m[1])), pgmigrate.QuoteIdent(bareName(m[2])), pgmigrate.QuoteIdent(bareName(m[3]))))
	case reDropCol.MatchString(q):
		m := reDropCol.FindStringSubmatch(q)
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		pg = append(pg, fmt.Sprintf("ALTER TABLE %s.%s DROP COLUMN %s", qs, pgmigrate.QuoteIdent(bareName(m[1])), pgmigrate.QuoteIdent(bareName(m[2]))))
	case reCreateView.MatchString(q):
		m := reCreateView.FindStringSubmatch(q)
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		after, _ := sh.fingerprintLocked(ctx)
		if after == before {
			return nil
		}
		body, err := cn.translate(m[3])
		if err != nil {
			sh.version = -1
			return err
		}
		pg = append(pg, fmt.Sprintf("CREATE VIEW %s.%s AS %s", qs, pgmigrate.QuoteIdent(bareName(m[2])), body))
	case reDropView.MatchString(q):
		m := reDropView.FindStringSubmatch(q)
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		pg = append(pg, fmt.Sprintf("DROP VIEW IF EXISTS %s.%s", qs, pgmigrate.QuoteIdent(bareName(m[2]))))
	case reCreateTrig.MatchString(q):
		// The trigger body is translated statement by statement into a
		// plpgsql function: RAISE(ABORT|FAIL|ROLLBACK,'m') raises,
		// RAISE(IGNORE) skips the row, other SELECTs PERFORM, and
		// INSERT/UPDATE/DELETE run as translated SQL.
		m := reCreateTrig.FindStringSubmatch(q)
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		after, _ := sh.fingerprintLocked(ctx)
		if after == before {
			return nil
		}
		name, table := bareName(m[2]), bareName(m[5])
		timing := strings.ToUpper(strings.Join(strings.Fields(m[3]), " "))
		ev := strings.Fields(m[4])
		event := strings.ToUpper(ev[0])
		if len(ev) > 2 {
			event += " OF " + strings.Join(ev[2:], " ")
		}
		var body strings.Builder
		for _, st := range splitStatements(m[7]) {
			switch {
			case reRaise.MatchString(st):
				r := reRaise.FindStringSubmatch(st)
				// SQLite reports RAISE(ABORT) as SQLITE_CONSTRAINT; class 23
				// keeps it an integrity error on PostgreSQL too.
				body.WriteString("RAISE EXCEPTION USING ERRCODE = '23000', MESSAGE = '" + r[2] + "'; ")
			case reRaiseIgnore.MatchString(st):
				body.WriteString("RETURN NULL; ")
			default:
				tq, err := cn.translate(st)
				if err != nil {
					sh.version = -1
					return err
				}
				if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(tq)), "SELECT") {
					tq = "PERFORM " + strings.TrimSpace(tq)[len("SELECT"):]
				}
				body.WriteString(tq + "; ")
			}
		}
		fn := pgmigrate.QuoteIdent(schema) + "." + pgmigrate.QuoteIdent("ow_trg_"+name)
		pg = append(pg, "CREATE OR REPLACE FUNCTION "+fn+"() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN "+body.String()+"RETURN COALESCE(NEW, OLD); END $f$")
		when := ""
		if m[6] != "" {
			w, err := cn.translate(m[6])
			if err != nil {
				sh.version = -1
				return err
			}
			when = " WHEN (" + w + ")"
		}
		pg = append(pg, fmt.Sprintf("CREATE TRIGGER %s %s %s ON %s.%s FOR EACH ROW%s EXECUTE FUNCTION %s()",
			pgmigrate.QuoteIdent(name), timing, event, qs, pgmigrate.QuoteIdent(table), when, fn))
	case reDropTrig.MatchString(q):
		m := reDropTrig.FindStringSubmatch(q)
		name := bareName(m[2])
		var table string
		_ = sh.conn.QueryRowContext(ctx, "SELECT tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", name).Scan(&table)
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		if table != "" {
			pg = append(pg, fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON %s.%s", pgmigrate.QuoteIdent(name), qs, pgmigrate.QuoteIdent(table)),
				"DROP FUNCTION IF EXISTS "+qs+"."+pgmigrate.QuoteIdent("ow_trg_"+name)+"()")
		}
	case reTrigHead.MatchString(q):
		return errors.New("pgcompat: unsupported CREATE TRIGGER form")
	case reDropTable.MatchString(q):
		m := reDropTable.FindStringSubmatch(q)
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		pg = append(pg, fmt.Sprintf("DROP TABLE IF EXISTS %s.%s", qs, pgmigrate.QuoteIdent(bareName(m[2]))))
	case reDropIndex.MatchString(q):
		m := reDropIndex.FindStringSubmatch(q)
		if _, err := sh.conn.ExecContext(ctx, q); err != nil {
			return err
		}
		pg = append(pg, fmt.Sprintf("DROP INDEX IF EXISTS %s.%s", qs, pgmigrate.QuoteIdent(bareName(m[2]))))
	default:
		return fmt.Errorf("pgcompat: unsupported DDL")
	}
	for _, stmt := range pg {
		if err := cn.rawExec(ctx, stmt); err != nil {
			sh.version = -1
			return fmt.Errorf("pgcompat: %w", err)
		}
	}
	rows, err := cn.rawQuery(ctx, "INSERT INTO "+qs+"."+SchemaLog+"(sql) VALUES($1) RETURNING id", []driver.NamedValue{{Ordinal: 1, Value: q}})
	if err != nil {
		sh.version = -1
		return err
	}
	dest := make([]driver.Value, 1)
	if err := rows.Next(dest); err == nil {
		if id, ok := dest[0].(int64); ok {
			sh.version = id
		}
	}
	rows.Close()
	sh.meta = map[string]*pgmigrate.Table{}
	cn.ddlInTx = true
	return nil
}

// ---- shadow schema ----

type shadow struct {
	mu      sync.Mutex
	db      *sql.DB
	conn    *sql.Conn
	version int64
	meta    map[string]*pgmigrate.Table
}

func (s *shadow) invalidate() {
	s.mu.Lock()
	s.version = -1
	s.mu.Unlock()
}

func (s *shadow) ensureLocked(ctx context.Context, cn *conn) error {
	qs := pgmigrate.QuoteIdent(cn.c.schema) + "." + SchemaLog
	rows, err := cn.rawQuery(ctx, "SELECT COALESCE(max(id),0) FROM "+qs, nil)
	if err != nil {
		return err
	}
	dest := make([]driver.Value, 1)
	err = rows.Next(dest)
	rows.Close()
	if err != nil {
		return err
	}
	current, _ := dest[0].(int64)
	if s.conn != nil && current == s.version {
		return nil
	}
	if s.conn != nil {
		s.conn.Close()
		s.db.Close()
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	c, err := db.Conn(ctx)
	if err != nil {
		db.Close()
		return err
	}
	s.db, s.conn, s.meta = db, c, map[string]*pgmigrate.Table{}
	all, err := cn.rawQuery(ctx, "SELECT id,sql FROM "+qs+" ORDER BY id", nil)
	if err != nil {
		return err
	}
	defer all.Close()
	row := make([]driver.Value, 2)
	var maxID int64
	for {
		if err := all.Next(row); err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
		maxID, _ = row[0].(int64)
		text, _ := row[1].(string)
		if _, err := c.ExecContext(ctx, text); err != nil {
			s.version = -1
			return fmt.Errorf("pgcompat: replay schema log id %d: %w", maxID, err)
		}
	}
	s.version = maxID
	return nil
}

func (s *shadow) fingerprintLocked(ctx context.Context) (string, error) {
	rows, err := s.conn.QueryContext(ctx, "SELECT type||'|'||name||'|'||COALESCE(sql,'') FROM sqlite_master ORDER BY 1")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var x string
		rows.Scan(&x)
		b.WriteString(x)
		b.WriteByte('\n')
	}
	return b.String(), rows.Err()
}

func (s *shadow) table(ctx context.Context, cn *conn, name string) (*pgmigrate.Table, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLocked(ctx, cn); err != nil {
		return nil, err
	}
	if t, ok := s.meta[name]; ok {
		return t, nil
	}
	var n int
	if err := s.conn.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", name).Scan(&n); err != nil {
		return nil, err
	}
	if n == 0 {
		s.meta[name] = nil
		return nil, nil
	}
	t, err := pgmigrate.IntrospectSkipGenerated(ctx, s.conn, name)
	if err != nil {
		return nil, err
	}
	s.meta[name] = t
	return t, nil
}

func (s *shadow) query(ctx context.Context, cn *conn, q string, args []driver.NamedValue) (driver.Rows, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLocked(ctx, cn); err != nil {
		return nil, err
	}
	vals := make([]any, len(args))
	for i, a := range args {
		vals[i] = a.Value
	}
	rows, err := s.conn.QueryContext(ctx, q, vals...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := &memRows{cols: cols}
	for rows.Next() {
		v := make([]any, len(cols))
		p := make([]any, len(cols))
		for i := range v {
			p[i] = &v[i]
		}
		if err := rows.Scan(p...); err != nil {
			return nil, err
		}
		dv := make([]driver.Value, len(cols))
		for i := range v {
			dv[i] = v[i]
		}
		out.data = append(out.data, dv)
	}
	return out, rows.Err()
}
