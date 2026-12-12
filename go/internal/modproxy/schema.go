package modproxy

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"openwises/platform/internal/aiaccess"
)

// SchemaMode selects what the proxy does with the platform DB schema at start.
type SchemaMode string

const (
	// SchemaVerify (the default) runs no DDL. It checks with read-only
	// queries (sqlite_master, PRAGMA table_info/index_list/index_info, and
	// EXPLAIN of every statement the proxy issues) that everything the proxy
	// needs exists exactly as created, and fails naming what is missing.
	SchemaVerify SchemaMode = "verify"
	// SchemaCreate is the Python behaviour (CREATE TABLE/INDEX IF NOT
	// EXISTS at startup), for fresh installs only.
	SchemaCreate SchemaMode = "create"
)

// ParseSchemaMode validates --schema / MODPROXY_SCHEMA ("" means verify).
func ParseSchemaMode(s string) (SchemaMode, error) {
	switch SchemaMode(strings.ToLower(strings.TrimSpace(s))) {
	case "", SchemaVerify:
		return SchemaVerify, nil
	case SchemaCreate:
		return SchemaCreate, nil
	}
	return "", fmt.Errorf("modproxy: invalid schema mode %q (want verify or create)", s)
}

// ownedTables are created by the proxy (ModerationSchema, PromptAuditSchema)
// and must match those definitions column for column and index for index.
var ownedTables = []string{"moderation_events", "request_audit_records", "review_events"}

// consumedStatements are the statements the proxy runs against tables owned
// by the platform; each must prepare (EXPLAIN never executes it).
func consumedStatements(cfg Config) map[string]string {
	m := map[string]string{
		"identity index (gateway_keys/users/plans)":    keySQL,
		"account authority (users/plans/gateway_keys)": aiaccess.ReadSQL,
		"kv_store read": "SELECT value FROM kv_store WHERE key=?",
		"kv_store write (seat errors, IDE diagnostics)": "INSERT INTO kv_store (key, value, updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
		"moderation_events insert":                      "INSERT INTO moderation_events (created_at, user_id, key_fp, path, model, score, categories, rules, blocked, mode, snippet) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
		"request_audit_records insert":                  "INSERT INTO request_audit_records(created_at,user_id,model,path,session_fp,text_enc,truncated) VALUES(?,?,?,?,?,?,?)",
		"request_audit_records purge":                   "DELETE FROM request_audit_records WHERE created_at<?",
		"review_events insert":                          "INSERT INTO review_events(created_at,user_id,kind,model,score,rules,blocked,mode) VALUES(?,?,?,?,?,?,?,?)",
	}
	return m
}

type querier interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

func rowsText(ctx context.Context, q querier, query string) ([]string, error) {
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		parts := make([]string, len(vals))
		for i, v := range vals {
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			parts[i] = fmt.Sprintf("%v", v)
		}
		out = append(out, strings.Join(parts, "|"))
	}
	return out, rows.Err()
}

type tableShape struct {
	columns []string            // PRAGMA table_info rows
	indexes map[string][]string // name -> index_list row + index_info rows
}

func describe(ctx context.Context, q querier, table string) (tableShape, error) {
	s := tableShape{indexes: map[string][]string{}}
	var err error
	if s.columns, err = rowsText(ctx, q, "PRAGMA table_info("+table+")"); err != nil {
		return s, err
	}
	list, err := rowsText(ctx, q, "PRAGMA index_list("+table+")")
	if err != nil {
		return s, err
	}
	for _, row := range list {
		f := strings.Split(row, "|") // seq|name|unique|origin|partial
		info, err := rowsText(ctx, q, "PRAGMA index_info("+f[1]+")")
		if err != nil {
			return s, err
		}
		s.indexes[f[1]] = append([]string{strings.Join(f[2:], "|")}, info...)
	}
	return s, nil
}

func colName(row string) string { return strings.Split(row, "|")[1] }

// referenceShapes builds the owned tables from the create-mode schema in a
// private in-memory database.
func referenceShapes(ctx context.Context) (map[string]tableShape, error) {
	mem, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer mem.Close()
	conn, err := mem.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	for _, stmt := range strings.Split(ModerationSchema+";"+PromptAuditSchema, ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return nil, err
		}
	}
	out := map[string]tableShape{}
	for _, t := range ownedTables {
		if out[t], err = describe(ctx, conn, t); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// VerifySchema checks the live schema read-only. The error lists every
// missing or different object.
func VerifySchema(ctx context.Context, db *sql.DB, cfg Config) error {
	ref, err := referenceShapes(ctx)
	if err != nil {
		return fmt.Errorf("modproxy: schema reference unavailable: %v", err)
	}
	var problems []string
	for _, t := range ownedTables {
		got, err := describe(ctx, db, t)
		if err != nil {
			return fmt.Errorf("modproxy: schema check failed: %v", err)
		}
		want := ref[t]
		if len(got.columns) == 0 {
			problems = append(problems, "missing table "+t)
			continue
		}
		have := map[string]string{}
		for _, c := range got.columns {
			have[colName(c)] = c
		}
		for _, c := range want.columns {
			switch g, ok := have[colName(c)]; {
			case !ok:
				problems = append(problems, fmt.Sprintf("missing column %s.%s", t, colName(c)))
			case g != c:
				problems = append(problems, fmt.Sprintf("column %s.%s differs (have %s, want %s)", t, colName(c), g, c))
			}
		}
		if strings.Join(got.columns, ";") != strings.Join(want.columns, ";") && len(problems) == 0 {
			problems = append(problems, fmt.Sprintf("table %s has a different column layout", t))
		}
		for name, w := range want.indexes {
			g, ok := got.indexes[name]
			switch {
			case !ok:
				problems = append(problems, "missing index "+name+" on "+t)
			case strings.Join(g, ";") != strings.Join(w, ";"):
				problems = append(problems, "index "+name+" on "+t+" differs")
			}
		}
	}
	for what, stmt := range consumedStatements(cfg) {
		args := make([]any, strings.Count(stmt, "?"))
		rows, err := db.QueryContext(ctx, "EXPLAIN "+stmt, args...)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", what, err))
			continue
		}
		rows.Close()
	}
	if len(problems) > 0 {
		sortStrings(problems)
		return fmt.Errorf("modproxy: platform DB schema check failed (schema mode verify, no changes made): %s",
			strings.Join(problems, "; "))
	}
	return nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// Prepare applies the schema mode before serving: verify checks read-only and
// returns an error naming what is missing; create runs Startup (Python's
// CREATE ... IF NOT EXISTS).
func (p *Proxy) Prepare(ctx context.Context, mode SchemaMode) error {
	if mode == SchemaCreate {
		p.Startup(ctx)
		return nil
	}
	return VerifySchema(ctx, p.db, p.cfg)
}
