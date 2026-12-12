package instanceweb

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
)

// node_tables.go — the node's own tables (central marketplace, 2026-11-11):
// market_plans (plans managed on the main site, node_config.go),
// market_accounts (main-site accounts linked to node users, node_signin.go),
// market_seats and market_nonces (main-site seats and the admin sign-in
// nonces, market.go / admin_sso.go). No Python release ever created them,
// and in schema mode verify the web runs no DDL at request time, so on a
// node in verify mode they never appeared: the main site's plan sync and
// main-site seats failed until they were created by hand (the pilot,
// 2026-11-11).
//
// EnsureNodeTables is the bootstrap: the service runs it once at start,
// before the store opens, over its own plain connection. It only ever
// runs these additive CREATE TABLE IF NOT EXISTS statements, in both
// schema modes; every other schema change stays refused in verify mode
// (schema_guard.go).

const (
	marketSeatsSchema = `CREATE TABLE IF NOT EXISTS market_seats(seat_ref TEXT PRIMARY KEY,buyer_ref TEXT NOT NULL,user_id INTEGER NOT NULL,
secret TEXT NOT NULL,created_at INTEGER NOT NULL)`
	marketNoncesSchema = `CREATE TABLE IF NOT EXISTS market_nonces(nonce TEXT PRIMARY KEY,expires_at INTEGER NOT NULL)`
)

// NodeTables lists the node tables (name, DDL) the bootstrap creates.
var NodeTables = [][2]string{
	{"market_plans", MarketPlansSchema},
	{"market_seats", marketSeatsSchema},
	{"market_nonces", marketNoncesSchema},
	{"market_accounts", marketAccountsSchema},
}

// EnsureNodeTables creates the missing node tables in the existing
// platform DB at dbPath and returns the names it created. It never
// creates the database itself.
func EnsureNodeTables(ctx context.Context, dbPath string) ([]string, error) {
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: dbPath}).EscapedPath()+"?_pragma=busy_timeout(30000)&_pragma=journal_mode(WAL)&mode=rw")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var created []string
	for _, t := range NodeTables {
		var n int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", t[0]).Scan(&n); err != nil {
			return created, fmt.Errorf("instance: node tables: %w", err)
		}
		if n > 0 {
			if err := ensureNodeColumns(ctx, db, t[0]); err != nil {
				return created, err
			}
			continue
		}
		if _, err := db.ExecContext(ctx, t[1]); err != nil {
			return created, fmt.Errorf("instance: node tables: create %s: %w", t[0], err)
		}
		created = append(created, t[0])
	}
	return created, nil
}

// nodeColumns were added to node tables after they were first created.
var nodeColumns = map[string][][2]string{
	"market_plans": {{"max_seats", "INTEGER NOT NULL DEFAULT 0"}, {"limits_pct", "TEXT NOT NULL DEFAULT ''"}},
}

func ensureNodeColumns(ctx context.Context, db *sql.DB, table string) error {
	for _, c := range nodeColumns[table] {
		var n int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM pragma_table_info(?) WHERE name=?", table, c[0]).Scan(&n); err != nil {
			return fmt.Errorf("instance: node tables: %w", err)
		}
		if n == 0 {
			if _, err := db.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN "+c[0]+" "+c[1]); err != nil {
				return fmt.Errorf("instance: node tables: add %s.%s: %w", table, c[0], err)
			}
		}
	}
	return nil
}
