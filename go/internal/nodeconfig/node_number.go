package nodeconfig

// node_number.go — every node's permanent number (Kris 2026-11-21: nodes
// are shown as 「城市 · 国家 #123」). A number is assigned once, at the
// node's first claim or, as a fallback, on the first read that needs it;
// it is never reused: rows of node_numbers are never deleted, also not
// when the node is removed. EnsureNodeNumbers backfills existing nodes in
// creation order (first heartbeat, then instance id).
//
// Writers on the accounts store are serialised (SQLite: one writer;
// PostgreSQL through pgcompat: the per-schema writer lock), so
// max(node_no)+1 inside one INSERT … SELECT cannot hand out a number
// twice; node_no is UNIQUE as a second guard and a lost race retries.

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
)

// NodeNumberSchema is the DDL of the permanent node numbers.
const NodeNumberSchema = `CREATE TABLE IF NOT EXISTS node_numbers(instance_id TEXT PRIMARY KEY,node_no INTEGER NOT NULL UNIQUE,assigned_at INTEGER NOT NULL)`

// NodeNumberStore is what assigning needs (*sql.DB, *sql.Tx, *sql.Conn).
type NodeNumberStore interface {
	Querier
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// assignNodeNumber gives instanceID the next number unless it has one.
func assignNodeNumber(ctx context.Context, q NodeNumberStore, instanceID string, now int64) error {
	_, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO node_numbers(instance_id,node_no,assigned_at) SELECT ?,COALESCE(MAX(node_no),0)+1,? FROM node_numbers`, instanceID, now)
	return err
}

// EnsureNodeNumbers creates the table and numbers every known node that
// has none: bindings and registrations, ordered by their first heartbeat
// (none = after all others), then instance id. Idempotent.
func EnsureNodeNumbers(ctx context.Context, db *sql.DB, now int64) error {
	if _, err := db.ExecContext(ctx, NodeNumberSchema); err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx, `SELECT u.instance_id,(SELECT MIN(r.last_issued_at) FROM instance_registrations r WHERE r.instance_id=u.instance_id)
FROM (SELECT instance_id FROM license_authority_bindings UNION SELECT instance_id FROM instance_registrations) u
WHERE u.instance_id NOT IN (SELECT instance_id FROM node_numbers)`)
	if err != nil {
		if isMissingTable(err) {
			return nil
		}
		return err
	}
	type node struct {
		id    string
		first int64
		seen  bool
	}
	var todo []node
	for rows.Next() {
		var n node
		var first sql.NullInt64
		if err := rows.Scan(&n.id, &first); err != nil {
			rows.Close()
			return err
		}
		n.first, n.seen = first.Int64, first.Valid && first.Int64 > 0
		if strings.TrimSpace(n.id) != "" {
			todo = append(todo, n)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	sortNodes := func(a, b node) bool {
		if a.seen != b.seen {
			return a.seen
		}
		if a.first != b.first {
			return a.first < b.first
		}
		return a.id < b.id
	}
	for i := 1; i < len(todo); i++ {
		for j := i; j > 0 && sortNodes(todo[j], todo[j-1]); j-- {
			todo[j], todo[j-1] = todo[j-1], todo[j]
		}
	}
	if len(todo) == 0 {
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, n := range todo {
		if err := assignNodeNumber(ctx, tx, n.id, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// NodeNumber is instanceID's number, assigned now when it has none.
func NodeNumber(ctx context.Context, q NodeNumberStore, instanceID string, now int64) (int64, error) {
	if strings.TrimSpace(instanceID) == "" {
		return 0, errors.New("nodeconfig: empty instance id")
	}
	var n int64
	for attempt := 0; attempt < 5; attempt++ {
		err := q.QueryRowContext(ctx, `SELECT node_no FROM node_numbers WHERE instance_id=?`, instanceID).Scan(&n)
		if err == nil {
			return n, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		if err := assignNodeNumber(ctx, q, instanceID, now); err != nil && !isUniqueViolation(err) {
			return 0, err
		}
	}
	return 0, errors.New("nodeconfig: node number not assigned")
}

// NodeNumbers reads the numbers of ids (read only; a node without one,
// or a store without the table, is missing from the map).
func NodeNumbers(ctx context.Context, q Querier, ids []string) (map[string]int64, error) {
	out := map[string]int64{}
	for _, id := range ids {
		if _, done := out[id]; done || id == "" {
			continue
		}
		var n int64
		err := q.QueryRowContext(ctx, `SELECT node_no FROM node_numbers WHERE instance_id=?`, id).Scan(&n)
		switch {
		case err == nil:
			out[id] = n
		case errors.Is(err, sql.ErrNoRows):
		case isMissingTable(err):
			return out, nil
		default:
			return out, err
		}
	}
	return out, nil
}

// FormatNodeNumber is "#123" ("" for 0 = no number).
func FormatNodeNumber(n int64) string {
	if n <= 0 {
		return ""
	}
	return "#" + strconv.FormatInt(n, 10)
}

func isUniqueViolation(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "unique") || strings.Contains(s, "duplicate key")
}
