package instanceweb

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// Node user ids are never reused (owner 2026-11-20): a deleted user's id may
// still be named by the centre, gateway keys, ledgers or audit records, so a
// new user must never inherit it. users.id is a plain INTEGER PRIMARY KEY
// (SQLite hands out max(id)+1 again after the newest user is deleted), so the
// node keeps a high-water mark of every id it has ever issued.
const usrIDHighWaterDDL = `CREATE TABLE IF NOT EXISTS user_id_high_water (
    k INTEGER PRIMARY KEY CHECK (k = 1),
    last INTEGER NOT NULL
)`

// usrIDHighWater returns the mark, creating and seeding it on first use. On a
// node upgraded from a release without the mark, the seed is the largest id in
// users or in any user_id column that still holds rows of deleted users.
func usrIDHighWater(ctx context.Context, c *sql.Conn) (int64, error) {
	if _, err := c.ExecContext(ctx, usrIDHighWaterDDL); err != nil {
		return 0, err
	}
	var last int64
	err := c.QueryRowContext(ctx, "SELECT last FROM user_id_high_water WHERE k=1").Scan(&last)
	if err == nil {
		return last, nil
	}
	if err != sql.ErrNoRows {
		return 0, err
	}
	seed, err := usrIDSeed(ctx, c)
	if err != nil {
		return 0, err
	}
	if _, err := c.ExecContext(ctx, "INSERT INTO user_id_high_water(k,last) VALUES(1,?)", seed); err != nil {
		return 0, err
	}
	return seed, nil
}

func usrIDSeed(ctx context.Context, c *sql.Conn) (int64, error) {
	var seed int64
	if err := c.QueryRowContext(ctx, "SELECT COALESCE(MAX(id),0) FROM users").Scan(&seed); err != nil {
		return 0, err
	}
	rows, err := c.QueryContext(ctx, "SELECT m.name FROM sqlite_master m JOIN pragma_table_info(m.name) p WHERE m.type='table' AND p.name='user_id'")
	if err != nil {
		return 0, err
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return 0, err
		}
		tables = append(tables, name)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, table := range tables {
		quoted := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
		var m sql.NullInt64
		if err := c.QueryRowContext(ctx, fmt.Sprintf("SELECT MAX(user_id) FROM %s WHERE typeof(user_id)='integer'", quoted)).Scan(&m); err != nil {
			return 0, err
		}
		if m.Valid && m.Int64 > seed {
			seed = m.Int64
		}
	}
	return seed, nil
}

// usrNextUserID reserves the next never-used user id inside the caller's
// transaction.
func usrNextUserID(ctx context.Context, c *sql.Conn) (int64, error) {
	last, err := usrIDHighWater(ctx, c)
	if err != nil {
		return 0, err
	}
	var maxID int64
	if err := c.QueryRowContext(ctx, "SELECT COALESCE(MAX(id),0) FROM users").Scan(&maxID); err != nil {
		return 0, err
	}
	if maxID > last {
		last = maxID
	}
	next := last + 1
	if _, err := c.ExecContext(ctx, "UPDATE user_id_high_water SET last=? WHERE k=1", next); err != nil {
		return 0, err
	}
	return next, nil
}

// usrNoteUserID raises the mark to an id about to be deleted (a user created
// before the mark existed).
func usrNoteUserID(ctx context.Context, c *sql.Conn, uid int64) error {
	if _, err := usrIDHighWater(ctx, c); err != nil {
		return err
	}
	_, err := c.ExecContext(ctx, "UPDATE user_id_high_water SET last=? WHERE k=1 AND last<?", uid, uid)
	return err
}
