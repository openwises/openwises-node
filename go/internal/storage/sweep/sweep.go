// Package sweep deletes expired rows of the durable TTL tables
// (storage.CentralCatalog entries with a Sweep predicate) from the
// customer accounts database. Decision 2026-11-08: authorization codes,
// DPoP proofs, rate-limit buckets, consents, enrollments and handoffs
// stay in the durable store (SQLite or PostgreSQL) with their expiry
// columns; the worker sweeps them. Every predicate is the purge the
// owning code already runs (or, for codes, the expiry every read
// already rejects), so a sweep never changes what a read returns.
package sweep

import (
	"context"
	"database/sql"
	"fmt"

	"openwises/platform/internal/storage"
)

// Run deletes expired rows in one writer transaction and returns the
// per-table counts. Tables that do not exist yet are skipped.
func Run(ctx context.Context, db *sql.DB, now int64) (map[string]int64, error) {
	c, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			c.ExecContext(context.Background(), "ROLLBACK")
		}
	}()
	out := map[string]int64{}
	for _, t := range storage.SweepTables(storage.DBAccounts) {
		var n int
		if err := c.QueryRowContext(ctx, `SELECT count(*) FROM main.sqlite_master WHERE type='table' AND name=?`, t.Name).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			continue
		}
		res, err := c.ExecContext(ctx, fmt.Sprintf(`DELETE FROM main.%q WHERE %s`, t.Name, t.Sweep), now)
		if err != nil {
			return nil, fmt.Errorf("sweep %s: %w", t.Name, err)
		}
		k, _ := res.RowsAffected()
		out[t.Name] = k
	}
	if _, err := c.ExecContext(ctx, "COMMIT"); err != nil {
		return nil, err
	}
	committed = true
	return out, nil
}
