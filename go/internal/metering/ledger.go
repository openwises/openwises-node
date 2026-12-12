package metering

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Schema is the ledger table in the platform database. One row per upstream
// response; request_id is the upstream response id when known.
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS metering_ledger (
    request_id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    model TEXT NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    cache_read_tokens INTEGER NOT NULL,
    cache_write_5m_tokens INTEGER NOT NULL,
    cache_write_1h_tokens INTEGER NOT NULL,
    cost_micros INTEGER NOT NULL,
    final INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    status INTEGER NOT NULL,
    created_at INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS metering_ledger_user_time ON metering_ledger(user_id, created_at)`,
}

// Outcomes of a metered request.
const (
	OutcomeComplete  = "complete"       // the upstream finished the response
	OutcomeCancelled = "cancelled"      // the client went away mid-response
	OutcomeCut       = "limit_cut"      // stopped by the dollar limit mid-stream
	OutcomeUpstream  = "upstream_error" // the gateway/upstream answered an error
	OutcomeFailed    = "failed"         // no response, or the response broke off
)

// Entry is one ledger row.
type Entry struct {
	RequestID string
	UserID    int64
	Model     string
	Usage     Usage
	Cost      int64 // micro-dollars
	Final     bool  // false: counts include an estimate
	Outcome   string
	Status    int
	At        time.Time
}

// Ledger stores entries in the platform database.
type Ledger struct{ DB *sql.DB }

// EnsureSchema creates the ledger table when missing.
func (l Ledger) EnsureSchema(ctx context.Context) error {
	for _, q := range Schema {
		if _, err := l.DB.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// Record stores e once per request id: a repeated record of the same
// response never adds a second charge. A final record replaces an earlier
// estimate; between two estimates (or two finals) the larger cost stays.
// It returns the cost added to the user's spend by this call (which may be
// negative when a final record corrects a higher estimate).
func (l Ledger) Record(ctx context.Context, e Entry) (int64, error) {
	// BEGIN IMMEDIATE takes the write lock up front (waiting out the busy
	// timeout), so the read-then-write below never fails on a lock upgrade
	// when concurrent requests finish together.
	tx, err := l.DB.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Close()
	if _, err := tx.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return 0, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = tx.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		}
	}()
	commit := func() error {
		_, err := tx.ExecContext(ctx, "COMMIT")
		committed = err == nil
		return err
	}
	var prevCost int64
	var prevFinal int
	var prevUser int64
	err = tx.QueryRowContext(ctx, `SELECT cost_micros, final, user_id FROM metering_ledger WHERE request_id=?`, e.RequestID).
		Scan(&prevCost, &prevFinal, &prevUser)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return 0, err
	default:
		if prevUser != e.UserID {
			return 0, errors.New("metering: request id recorded for another user")
		}
		replace := (e.Final && prevFinal == 0) || (e.Final == (prevFinal == 1) && e.Cost > prevCost)
		if !replace {
			return 0, commit()
		}
	}
	final := 0
	if e.Final {
		final = 1
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO metering_ledger(request_id,user_id,model,input_tokens,output_tokens,
cache_read_tokens,cache_write_5m_tokens,cache_write_1h_tokens,cost_micros,final,outcome,status,created_at)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(request_id) DO UPDATE SET model=excluded.model,
input_tokens=excluded.input_tokens,output_tokens=excluded.output_tokens,cache_read_tokens=excluded.cache_read_tokens,
cache_write_5m_tokens=excluded.cache_write_5m_tokens,cache_write_1h_tokens=excluded.cache_write_1h_tokens,
cost_micros=excluded.cost_micros,final=excluded.final,outcome=excluded.outcome,status=excluded.status`,
		e.RequestID, e.UserID, e.Model, e.Usage.Input, e.Usage.Output, e.Usage.CacheRead, e.Usage.CacheWrite5m,
		e.Usage.CacheWrite1h, e.Cost, final, e.Outcome, e.Status, e.At.Unix())
	if err != nil {
		return 0, err
	}
	return e.Cost - prevCost, commit()
}

// Spent is the user's recorded spend since since (micro-dollars) and the
// time of the oldest row in that range (zero when none).
func (l Ledger) Spent(ctx context.Context, uid int64, since time.Time) (int64, time.Time, error) {
	var sum sql.NullInt64
	var oldest sql.NullInt64
	err := l.DB.QueryRowContext(ctx, `SELECT SUM(cost_micros), MIN(created_at) FROM metering_ledger
WHERE user_id=? AND created_at>? AND cost_micros>0`, uid, since.Unix()).Scan(&sum, &oldest)
	if err != nil {
		return 0, time.Time{}, err
	}
	var t time.Time
	if oldest.Valid {
		t = time.Unix(oldest.Int64, 0)
	}
	return sum.Int64, t, nil
}

// Entries lists a user's rows, newest first.
func (l Ledger) Entries(ctx context.Context, uid int64, limit int) ([]Entry, error) {
	rows, err := l.DB.QueryContext(ctx, `SELECT request_id,model,input_tokens,output_tokens,cache_read_tokens,
cache_write_5m_tokens,cache_write_1h_tokens,cost_micros,final,outcome,status,created_at FROM metering_ledger
WHERE user_id=? ORDER BY created_at DESC, rowid DESC LIMIT ?`, uid, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		e := Entry{UserID: uid}
		var final int
		var at int64
		if err := rows.Scan(&e.RequestID, &e.Model, &e.Usage.Input, &e.Usage.Output, &e.Usage.CacheRead,
			&e.Usage.CacheWrite5m, &e.Usage.CacheWrite1h, &e.Cost, &final, &e.Outcome, &e.Status, &at); err != nil {
			return nil, err
		}
		e.Final, e.At = final == 1, time.Unix(at, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}
