package ops

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const UsageEvery = time.Hour

var (
	ErrUsageRead          = errors.New("usage snapshot: gateway observation failed")
	ErrUsageIncomplete    = errors.New("usage snapshot: incomplete gateway observation")
	ErrUsageBinding       = errors.New("usage snapshot: current account or key changed")
	ErrUsageStore         = errors.New("usage snapshot: storage failed")
	ErrUsageCommitUnknown = errors.New("usage snapshot: commit result unknown; inspect before another attempt")
)

// UsageWindow carries gateway observation data, never billing/fee/FX authority.
// Nil numeric values are unknown and must not become a zero-cost observation.
// CostUsed retains the existing REAL snapshot schema; it is not a money ledger.
type UsageWindow struct {
	Period, Window string
	TokensUsed     *int64
	CostUsed       *float64
}

// UsageReader reads only the exact currently assigned gateway key identifier.
// It must not recreate keys, infer another account, or issue model requests.
type UsageReader interface {
	Usage(context.Context, string) ([]UsageWindow, error)
}

type UsageRecorder struct {
	DB      *sql.DB
	Gateway UsageReader
	Now     func() time.Time
	mu      sync.Mutex
}

type UsageSnapshotResult struct {
	UserID                  int64
	RowsWritten             int
	Skipped, OutcomeUnknown bool
}
type UsageSnapshotOutcome struct {
	Result UsageSnapshotResult
	Err    error
}
type usageCandidate struct {
	id   int64
	key  string
	last sql.NullInt64
}

func usageDue(last sql.NullInt64, now int64, force bool) bool {
	return force || !last.Valid || last.Int64 == 0 || now-last.Int64 >= int64(UsageEvery/time.Second)
}

// SnapshotUsage ports enforce.py snapshot_usage. The caller owns scheduling;
// construction starts no timer, client or background work. Force is for an
// explicit operator snapshot, not a retry after an uncertain commit.
func (r *UsageRecorder) SnapshotUsage(ctx context.Context, force bool) ([]UsageSnapshotOutcome, error) {
	if r == nil || r.DB == nil || r.Gateway == nil {
		return nil, ErrUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().Unix()
	if r.Now != nil {
		now = r.Now().Unix()
	}
	rows, e := r.DB.QueryContext(ctx, `SELECT u.id,k.key_id,(SELECT MAX(recorded_at) FROM usage_snapshots s WHERE s.user_id=u.id) FROM users u JOIN gateway_keys k ON k.user_id=u.id WHERE u.status='active' AND k.key_id IS NOT NULL ORDER BY u.id`)
	if e != nil {
		return nil, ErrUsageStore
	}
	var candidates []usageCandidate
	for rows.Next() {
		var c usageCandidate
		if e = rows.Scan(&c.id, &c.key, &c.last); e != nil {
			rows.Close()
			return nil, ErrUsageStore
		}
		candidates = append(candidates, c)
	}
	e = rows.Err()
	closeErr := rows.Close()
	if e != nil || closeErr != nil {
		return nil, ErrUsageStore
	}
	out := make([]UsageSnapshotOutcome, 0, len(candidates))
	for _, c := range candidates {
		if e = ctx.Err(); e != nil {
			return out, e
		}
		result := UsageSnapshotResult{UserID: c.id}
		if !usageDue(c.last, now, force) {
			result.Skipped = true
			out = append(out, UsageSnapshotOutcome{Result: result})
			continue
		}
		result, e = r.snapshotOne(ctx, c, now, force)
		out = append(out, UsageSnapshotOutcome{Result: result, Err: e})
	}
	return out, nil
}

func (r *UsageRecorder) snapshotOne(ctx context.Context, c usageCandidate, now int64, force bool) (UsageSnapshotResult, error) {
	result := UsageSnapshotResult{UserID: c.id}
	if c.id <= 0 || strings.TrimSpace(c.key) == "" {
		return result, ErrUsageBinding
	}
	var beforeStatus string
	var beforeKey sql.NullString
	var beforeLast sql.NullInt64
	e := r.DB.QueryRowContext(ctx, `SELECT u.status,k.key_id,(SELECT MAX(recorded_at) FROM usage_snapshots s WHERE s.user_id=u.id) FROM users u LEFT JOIN gateway_keys k ON k.user_id=u.id WHERE u.id=?`, c.id).Scan(&beforeStatus, &beforeKey, &beforeLast)
	if errors.Is(e, sql.ErrNoRows) {
		return result, ErrUsageBinding
	}
	if e != nil {
		return result, ErrUsageStore
	}
	if beforeStatus != "active" || !beforeKey.Valid || beforeKey.String != c.key {
		return result, ErrUsageBinding
	}
	if !usageDue(beforeLast, now, force) {
		result.Skipped = true
		return result, nil
	}
	observed, e := r.Gateway.Usage(ctx, c.key)
	if e != nil {
		return result, ErrUsageRead
	}
	if len(observed) == 0 {
		return result, ErrUsageIncomplete
	}
	for _, window := range observed {
		label := window.Period
		if label == "" {
			label = window.Window
		}
		if strings.TrimSpace(label) == "" || len(label) > 128 || !utf8.ValidString(label) || strings.IndexFunc(label, func(v rune) bool { return v < 32 || v == 127 }) >= 0 || window.TokensUsed == nil || *window.TokensUsed < 0 || window.CostUsed == nil || math.IsNaN(*window.CostUsed) || math.IsInf(*window.CostUsed, 0) || *window.CostUsed < 0 {
			return result, ErrUsageIncomplete
		}
	}
	if e = ctx.Err(); e != nil {
		return result, e
	}
	tx, e := r.DB.BeginTx(ctx, nil)
	if e != nil {
		return result, ErrUsageStore
	}
	defer tx.Rollback()
	var status string
	var key sql.NullString
	var last sql.NullInt64
	e = tx.QueryRowContext(ctx, `SELECT u.status,k.key_id,(SELECT MAX(recorded_at) FROM usage_snapshots s WHERE s.user_id=u.id) FROM users u LEFT JOIN gateway_keys k ON k.user_id=u.id WHERE u.id=?`, c.id).Scan(&status, &key, &last)
	if errors.Is(e, sql.ErrNoRows) {
		return result, ErrUsageBinding
	}
	if e != nil {
		return result, ErrUsageStore
	}
	if status != "active" || !key.Valid || key.String != c.key {
		return result, ErrUsageBinding
	}
	// An overlapping recorder may already have committed while the gateway
	// read was in flight. Recheck the interval inside the write transaction.
	if !usageDue(last, now, force) {
		result.Skipped = true
		return result, nil
	}
	for _, window := range observed {
		label := window.Period
		if label == "" {
			label = window.Window
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO usage_snapshots(user_id,window,tokens_used,cost_used,recorded_at) VALUES(?,?,?,?,?)`, c.id, label, *window.TokensUsed, *window.CostUsed, now); e != nil {
			return result, ErrUsageStore
		}
	}
	if e = tx.Commit(); e != nil {
		result.OutcomeUnknown = true
		return result, ErrUsageCommitUnknown
	}
	result.RowsWritten = len(observed)
	return result, nil
}
