// Package ops implements the cutoff core of platform/app/enforce.py using the
// existing instance schema. The caller owns admin authentication and scheduling.
// Restore/key creation, hooks, mail, usage and timer installation are not ported.
package ops

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/ide"
)

var (
	ErrUnavailable    = errors.New("enforcement adapter unavailable")
	ErrMissingUser    = errors.New("enforcement user not found")
	ErrInvited        = errors.New("invited users cannot be disconnected")
	ErrBindingChanged = errors.New("account binding changed; inspect before another enforcement attempt")
	ErrGatewayUnknown = errors.New("gateway removal failed or has an unknown result; key identifier retained")
	ErrAccountUnknown = errors.New("account lock failed or has an unknown result")
	ErrIDEUnknown     = errors.New("IDE stop failed or has an unknown result")
	ErrWriteUnknown   = errors.New("enforcement commit result unknown; inspect existing account before continuing")
)

// Gateway must remove only this exact key ID, idempotently. It must not search
// by name, create/restore a key, borrow another account, or retry an unknown call.
type Gateway interface {
	RemoveKey(context.Context, int64, string) error
}

// Accounts locks the existing bound OS account and cuts its SSH sessions. It
// must not provision an account or change another user's home/credentials.
type Accounts interface {
	LockUser(context.Context, int64, string) error
}

// IDE is directly satisfied by internal/ide.Service. No start/restart is used.
type IDE interface {
	StopExplicit(context.Context, int64) error
}

type Enforcer struct {
	DB       *sql.DB
	Gateway  Gateway
	Accounts Accounts
	IDE      IDE
	Now      func() time.Time
	locks    sync.Map
}
type Result struct {
	UserID                                                               int64
	MarkedInactive, KeyRemoved, SSHLocked, IDEStopped, Skipped, Complete bool
	OutcomeUnknown                                                       bool
}
type Outcome struct {
	Result Result
	Err    error
}
type binding struct {
	ID                       int64
	Username, Status, Reason string
	Expiry, Plan             sql.NullInt64
	Key                      sql.NullString
	SSH, HasIDE              bool
}
type reader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func read(ctx context.Context, db reader, id int64) (binding, error) {
	var b binding
	err := db.QueryRowContext(ctx, `SELECT u.id,u.username,u.status,u.reason,u.expires_at,u.plan_id,k.key_id,
 (COALESCE(u.ssh_access,0)!=0 OR COALESCE(p.ssh_access,0)!=0),
 EXISTS(SELECT 1 FROM ide_access i WHERE i.user_id=u.id)
 FROM users u LEFT JOIN plans p ON p.id=u.plan_id LEFT JOIN gateway_keys k ON k.user_id=u.id WHERE u.id=?`, id).
		Scan(&b.ID, &b.Username, &b.Status, &b.Reason, &b.Expiry, &b.Plan, &b.Key, &b.SSH, &b.HasIDE)
	if errors.Is(err, sql.ErrNoRows) {
		return b, ErrMissingUser
	}
	if err != nil {
		return b, err
	}
	if b.ID != id {
		return b, ErrBindingChanged
	}
	if _, err = ide.SystemUsername(b.Username); err != nil {
		return b, ErrBindingChanged
	}
	return b, nil
}
func (e *Enforcer) now() int64 {
	if e.Now != nil {
		return e.Now().Unix()
	}
	return time.Now().Unix()
}
func (e *Enforcer) fresh(ctx context.Context, want binding) error {
	got, err := read(ctx, e.DB, want.ID)
	if err != nil {
		return err
	}
	if got != want {
		return ErrBindingChanged
	}
	return nil
}
func (e *Enforcer) lock(id int64) func() {
	v, _ := e.locks.LoadOrStore(id, &sync.Mutex{})
	m := v.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}

// Suspend requires an already authenticated administrator decision. No caller
// supplied eligibility or key value is accepted; all operational facts are SQL.
func (e *Enforcer) Suspend(ctx context.Context, id int64, reason, actor string) (Result, error) {
	if strings.TrimSpace(actor) == "" || len(actor) > 256 || len(reason) > 4096 {
		return Result{UserID: id}, ErrBindingChanged
	}
	return e.disconnect(ctx, id, "suspended", reason, actor, false, false)
}

// ExpireDue rechecks every selected row before marking it expired. Each account
// is attempted once; one failure never prevents the next account's cutoff.
func (e *Enforcer) ExpireDue(ctx context.Context) ([]Outcome, error) {
	return e.batch(ctx, `SELECT id FROM users WHERE status='active' AND expires_at<=? ORDER BY id`, []any{e.now()}, false)
}

// ReassertRemoved is an explicit later reconciliation pass, not an immediate
// retry inside a failed call. Only off accounts with the same exact key ID are
// eligible. Removal must be idempotent; no paid/model request exists here.
func (e *Enforcer) ReassertRemoved(ctx context.Context) ([]Outcome, error) {
	return e.batch(ctx, `SELECT u.id FROM users u JOIN gateway_keys k ON k.user_id=u.id WHERE u.status IN ('expired','suspended') AND k.key_id IS NOT NULL ORDER BY u.id`, nil, true)
}
func (e *Enforcer) batch(ctx context.Context, query string, args []any, reassert bool) ([]Outcome, error) {
	if e.DB == nil {
		return nil, ErrUnavailable
	}
	rows, err := e.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	out := make([]Outcome, 0, len(ids))
	for _, id := range ids {
		if err = ctx.Err(); err != nil {
			return out, err
		}
		r, err := e.disconnect(ctx, id, "expired", "", "system", true, reassert)
		out = append(out, Outcome{r, err})
	}
	return out, nil
}
func (e *Enforcer) disconnect(ctx context.Context, id int64, status, reason, actor string, due, reassert bool) (result Result, err error) {
	result.UserID = id
	if e.DB == nil || id <= 0 {
		return result, ErrUnavailable
	}
	unlock := e.lock(id)
	defer unlock()
	b, err := read(ctx, e.DB, id)
	if err != nil {
		return result, err
	}
	if b.Status == "invited" {
		return result, ErrInvited
	}
	if reassert {
		if (b.Status != "expired" && b.Status != "suspended") || !b.Key.Valid {
			result.Skipped = true
			return result, nil
		}
		status, reason = b.Status, b.Reason
	} else if due && (b.Status != "active" || !b.Expiry.Valid || b.Expiry.Int64 > e.now()) {
		result.Skipped = true
		return result, nil
	}
	hasKey := b.Key.Valid && strings.TrimSpace(b.Key.String) != ""
	if (hasKey && e.Gateway == nil) || (b.SSH && e.Accounts == nil) || (b.HasIDE && e.IDE == nil) {
		return result, ErrUnavailable
	}
	// Commit local denial before external cutoff. This deliberate safety delta
	// from Python prevents an adapter failure from leaving local status active.
	tx, err := e.DB.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	current, err := read(ctx, tx, id)
	if err != nil {
		return result, err
	}
	if current != b {
		return result, ErrBindingChanged
	}
	if _, err = tx.ExecContext(ctx, `UPDATE users SET status=?,reason=? WHERE id=?`, status, reason, id); err != nil {
		return result, err
	}
	if b.Status == "active" || b.Status != status {
		action := "user.expire"
		if status == "suspended" {
			action = "user.suspend"
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(actor,action,target,detail,created_at) VALUES(?,?,?,?,?)`, actor, action, b.Username, reason, e.now()); err != nil {
			return result, err
		}
	}
	if err = tx.Commit(); err != nil {
		result.OutcomeUnknown = true
		return result, ErrWriteUnknown
	}
	b.Status, b.Reason = status, reason
	result.MarkedInactive = true
	var failures []error
	if hasKey {
		if err = e.fresh(ctx, b); err != nil {
			return result, err
		}
		if err = e.Gateway.RemoveKey(ctx, id, b.Key.String); err != nil {
			result.OutcomeUnknown = true
			failures = append(failures, ErrGatewayUnknown)
		} else {
			result.KeyRemoved = true
			// Never clear a newly replaced key or a restored/renamed account.
			tx, err = e.DB.BeginTx(ctx, nil)
			if err != nil {
				return result, err
			}
			current, err = read(ctx, tx, id)
			if err == nil && current != b {
				err = ErrBindingChanged
			}
			if err == nil {
				var changed sql.Result
				changed, err = tx.ExecContext(ctx, `UPDATE gateway_keys SET key_id=NULL,updated_at=? WHERE user_id=? AND key_id=?`, e.now(), id, b.Key.String)
				if err == nil {
					var n int64
					n, err = changed.RowsAffected()
					if err == nil && n != 1 {
						err = ErrBindingChanged
					}
				}
			}
			if err != nil {
				tx.Rollback()
				return result, err
			}
			if err = tx.Commit(); err != nil {
				result.OutcomeUnknown = true
				return result, ErrWriteUnknown
			}
			b.Key = sql.NullString{}
		}
	}
	if b.SSH {
		if err = e.fresh(ctx, b); err != nil {
			return result, errors.Join(append(failures, err)...)
		}
		if err = e.Accounts.LockUser(ctx, id, b.Username); err != nil {
			result.OutcomeUnknown = true
			failures = append(failures, ErrAccountUnknown)
		} else {
			result.SSHLocked = true
		}
	}
	if b.HasIDE {
		if err = e.fresh(ctx, b); err != nil {
			return result, errors.Join(append(failures, err)...)
		}
		if err = e.IDE.StopExplicit(ctx, id); err != nil {
			result.OutcomeUnknown = true
			failures = append(failures, ErrIDEUnknown)
		} else {
			result.IDEStopped = true
		}
	}
	if err = e.fresh(ctx, b); err != nil {
		failures = append(failures, err)
	}
	result.Complete = len(failures) == 0
	return result, errors.Join(failures...)
}
