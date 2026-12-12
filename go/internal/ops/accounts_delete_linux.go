//go:build linux

package ops

// accounts_delete_linux.go — seat expiry day 30 (owner 2026-11-12): the
// root worker deletes the Linux account and home of a main-site seat
// user whose 30-day file retention has ended. The worker re-checks the
// rule itself from the read-only instance DB, so the web process cannot
// make it delete anything else:
//
//   - the DB user (id, username) exists, status 'expired';
//   - the username is a main-site seat user (mk_<12 hex>) bound in
//     market_seats, and no seat-less local user (never the operator's own users);
//   - users.expires_at + SeatRetentionSeconds <= now.
//
// Admin delete (owner 2026-11-12): the web marks the user row status
// 'deleting' before it asks; the worker accepts exactly that row (same id
// and username, AdminDeleteAllowed), so an admin-deleted user's workspace
// goes too, and nothing else.
//
// Steps: stop and disable the user's code-server@u_<name> unit, kill the
// account's processes, `userdel --remove` (home and mail spool), confirm
// the account is gone. An account already absent is success (idempotent).

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/user"
	"regexp"
	"time"

	"openwises/platform/internal/ide"
	"openwises/platform/internal/sharedws"
)

// SeatRetentionSeconds is how long an expired seat's files are kept.
const SeatRetentionSeconds = 30 * 86400

// ErrAccountDeleteRule: the user does not qualify for deletion.
var ErrAccountDeleteRule = errors.New("account delete: not an expired main-site seat past its 30-day retention")

var marketUserRe = regexp.MustCompile(`^mk_[0-9a-f]{12}$`)

// AccountDeleteResult is the metadata of one delete.
type AccountDeleteResult struct {
	UserID                       int64
	IDEStopAttempted, IDEStopped bool
	Absent, KillAttempted, Gone  bool
	DeleteAttempted, DeleteOK    bool
	Complete                     bool
}

func (AccountDeleteResult) String() string     { return "OpenWisesAccountDeleteResult(metadata)" }
func (r AccountDeleteResult) GoString() string { return r.String() }

// SeatDeleteAllowed checks the deletion rule against db at now.
func SeatDeleteAllowed(ctx context.Context, db *sql.DB, id int64, name string, now int64) error {
	if !marketUserRe.MatchString(name) {
		return ErrAccountDeleteRule
	}
	var dbName, status string
	var exp sql.NullInt64
	if e := db.QueryRowContext(ctx, `SELECT username,status,expires_at FROM main.users WHERE id=?`, id).Scan(&dbName, &status, &exp); e != nil {
		return ErrAccountDeleteRule
	}
	if dbName != name || status != "expired" || !exp.Valid || exp.Int64+SeatRetentionSeconds > now {
		return ErrAccountDeleteRule
	}
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM main.market_seats WHERE user_id=?`, id).Scan(&n); e != nil || n == 0 {
		return ErrAccountDeleteRule
	}
	return nil
}

// AdminDeleteAllowed: the admin delete marked this exact row 'deleting'.
func AdminDeleteAllowed(ctx context.Context, db *sql.DB, id int64, name string) error {
	if _, e := ide.SystemUsername(name); e != nil {
		return ErrAccountDeleteRule
	}
	var dbName, status string
	if e := db.QueryRowContext(ctx, `SELECT username,status FROM main.users WHERE id=?`, id).Scan(&dbName, &status); e != nil {
		return ErrAccountDeleteRule
	}
	if dbName != name || status != "deleting" {
		return ErrAccountDeleteRule
	}
	return nil
}

// DeleteAllowed is either rule: an admin delete, or seat retention ended.
func DeleteAllowed(ctx context.Context, db *sql.DB, id int64, name string, now int64) error {
	if AdminDeleteAllowed(ctx, db, id, name) == nil {
		return nil
	}
	return SeatDeleteAllowed(ctx, db, id, name, now)
}

// DeleteSeatAccount removes the Linux account and home of an expired
// main-site seat user (rules above). now is the wall clock.
func (a *AccountLocker) DeleteSeatAccount(ctx context.Context, id int64, name string, now func() time.Time) (AccountDeleteResult, error) {
	result := AccountDeleteResult{UserID: id}
	if a == nil || a.db == nil || a.runner == nil || a.lookup == nil || a.effectiveUID == nil || id <= 0 || now == nil {
		return result, ErrUnavailable
	}
	if e := DeleteAllowed(ctx, a.db, id, name, now().Unix()); e != nil {
		return result, e
	}
	sys, e := ide.SystemUsername(name)
	if e != nil {
		return result, ErrAccountDeleteRule
	}
	if a.effectiveUID() != 0 {
		return result, ErrAccountLockPermission
	}
	// The web IDE first: a unit left enabled restarts against a missing
	// account. Disabling a unit that is not enabled changes nothing.
	result.IDEStopAttempted = true
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	_, e = a.runner.Run(callCtx, "/usr/bin/systemctl", "disable", "--now", "code-server@"+sys+".service")
	cancel()
	result.IDEStopped = e == nil
	v, e := a.lookup(sys)
	if e != nil {
		var missing user.UnknownUserError
		if errors.As(e, &missing) {
			result.Absent, result.Gone, result.Complete = true, true, true
			return result, nil
		}
		return result, ErrAccountLockBinding
	}
	if v.name != sys || v.uid <= 0 {
		return result, ErrAccountLockBinding
	}
	// Shared workspace: ~/workspace may be a bind mount of the account
	// directory. Unmount first, or userdel --remove walks into the files of
	// the other seats of the account.
	key, e := buyerKeyOf(ctx, a.db, id)
	if e != nil {
		return result, ErrAccountLockBinding
	}
	result.KillAttempted = true
	callCtx, cancel = context.WithTimeout(ctx, 15*time.Second)
	_, _ = a.runner.Run(callCtx, "/usr/bin/pkill", "-KILL", "-u", sys)
	cancel()
	if key != "" {
		// One home per account (1.0.44): the account home is never the
		// directory userdel removes; a seat that holds it gets a private
		// home first and the account home is parked (root, 0700).
		home, e := a.parkAccountHome(ctx, key, v)
		if e != nil {
			return result, ErrAccountLockPartial
		}
		v.home = home
	}
	if e = sharedws.Detach(v.home); e != nil {
		return result, ErrAccountLockPartial
	}
	result.DeleteAttempted = true
	callCtx, cancel = context.WithTimeout(ctx, 60*time.Second)
	_, e = a.runner.Run(callCtx, "/usr/sbin/userdel", "--remove", sys)
	cancel()
	result.DeleteOK = e == nil
	if _, e := a.lookup(sys); e != nil {
		var missing user.UnknownUserError
		result.Gone = errors.As(e, &missing)
	}
	// The home must be gone too (userdel --remove).
	if _, e := os.Lstat(v.home); result.Gone && v.home != "/" && !errors.Is(e, os.ErrNotExist) {
		result.Gone = false
	}
	result.Complete = result.Gone
	if !result.Complete {
		return result, ErrAccountLockPartial
	}
	if key != "" {
		if e := a.releaseIfLast(ctx, key, id); e != nil {
			return result, ErrAccountLockPartial
		}
	}
	return result, nil
}
