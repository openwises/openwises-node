//go:build linux

package ops

// ops_sharedws_linux.go — one workspace per buyer account per node (
// 2026-12-06). The root worker reads the seat's buyer_ref itself from the
// read-only instance DB (market_seats), so the web cannot choose another
// account's directory. See internal/sharedws.

import (
	"context"
	"database/sql"
	"errors"
	"os/user"
	"strconv"
	"time"

	"openwises/platform/internal/ide"
	"openwises/platform/internal/sharedws"
)

// ErrSharedWorkspaceRule: the user is not a live main-site seat user.
var ErrSharedWorkspaceRule = errors.New("shared workspace: not a main-site seat user")

// SharedWorkspaceResult is the metadata of one attach.
type SharedWorkspaceResult struct {
	UserID   int64
	Attached bool
	Legacy   bool // node-local user without a buyer: private workspace kept
}

func (SharedWorkspaceResult) String() string     { return "OpenWisesSharedWorkspaceResult(metadata)" }
func (r SharedWorkspaceResult) GoString() string { return r.String() }

// buyerKeyOf is the account key of a seat user (latest market seat).
func buyerKeyOf(ctx context.Context, db *sql.DB, id int64) (string, error) {
	var ref string
	e := db.QueryRowContext(ctx, `SELECT buyer_ref FROM main.market_seats WHERE user_id=? ORDER BY created_at DESC LIMIT 1`, id).Scan(&ref)
	if errors.Is(e, sql.ErrNoRows) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	key, e := sharedws.Key(ref)
	if e != nil {
		return "", nil // not a centre ref: private workspace (Detach still runs on delete)
	}
	return key, nil
}

// AttachSharedWorkspace joins a seat user to its account workspace (merge
// on first attach, bind mount every time; the web calls it after provision
// and for every seat user when it starts, which re-mounts after a reboot).
func (a *AccountLocker) AttachSharedWorkspace(ctx context.Context, id int64, name string, log func(string)) (SharedWorkspaceResult, error) {
	result := SharedWorkspaceResult{UserID: id}
	if a == nil || a.db == nil || a.runner == nil || a.lookup == nil || a.effectiveUID == nil || id <= 0 {
		return result, ErrUnavailable
	}
	if !marketUserRe.MatchString(name) {
		return result, ErrSharedWorkspaceRule
	}
	var dbName, status string
	if e := a.db.QueryRowContext(ctx, `SELECT username,status FROM main.users WHERE id=?`, id).Scan(&dbName, &status); e != nil || dbName != name || status == "deleting" {
		return result, ErrSharedWorkspaceRule
	}
	key, e := buyerKeyOf(ctx, a.db, id)
	if e != nil {
		return result, ErrSharedWorkspaceRule
	}
	if key == "" {
		result.Legacy = true
		return result, nil
	}
	if a.effectiveUID() != 0 {
		return result, ErrAccountLockPermission
	}
	sys, e := ide.SystemUsername(name)
	if e != nil {
		return result, ErrSharedWorkspaceRule
	}
	v, e := a.lookup(sys)
	if e != nil || v.name != sys || v.uid <= 0 {
		return result, ErrAccountLockBinding
	}
	fs := &sharedws.FS{Runner: a.runner, Log: log}
	if e = fs.Attach(ctx, key, sharedws.Seat{SysUser: sys, UID: v.uid, GID: v.gid, Home: v.home, Tag: name[3:9]}); e != nil {
		return result, e
	}
	gid, e := groupID(sharedws.GroupName(key))
	if e == nil {
		_ = fs.Heal(fs.Dir(key), gid)
	}
	result.Attached = true
	return result, nil
}

// SharedWSHealWindow is how far back ws-heal looks (3 quick passes).
const SharedWSHealWindow = 90 * time.Second

// HealSharedWorkspace re-applies the shared shape (group rw) to the seat's
// account directory: agents may chmod 600 or move files in from /tmp.
func (a *AccountLocker) HealSharedWorkspace(ctx context.Context, id int64, name string, log func(string)) (SharedWorkspaceResult, error) {
	result := SharedWorkspaceResult{UserID: id}
	if a == nil || a.db == nil || id <= 0 || !marketUserRe.MatchString(name) {
		return result, ErrSharedWorkspaceRule
	}
	key, e := buyerKeyOf(ctx, a.db, id)
	if e != nil || key == "" {
		result.Legacy = key == ""
		return result, e
	}
	if a.effectiveUID() != 0 {
		return result, ErrAccountLockPermission
	}
	gid, e := groupID(sharedws.GroupName(key))
	if e != nil {
		return result, nil // not attached yet
	}
	fs := &sharedws.FS{Runner: a.runner, Log: log}
	// Quick pass (every SharedWSHealEvery for accounts with 2+ seats): only
	// what changed lately; the 120 s attach pass heals the whole tree.
	return result, fs.HealChanged(fs.Dir(key), gid, time.Now().Add(-SharedWSHealWindow))
}

func groupID(name string) (int, error) {
	g, e := user.LookupGroup(name)
	if e != nil {
		return 0, e
	}
	return strconv.Atoi(g.Gid)
}

// releaseIfLast removes the account directory and group when no other seat
// user of the account still has an OS account (each one is deleted only
// after its own 30-day retention, so the last one carries the rule).
func (a *AccountLocker) releaseIfLast(ctx context.Context, key string, deletedID int64) error {
	rows, e := a.db.QueryContext(ctx, `SELECT DISTINCT u.username FROM main.market_seats m JOIN main.users u ON u.id=m.user_id
WHERE m.buyer_ref IN (SELECT buyer_ref FROM main.market_seats WHERE user_id=?) AND m.user_id<>?`, deletedID, deletedID)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if rows.Scan(&n) != nil {
			return ErrAccountLockBinding
		}
		sys, e := ide.SystemUsername(n)
		if e != nil {
			continue
		}
		if _, e := a.lookup(sys); e == nil {
			return nil // another seat of the account is still on the node
		}
	}
	if rows.Err() != nil {
		return rows.Err()
	}
	// the account home goes with the account's last seat (its workspace
	// mount first, then the tree, the old-path symlinks and the state)
	if e := a.releaseAccountHome(key); e != nil {
		return e
	}
	return (&sharedws.FS{Runner: a.runner}).Release(ctx, key)
}
