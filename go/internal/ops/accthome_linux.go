//go:build linux

package ops

// accthome_linux.go — one home per buyer account per node (2026-12-11, node
// 1.0.43; see internal/accthome). The root worker reads the account and the
// newest active seat itself from the read-only instance DB, so the web
// cannot point a seat at another account's home. It runs at the start of
// every ws-attach (after provisioning, then every 120 s for each active
// seat), before the workspace is attached.

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"

	"openwises/platform/internal/accthome"
	"openwises/platform/internal/ide"
	"openwises/platform/internal/sharedws"
)

// AccountHomeResult is the metadata of one account home pass.
type AccountHomeResult struct {
	UserID int64
	Legacy bool // node-local user without a buyer: private home kept
	accthome.Result
}

func (AccountHomeResult) String() string     { return "OpenWisesAccountHomeResult(metadata)" }
func (r AccountHomeResult) GoString() string { return r.String() }

// accountHome* point tests at a private tree (empty = the real paths).
var (
	accountHomeRoot    string
	accountHomeState   string
	accountHomeSetHome func(ctx context.Context, sysUser, home string) error
)

func accountSeat(v lockAccount) accthome.Seat {
	return accthome.Seat{SysUser: v.name, UID: v.uid, GID: v.gid, Home: v.home}
}

func (a *AccountLocker) homeManager(log func(string)) *accthome.Manager {
	return &accthome.Manager{HomeRoot: accountHomeRoot, StateRoot: accountHomeState, SetHome: accountHomeSetHome,
		Runner: a.runner, Log: log, Mounted: sharedws.Mounted,
		Lookup: func(sys string) (accthome.Seat, bool) {
			v, e := a.lookup(sys)
			if e != nil || v.name != sys || v.uid <= 0 {
				return accthome.Seat{}, false
			}
			return accountSeat(v), true
		}}
}

// newestActiveSeat is the OS account of the newest active seat user of the
// buyer account of user id (by the user's newest market seat), and that
// seat's creation time.
func (a *AccountLocker) newestActiveSeat(ctx context.Context, id int64) (lockAccount, int64, error) {
	rows, e := a.db.QueryContext(ctx, `SELECT u.username, MAX(m.created_at) AS c FROM main.market_seats m JOIN main.users u ON u.id=m.user_id
WHERE u.status=? AND m.buyer_ref=(SELECT buyer_ref FROM main.market_seats WHERE user_id=? ORDER BY created_at DESC LIMIT 1)
GROUP BY u.id ORDER BY c DESC, u.id DESC`, "active", id)
	if e != nil {
		return lockAccount{}, 0, e
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		var c sql.NullInt64
		if rows.Scan(&n, &c) != nil {
			return lockAccount{}, 0, ErrAccountLockBinding
		}
		sys, e := ide.SystemUsername(n)
		if e != nil || !marketUserRe.MatchString(n) {
			continue
		}
		if v, e := a.lookup(sys); e == nil && v.name == sys && v.uid > 0 {
			return v, c.Int64, nil
		}
	}
	return lockAccount{}, 0, rows.Err()
}

// endedSeatHomes counts the ENDED seats of the account of user id whose own
// homes are still on the node (not merged into the account home; an older
// seat that is still active keeps working in its own home and is not counted).
func (a *AccountLocker) endedSeatHomes(ctx context.Context, id int64) int {
	rows, e := a.db.QueryContext(ctx, `SELECT DISTINCT u.username FROM main.market_seats m JOIN main.users u ON u.id=m.user_id
WHERE u.status<>? AND m.user_id<>? AND m.buyer_ref IN (SELECT buyer_ref FROM main.market_seats WHERE user_id=?)`, "active", id, id)
	if e != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var name string
		if rows.Scan(&name) != nil {
			return n
		}
		sys, e := ide.SystemUsername(name)
		if e != nil {
			continue
		}
		v, e := a.lookup(sys)
		if e != nil || accthome.IsAccountHome(accountHomeRoot, v.home) {
			continue
		}
		if info, e := os.Lstat(v.home); e == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			n++
		}
	}
	return n
}

// AttachAccountHome applies the account home rule to one active seat user:
// the newest active seat of the account holds /home/owah_<key> (adopted
// from its own home the first time, taken over from the previous seat
// later); any other seat keeps a private home.
func (a *AccountLocker) AttachAccountHome(ctx context.Context, id int64, name string, log func(string)) (AccountHomeResult, error) {
	result := AccountHomeResult{UserID: id}
	if a == nil || a.db == nil || a.runner == nil || a.lookup == nil || a.effectiveUID == nil || id <= 0 {
		return result, ErrUnavailable
	}
	if !marketUserRe.MatchString(name) {
		return result, ErrSharedWorkspaceRule
	}
	var dbName, status string
	if e := a.db.QueryRowContext(ctx, `SELECT username,status FROM main.users WHERE id=?`, id).Scan(&dbName, &status); e != nil || dbName != name || status != "active" {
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
	newest, created, e := a.newestActiveSeat(ctx, id)
	if e != nil || newest.name == "" {
		return result, ErrAccountLockBinding
	}
	mgr := a.homeManager(log)
	older := a.endedSeatHomes(ctx, id)
	seat := accountSeat(v)
	if newest.name == sys {
		seat.CreatedAt = created
	}
	result.Result, e = mgr.Ensure(ctx, key, seat, newest.name == sys, older)
	return result, e
}

// parkAccountHome runs before a seat's OS account is deleted: the account
// home is never the directory userdel removes. It returns the seat's home
// as userdel will see it.
func (a *AccountLocker) parkAccountHome(ctx context.Context, key string, v lockAccount) (string, error) {
	mgr := a.homeManager(nil)
	home, e := mgr.Park(ctx, key, accountSeat(v))
	if e != nil {
		return "", e
	}
	again, e := a.lookup(v.name)
	if e != nil || again.home != home || accthome.IsAccountHome(accountHomeRoot, again.home) || filepath.Clean(again.home) == mgr.Dir(key) {
		return "", errors.New("account home: seat home not private")
	}
	return home, nil
}

// releaseAccountHome removes the account home when the last seat of the
// account left the node (its workspace mount goes first).
func (a *AccountLocker) releaseAccountHome(key string) error {
	mgr := a.homeManager(nil)
	st, e := mgr.Load(key)
	if e != nil {
		return e
	}
	if st == nil {
		return nil
	}
	if e := sharedws.Detach(mgr.Dir(key)); e != nil {
		return e
	}
	return mgr.Release(key)
}
