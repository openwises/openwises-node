package instanceweb

import (
	"context"
	"strconv"
	"strings"
	"sync"
)

// Lock order for admin suspend / enforce.disconnect.
//
// Default (ops worker off): Python's order, unchanged — remove key, lock
// the OS account, then mark the user inactive.
//
// Ops worker on: mark-then-lock. The worker's account locker only accepts
// accounts already marked expired/suspended, so the status (and key
// removal) are committed first and the worker lock runs after. A refused or
// unknown lock is recorded in the audit (user.ssh.lock_pending), shown with
// the admin flash, and remembered in kv ops_lock_pending_<uid> so the next
// reassert pass (RunCheckAll) retries it. The kv store is an existing table;
// no schema change.

const wireLockPendingPrefix = "ops_lock_pending_"

var (
	wireLockMu    sync.Mutex
	wireLockOrder = map[*App]bool{}
)

func setWireMarkThenLock(a *App, on bool) {
	wireLockMu.Lock()
	defer wireLockMu.Unlock()
	if on {
		wireLockOrder[a] = true
	} else {
		delete(wireLockOrder, a)
	}
}

func wireMarkThenLock(a *App) bool {
	wireLockMu.Lock()
	defer wireLockMu.Unlock()
	return wireLockOrder[a]
}

// wireLockNote carries a deferred-lock result from the disconnect path to
// the admin route's flash.
type wireLockNote struct{ text string }
type wireLockNoteKey struct{}

func (n *wireLockNote) flash(lang string) string {
	if lang == "en" {
		return "SSH lock not completed (" + n.text + "); the reassert pass will retry it."
	}
	return "SSH 锁定未完成（" + n.text + "），复核任务会重试。"
}

// wireLockAfterMark runs the deferred lock for a user whose inactive status
// is already committed.
func (a *App) wireLockAfterMark(ctx context.Context, uid int64, username, actor string) error {
	key := wireLockPendingPrefix + strconv.FormatInt(uid, 10)
	err := a.usrHost().LockUser(ctx, username)
	if err == nil {
		if _, ok, _ := a.Store.KVGet(ctx, key); ok {
			_, derr := a.Store.DB.ExecContext(ctx, "DELETE FROM kv_store WHERE key=?", key)
			return derr
		}
		return nil
	}
	if note, ok := ctx.Value(wireLockNoteKey{}).(*wireLockNote); ok && note != nil {
		note.text = err.Error()
	}
	if kerr := a.Store.KVSet(ctx, key, username, a.nowUnix()); kerr != nil {
		return kerr
	}
	return a.audit(ctx, nil, actor, "user.ssh.lock_pending", username, "SSH 中断失败："+err.Error()+" · 将由复核重试")
}

// RetryPendingLocks is the reassert step for deferred locks: every user in
// kv ops_lock_pending_* that is still suspended/expired is locked again;
// success clears the marker and is audited (user.ssh.locked). Users that are
// active again (restored) or gone simply drop the marker.
func RetryPendingLocks(ctx context.Context, a *App) (done, pending int, err error) {
	rows, err := a.Store.Rows(ctx, "SELECT key FROM kv_store WHERE key LIKE ? ORDER BY key", wireLockPendingPrefix+"%")
	if err != nil {
		return 0, 0, err
	}
	for _, r := range rows {
		key := pyStr(r["key"])
		uid, perr := strconv.ParseInt(strings.TrimPrefix(key, wireLockPendingPrefix), 10, 64)
		if perr != nil {
			continue
		}
		u, err := a.Store.Row(ctx, "SELECT username, status FROM users WHERE id=?", uid)
		if err != nil {
			return done, pending, err
		}
		if u == nil || (pyStr(u["status"]) != "suspended" && pyStr(u["status"]) != "expired") {
			if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM kv_store WHERE key=?", key); err != nil {
				return done, pending, err
			}
			continue
		}
		name := pyStr(u["username"])
		if err := a.usrHost().LockUser(ctx, name); err != nil {
			pending++
			a.logf("instance: deferred account lock for user %d still pending: %v", uid, err)
			continue
		}
		if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM kv_store WHERE key=?", key); err != nil {
			return done, pending, err
		}
		if err := a.audit(ctx, nil, "system", "user.ssh.locked", name, "deferred SSH lock completed by the reassert pass"); err != nil {
			return done, pending, err
		}
		done++
	}
	return done, pending, nil
}
