//go:build linux

package ops

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"openwises/platform/internal/ide"
)

var (
	ErrAccountLockBinding    = errors.New("account cutoff: current off-account or OS binding changed")
	ErrAccountLockPermission = errors.New("account cutoff: existing root execution permission required")
	ErrAccountLockPartial    = errors.New("account cutoff: one or more cleanup operations failed or are unconfirmed")
)

type lockAccount struct {
	name, home string
	uid, gid   int
}
type lockAccountBinding struct {
	id           int64
	name, status string
	expiry       sql.NullInt64
}

// AccountLocker implements Enforcer.Accounts for already-existing OS accounts.
// It grants no permission and creates no account/sudo rule. NewAccountLocker
// executes nothing; nil runner selects the real fixed command executor.
type AccountLocker struct {
	db           *sql.DB
	runner       ide.Runner
	lookup       func(string) (lockAccount, error)
	effectiveUID func() int
	locks        sync.Map
}

func NewAccountLocker(db *sql.DB, runner ide.Runner) *AccountLocker {
	if runner == nil {
		runner = ide.ExecRunner{}
	}
	return &AccountLocker{db: db, runner: runner, lookup: lookupLockAccount, effectiveUID: os.Geteuid}
}
func (*AccountLocker) String() string     { return "OpenWisesAccountLocker(server_dependencies)" }
func (a *AccountLocker) GoString() string { return a.String() }
func lookupLockAccount(name string) (lockAccount, error) {
	v, e := user.Lookup(name)
	if e != nil {
		return lockAccount{}, e
	}
	uid, e := strconv.Atoi(v.Uid)
	if e != nil {
		return lockAccount{}, ErrAccountLockBinding
	}
	gid, e := strconv.Atoi(v.Gid)
	if e != nil {
		return lockAccount{}, ErrAccountLockBinding
	}
	return lockAccount{v.Username, v.HomeDir, uid, gid}, nil
}

type AccountLockResult struct {
	UserID                                  int64
	Absent                                  bool
	KillAttempted, KillCommandSucceeded     bool
	ExpireAttempted, ExpireCommandSucceeded bool
	KeyRemovalAttempted, KeysAbsent         bool
	Complete, OutcomeUnknown                bool
}

func (AccountLockResult) String() string     { return "OpenWisesAccountLockResult(metadata)" }
func (r AccountLockResult) GoString() string { return r.String() }

// LockUser is the existing enforcement interface. A nil result means the
// idempotent fixed cleanup commands reported success, not proof of OS isolation.
func (a *AccountLocker) LockUser(ctx context.Context, id int64, name string) error {
	_, e := a.Lock(ctx, id, name)
	return e
}
func (a *AccountLocker) binding(ctx context.Context, id int64, name string) (lockAccountBinding, error) {
	var b lockAccountBinding
	if a == nil || a.db == nil || a.runner == nil || a.lookup == nil || a.effectiveUID == nil || id <= 0 {
		return b, ErrUnavailable
	}
	if _, e := ide.SystemUsername(name); e != nil {
		return b, ErrAccountLockBinding
	}
	e := a.db.QueryRowContext(ctx, `SELECT id,username,status,expires_at FROM main.users WHERE id=?`, id).Scan(&b.id, &b.name, &b.status, &b.expiry)
	if e != nil || b.id != id || b.name != name || (b.status != "expired" && b.status != "suspended") {
		return b, ErrAccountLockBinding
	}
	return b, nil
}

// Open the actual existing home from / without following a component symlink.
// No credentials are read. The final home is private and belongs to this UID.
func lockAccountHome(v lockAccount) (*os.File, error) {
	if v.uid <= 0 || v.gid < 0 || !filepath.IsAbs(v.home) || filepath.Clean(v.home) != v.home || v.home == "/" {
		return nil, ErrAccountLockBinding
	}
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrAccountLockBinding
	}
	current := os.NewFile(uintptr(fd), "account-home-anchor")
	parts := strings.Split(strings.TrimPrefix(v.home, "/"), "/")
	for i, part := range parts {
		next, e := syscall.Openat(int(current.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		current.Close()
		if e != nil {
			return nil, ErrAccountLockBinding
		}
		current = os.NewFile(uintptr(next), "bound-account-directory")
		info, e := current.Stat()
		if e != nil {
			current.Close()
			return nil, ErrAccountLockBinding
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || (int(st.Uid) != 0 && int(st.Uid) != v.uid) || (info.Mode().Perm()&0022 != 0 && !(i < len(parts)-1 && int(st.Uid) == 0 && info.Mode()&os.ModeSticky != 0)) {
			current.Close()
			return nil, ErrAccountLockBinding
		}
		if i == len(parts)-1 && (int(st.Uid) != v.uid || int(st.Gid) != v.gid || info.Mode().Perm() != 0700) {
			current.Close()
			return nil, ErrAccountLockBinding
		}
	}
	return current, nil
}
func (a *AccountLocker) fresh(ctx context.Context, b lockAccountBinding, osAccount lockAccount, home *os.File) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if a.effectiveUID() != 0 {
		return ErrAccountLockPermission
	}
	current, e := a.binding(ctx, b.id, b.name)
	if e != nil || current != b {
		return ErrAccountLockBinding
	}
	found, e := a.lookup(osAccount.name)
	if e != nil || found != osAccount {
		return ErrAccountLockBinding
	}
	again, e := lockAccountHome(found)
	if e != nil {
		return ErrAccountLockBinding
	}
	defer again.Close()
	x, e := home.Stat()
	if e != nil {
		return ErrAccountLockBinding
	}
	y, e := again.Stat()
	if e != nil || !os.SameFile(x, y) {
		return ErrAccountLockBinding
	}
	return nil
}
func accountKillNoProcesses(e error) bool {
	var c interface{ ExitCode() int }
	return errors.As(e, &c) && c.ExitCode() == 1
}

// removeAuthorizedKey only unlinks this fixed directory-entry name. A file
// symlink is unlinked itself (never its target); a directory symlink is refused.
// No recursive rm, key-content read, permission repair or other path is used.
func removeAuthorizedKey(home *os.File, v lockAccount) (bool, error) {
	fd, e := syscall.Openat(int(home.Fd()), ".ssh", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e == syscall.ENOENT {
		return true, nil
	}
	if e != nil {
		return false, ErrAccountLockPartial
	}
	ssh := os.NewFile(uintptr(fd), "account-ssh-directory")
	defer ssh.Close()
	info, e := ssh.Stat()
	if e != nil {
		return false, ErrAccountLockPartial
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != v.uid || int(st.Gid) != v.gid || info.Mode().Perm() != 0700 {
		return false, ErrAccountLockPartial
	}
	if e = syscall.Unlinkat(fd, "authorized_keys"); e != nil && e != syscall.ENOENT {
		return false, ErrAccountLockPartial
	}
	if e == nil {
		if e = ssh.Sync(); e != nil {
			return false, ErrAccountLockPartial
		}
	}
	var key unix.Stat_t
	if e = unix.Fstatat(fd, "authorized_keys", &key, unix.AT_SYMLINK_NOFOLLOW); e != unix.ENOENT {
		return false, ErrAccountLockPartial
	}
	fresh, e := syscall.Openat(int(home.Fd()), ".ssh", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return false, ErrAccountLockPartial
	}
	other := os.NewFile(uintptr(fresh), "current-account-ssh-directory")
	defer other.Close()
	now, e := other.Stat()
	if e != nil || !os.SameFile(info, now) {
		return false, ErrAccountLockPartial
	}
	return true, nil
}

// Lock preserves the source order: kill processes, expire the existing account,
// remove its SSH key. Command failures do not skip later cleanup, but fresh
// account/binding changes stop further effects. There is no restore/auto-retry.
func (a *AccountLocker) Lock(ctx context.Context, id int64, name string) (AccountLockResult, error) {
	result := AccountLockResult{UserID: id}
	b, e := a.binding(ctx, id, name)
	if e != nil {
		return result, e
	}
	m, _ := a.locks.LoadOrStore(id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()
	b, e = a.binding(ctx, id, name)
	if e != nil {
		return result, e
	}
	sys, _ := ide.SystemUsername(name)
	v, e := a.lookup(sys)
	if e != nil {
		var missing user.UnknownUserError
		if errors.As(e, &missing) {
			result.Absent = true
			result.Complete = true
			return result, nil
		}
		return result, ErrAccountLockBinding
	}
	if v.name != sys || v.uid <= 0 || v.gid < 0 {
		return result, ErrAccountLockBinding
	}
	if a.effectiveUID() != 0 {
		return result, ErrAccountLockPermission
	}
	home, e := lockAccountHome(v)
	if e != nil {
		return result, e
	}
	defer home.Close()
	if e = a.fresh(ctx, b, v, home); e != nil {
		return result, e
	}
	result.KillAttempted = true
	callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	_, e = a.runner.Run(callCtx, "/usr/bin/pkill", "-KILL", "-u", sys)
	cancel()
	if e == nil || accountKillNoProcesses(e) {
		result.KillCommandSucceeded = true
	} else {
		result.OutcomeUnknown = true
	}
	if e = a.fresh(ctx, b, v, home); e != nil {
		return result, e
	}
	result.ExpireAttempted = true
	callCtx, cancel = context.WithTimeout(ctx, 15*time.Second)
	_, e = a.runner.Run(callCtx, "/usr/sbin/usermod", "--expiredate", "1", sys)
	cancel()
	if e == nil {
		result.ExpireCommandSucceeded = true
	} else {
		result.OutcomeUnknown = true
	}
	if e = a.fresh(ctx, b, v, home); e != nil {
		return result, e
	}
	result.KeyRemovalAttempted = true
	result.KeysAbsent, e = removeAuthorizedKey(home, v)
	if e != nil {
		result.OutcomeUnknown = true
	}
	if e = a.fresh(ctx, b, v, home); e != nil {
		return result, e
	}
	result.Complete = result.KillCommandSucceeded && result.ExpireCommandSucceeded && result.KeysAbsent
	if !result.Complete {
		return result, ErrAccountLockPartial
	}
	return result, nil
}
