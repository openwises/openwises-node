//go:build linux

package ops

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"openwises/platform/internal/ide"
	"openwises/platform/internal/runtimes"
)

var (
	ErrAccountCreateBinding    = errors.New("account creation: current eligible account or actual OS binding changed")
	ErrAccountCreatePermission = errors.New("account creation: existing root execution permission required")
	ErrAccountCreateUnknown    = errors.New("account creation: result unknown or partial; inspect existing OS account before another attempt")
	ErrAccountCreatePrivate    = errors.New("account creation: private owned home/profile required; existing accounts are not repaired")
)

// AccountCreator creates only the missing OS identity for an already-activated
// instance user. It shares the actual AccountLocker dependencies/lock and
// Restorer's active/future-expiry/SSH-or-plan/current-key qualification. A
// result is observation metadata, never permission or a provisioning token.
type AccountCreator struct {
	restorer     *AccountRestorer
	expectedHome func(string) string
}

func NewAccountCreator(accounts *AccountLocker, clock func() time.Time) *AccountCreator {
	return &AccountCreator{restorer: NewAccountRestorer(accounts, clock), expectedHome: func(sys string) string { return filepath.Join("/home", sys) }}
}
func (*AccountCreator) String() string     { return "OpenWisesAccountCreator(server_dependencies)" }
func (c *AccountCreator) GoString() string { return c.String() }

type AccountCreationResult struct {
	UserID                                                             int64
	Existing, CreateAttempted, CreateCommandSucceeded, AccountObserved bool
	HomePrepared, ProfilePrepared, HomeChanged, ProfileChanged         bool
	Complete, Partial, OutcomeUnknown                                  bool
}

func (AccountCreationResult) String() string     { return "OpenWisesAccountCreationResult(metadata)" }
func (r AccountCreationResult) GoString() string { return r.String() }
func creatorMissingUser(e error) bool {
	var missing user.UnknownUserError
	return errors.As(e, &missing)
}
func (c *AccountCreator) binding(ctx context.Context, id int64, name string) (restoreAccountBinding, error) {
	if c == nil || c.restorer == nil || c.expectedHome == nil {
		return restoreAccountBinding{}, ErrUnavailable
	}
	b, e := c.restorer.binding(ctx, id, name, true)
	if e != nil {
		return b, e
	}
	return b, nil
}
func (c *AccountCreator) fresh(ctx context.Context, b restoreAccountBinding, v lockAccount) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	now, e := c.binding(ctx, b.id, b.name)
	if e != nil || now != b {
		return ErrAccountCreateBinding
	}
	actual, e := c.restorer.accounts.lookup(v.name)
	if e != nil || actual != v {
		return ErrAccountCreateBinding
	}
	return nil
}
func creatorProfile(home *os.File, v lockAccount) (*os.File, *unix.Stat_t, error) {
	fd, e := syscall.Openat(int(home.Fd()), ".profile", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e == syscall.ENOENT {
		return nil, nil, nil
	}
	if e != nil {
		return nil, nil, ErrAccountCreatePrivate
	}
	f := os.NewFile(uintptr(fd), "owned-created-account-profile")
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || int(st.Uid) != v.uid || int(st.Gid) != v.gid || st.Size > runtimes.MaxSettingsBytes {
		f.Close()
		return nil, nil, ErrAccountCreatePrivate
	}
	return f, &st, nil
}
func checkCreatorProfile(home *os.File, v lockAccount) error {
	f, st, e := creatorProfile(home, v)
	if e != nil {
		return e
	}
	if f == nil {
		return nil
	}
	defer f.Close()
	if st.Mode&0777 != 0600 {
		return ErrAccountCreatePrivate
	}
	return nil
}

// Only the internal successful-useradd branch can reach this relaxed final
// home opener. Ancestors remain anchored/no-follow; it does not adopt an
// existing account's nonprivate directory or accept a caller created flag.
func openNewCreatorHome(v lockAccount) (*os.File, error) {
	if v.uid <= 0 || v.gid < 0 || v.home == "/" || !filepath.IsAbs(v.home) || filepath.Clean(v.home) != v.home {
		return nil, ErrAccountCreateBinding
	}
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrAccountCreatePrivate
	}
	current := os.NewFile(uintptr(fd), "new-account-root-anchor")
	parts := strings.Split(strings.TrimPrefix(v.home, "/"), "/")
	for i, part := range parts {
		next, e := syscall.Openat(int(current.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		current.Close()
		if e != nil {
			return nil, ErrAccountCreatePrivate
		}
		current = os.NewFile(uintptr(next), "new-account-bound-home")
		info, e := current.Stat()
		if e != nil {
			current.Close()
			return nil, ErrAccountCreatePrivate
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() {
			current.Close()
			return nil, ErrAccountCreatePrivate
		}
		if i < len(parts)-1 {
			if (int(st.Uid) != 0 && int(st.Uid) != v.uid) || (info.Mode().Perm()&0022 != 0 && !(int(st.Uid) == 0 && info.Mode()&os.ModeSticky != 0)) {
				current.Close()
				return nil, ErrAccountCreatePrivate
			}
		} else if int(st.Uid) != v.uid || int(st.Gid) != v.gid {
			current.Close()
			return nil, ErrAccountCreateBinding
		}
	}
	return current, nil
}
func creatorSameHome(v lockAccount, held *os.File) error {
	current, e := lockAccountHome(v)
	if e != nil {
		return ErrAccountCreatePrivate
	}
	defer current.Close()
	a, e := held.Stat()
	if e != nil {
		return ErrAccountCreatePrivate
	}
	b, e := current.Stat()
	if e != nil || !os.SameFile(a, b) {
		return ErrAccountCreateBinding
	}
	return nil
}

// EnsurePrivateAccount preserves existing accounts unchanged. For a genuinely
// absent OS user it executes one fixed useradd command, then derives identity
// from a NEW real OS lookup. Only that successful creation branch hardens fixed
// home/profile modes. No key/profile content, SQL state, shell env, IDE/service
// or permissions policy is created here. Unknown effects are never retried.
func (c *AccountCreator) EnsurePrivateAccount(ctx context.Context, id int64, name string) (AccountCreationResult, error) {
	out := AccountCreationResult{UserID: id}
	b, e := c.binding(ctx, id, name)
	if e != nil {
		return out, e
	}
	a := c.restorer.accounts
	entry, _ := a.locks.LoadOrStore(id, &sync.Mutex{})
	mu := entry.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()
	b, e = c.binding(ctx, id, name)
	if e != nil {
		return out, e
	}
	sys, _ := ide.SystemUsername(name)
	v, e := a.lookup(sys)
	if e == nil {
		out.Existing = true
		out.AccountObserved = true
		if v.name != sys || v.uid <= 0 || v.gid < 0 {
			return out, ErrAccountCreateBinding
		}
		home, e := lockAccountHome(v)
		if e != nil {
			return out, ErrAccountCreatePrivate
		}
		defer home.Close()
		if e = checkCreatorProfile(home, v); e != nil {
			return out, e
		}
		if e = c.fresh(ctx, b, v); e != nil {
			return out, e
		}
		if e = creatorSameHome(v, home); e != nil {
			return out, e
		}
		out.HomePrepared = true
		out.ProfilePrepared = true
		out.Complete = true
		return out, nil
	}
	if !creatorMissingUser(e) {
		return out, ErrAccountCreateBinding
	}
	if a.effectiveUID() != 0 {
		return out, ErrAccountCreatePermission
	}
	expected := c.expectedHome(sys)
	if !filepath.IsAbs(expected) || filepath.Clean(expected) != expected || filepath.Base(expected) != sys {
		return out, ErrAccountCreateBinding
	}
	parentInfo, parentErr := os.Lstat(filepath.Dir(expected))
	if parentErr != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 || parentInfo.Mode().Perm()&0022 != 0 {
		return out, ErrAccountCreatePrivate
	}
	parentStat, ok := parentInfo.Sys().(*syscall.Stat_t)
	if !ok || (int(parentStat.Uid) != 0 && int(parentStat.Uid) != os.Geteuid()) {
		return out, ErrAccountCreatePrivate
	}
	if _, pathErr := os.Lstat(expected); !errors.Is(pathErr, os.ErrNotExist) {
		return out, ErrAccountCreatePrivate
	}
	if a.effectiveUID() != 0 {
		return out, ErrAccountCreatePermission
	}
	if e = ctx.Err(); e != nil {
		return out, e
	}
	fresh, e := c.binding(ctx, id, name)
	if e != nil || fresh != b {
		return out, ErrAccountCreateBinding
	}
	// A second lookup distinguishes genuine continued absence from an account
	// appearing between initial inspection and the explicit creation command.
	_, e = a.lookup(sys)
	if e == nil || !creatorMissingUser(e) {
		return out, ErrAccountCreateBinding
	}
	out.CreateAttempted = true
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	_, e = a.runner.Run(callCtx, "/usr/sbin/useradd", "-m", "-s", "/bin/bash", sys)
	cancel()
	commandErr := e
	if commandErr == nil {
		out.CreateCommandSucceeded = true
	}
	v, e = a.lookup(sys)
	if e == nil {
		out.AccountObserved = true
	}
	if commandErr != nil || e != nil {
		out.Partial = true
		out.OutcomeUnknown = true
		return out, ErrAccountCreateUnknown
	}
	// Do not assume a returned exit status proves UID, path or current authority.
	if v.name != sys || v.uid <= 0 || v.gid < 0 || v.home != expected {
		out.Partial = true
		out.OutcomeUnknown = true
		return out, ErrAccountCreateBinding
	}
	currentParent, parentErr := os.Lstat(filepath.Dir(expected))
	if parentErr != nil || !os.SameFile(parentInfo, currentParent) {
		out.Partial = true
		return out, ErrAccountCreateBinding
	}
	if a.effectiveUID() != 0 {
		out.Partial = true
		return out, ErrAccountCreatePermission
	}
	if e = c.fresh(ctx, b, v); e != nil {
		out.Partial = true
		return out, e
	}
	home, e := openNewCreatorHome(v)
	if e != nil {
		out.Partial = true
		return out, e
	}
	defer home.Close()
	info, e := home.Stat()
	if e != nil {
		out.Partial = true
		return out, ErrAccountCreatePrivate
	}
	if e = c.fresh(ctx, b, v); e != nil {
		out.Partial = true
		return out, e
	}
	if a.effectiveUID() != 0 {
		out.Partial = true
		return out, ErrAccountCreatePermission
	}
	if info.Mode().Perm() != 0700 {
		if e = home.Chmod(0700); e != nil {
			out.Partial = true
			out.OutcomeUnknown = true
			return out, ErrAccountCreatePrivate
		}
		out.HomeChanged = true
		if e = home.Sync(); e != nil {
			out.Partial = true
			out.OutcomeUnknown = true
			return out, ErrAccountCreatePrivate
		}
	}
	if e = creatorSameHome(v, home); e != nil {
		out.Partial = true
		return out, e
	}
	out.HomePrepared = true
	profile, before, e := creatorProfile(home, v)
	if e != nil {
		out.Partial = true
		return out, e
	}
	if profile != nil {
		defer profile.Close()
		if e = c.fresh(ctx, b, v); e != nil {
			out.Partial = true
			return out, e
		}
		if a.effectiveUID() != 0 {
			out.Partial = true
			return out, ErrAccountCreatePermission
		}
		if before.Mode&0777 != 0600 {
			if e = profile.Chmod(0600); e != nil {
				out.Partial = true
				out.OutcomeUnknown = true
				return out, ErrAccountCreatePrivate
			}
			out.ProfileChanged = true
			if e = profile.Sync(); e != nil {
				out.Partial = true
				out.OutcomeUnknown = true
				return out, ErrAccountCreatePrivate
			}
		}
		var after unix.Stat_t
		if e = unix.Fstat(int(profile.Fd()), &after); e != nil || after.Dev != before.Dev || after.Ino != before.Ino || after.Mode&0777 != 0600 || after.Uid != before.Uid || after.Gid != before.Gid || after.Nlink != 1 || after.Size != before.Size || after.Mtim != before.Mtim {
			out.Partial = true
			return out, ErrAccountCreatePrivate
		}
		var current unix.Stat_t
		if e = unix.Fstatat(int(home.Fd()), ".profile", &current, unix.AT_SYMLINK_NOFOLLOW); e != nil || !restoreKeySame(&after, &current) {
			out.Partial = true
			return out, ErrAccountCreateBinding
		}
	}
	if e = c.fresh(ctx, b, v); e != nil {
		out.Partial = true
		return out, e
	}
	if e = creatorSameHome(v, home); e != nil {
		out.Partial = true
		return out, e
	}
	if e = checkCreatorProfile(home, v); e != nil {
		out.Partial = true
		return out, e
	}
	out.ProfilePrepared = true
	out.Complete = true
	return out, nil
}
