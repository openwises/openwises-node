//go:build linux

// Package accthome gives every buyer account ONE home per node, so a user's
// environment follows the account and not the seat (2026-12-11: a
// replaced seat looked like "a new cloud machine": SSH keys, toolchains,
// shell history and Claude/Codex sessions were gone, because each seat is
// its own Linux user with its own empty home).
//
// Shape (key = sharedws.Key of the centre's buyer_ref, as for owa_<key>):
//
//	/home/owah_<key>                 the account home, owner = the holding seat, 0700
//	/var/lib/openwises/acct-home/    root 0700: <key>.json (state), <key>.lock
//	/home/u_mk_<seat>                a seat's own private home (useradd); for a seat that
//	                                 holds or held the account home, a root-owned symlink
//	                                 to it (old absolute paths keep working)
//	/home/u_mk_<seat>.own            the private home of such a seat (unused while it holds)
//
// Exactly one seat holds the account home: the newest active seat of the
// account. Its passwd home IS /home/owah_<key> (a real path, the same for
// every later seat, so tools, Claude project names and Desktop paths stay
// valid across seat changes). Every other seat's passwd home is its own
// private directory. On a seat change the tree is re-owned to the new seat
// (only entries owned by the previous holder; fd walk, never through a
// symlink) and the node-managed files are swapped: ~/.ssh/authorized_keys,
// the gateway block of ~/.profile and the gateway values of
// ~/.claude/settings.json never follow the account, they belong to a seat.
//
// No mount is used for the home, so it also works where a node cannot bind
// mount (container edition) and needs nothing after a reboot. Homes stay
// 0700 and owned by one seat user: another account can never read it, and
// the seat capability model (fs.workspace: home 0700) is unchanged.
//
// Everything here runs as root inside the pinned ops worker, which reads
// the account itself from the instance DB.
package accthome

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// DefaultHomeRoot holds the account homes and the seat homes.
	DefaultHomeRoot = "/home"
	// DefaultStateRoot holds the per-account state and lock files.
	DefaultStateRoot = "/var/lib/openwises/acct-home"
	// Prefix names the account homes: "/home/owah_<12 hex>" is exactly as
	// long as "/home/u_mk_<12 hex>".
	Prefix = "owah_"
	// OwnSuffix names the private home of a seat whose first home was adopted.
	OwnSuffix = ".own"
	// OffSwitch turns the whole feature off (rollback without a release).
	OffSwitch = "/etc/openwises/account-home.off"
	// UsageTTL is how long a measured home size is reused.
	UsageTTL = 10 * time.Minute
)

var (
	keyRe  = regexp.MustCompile(`^[0-9a-f]{12}$`)
	seatRe = regexp.MustCompile(`^u_mk_[0-9a-f]{12}$`)

	// ErrKey: not an account key or seat user.
	ErrKey = errors.New("accthome: invalid key or seat")
	// ErrUnsafe: something on disk is not in the shape this package made.
	ErrUnsafe = errors.New("accthome: unsafe account home state")
	// ErrBusy: another worker holds the account lock.
	ErrBusy = errors.New("accthome: account home busy")
)

// Runner runs one fixed program (ide.Runner).
type Runner interface {
	Run(context.Context, string, ...string) ([]byte, error)
}

// Seat is one seat user on the node.
type Seat struct {
	SysUser   string // u_mk_<12 hex>
	UID, GID  int
	Home      string // passwd home now
	CreatedAt int64  // newest market seat of this user (0 = unknown)
}

// State is the per-account record (root only, no secrets).
type State struct {
	Schema      int      `json:"schema"`
	Key         string   `json:"key"`
	Phase       string   `json:"phase,omitempty"` // "adopting" | "handover" | ""
	Holder      string   `json:"holder"`          // seat user; "" = parked (no seat holds it)
	OwnerUID    int      `json:"owner_uid"`       // owner of the entries on disk
	OwnerGID    int      `json:"owner_gid"`
	PrevUIDs    []int    `json:"prev_uids,omitempty"` // owners still to map during a handover
	PrevGIDs    []int    `json:"prev_gids,omitempty"`
	Since       int64    `json:"since"`                  // the environment exists since
	AdoptedFrom string   `json:"adopted_from,omitempty"` // seat whose home became the account home
	AdoptedAt   int64    `json:"adopted_at,omitempty"`
	CarriedFrom string   `json:"carried_from,omitempty"` // previous holder at the last seat change
	CarriedAt   int64    `json:"carried_at,omitempty"`
	Fresh       bool     `json:"fresh,omitempty"` // adopted from a brand-new seat: nothing existed before
	Aliases     []string `json:"aliases,omitempty"`
	Missing     []string `json:"missing,omitempty"` // codes of what could not be carried over
	UsageBytes  int64    `json:"usage_bytes,omitempty"`
	UsageAt     int64    `json:"usage_at,omitempty"`
}

// Result is the metadata of one Ensure.
type Result struct {
	Holder   bool // this seat holds the account home after the call
	Adopted  bool // this call made the seat's home the account home
	Carried  bool // this call moved the account home to this seat
	Private  bool // not the newest active seat: own private home
	Off      bool // feature switched off
	Repaired bool
}

// Manager is the root-side account home manager.
type Manager struct {
	HomeRoot  string
	StateRoot string
	Runner    Runner
	// SetHome changes the passwd home of a seat user (nil = usermod, then a
	// locked /etc/passwd edit when the user has running processes).
	SetHome func(ctx context.Context, sysUser, home string) error
	// Lookup finds a seat user (false = no such OS account).
	Lookup func(sysUser string) (Seat, bool)
	// Mounted reports a mount point (sharedws.Mounted); nil = never.
	Mounted func(path string) (bool, error)
	Log     func(string)
	Now     func() time.Time
}

func (m *Manager) homeRoot() string {
	if m.HomeRoot == "" {
		return DefaultHomeRoot
	}
	return m.HomeRoot
}
func (m *Manager) stateRoot() string {
	if m.StateRoot == "" {
		return DefaultStateRoot
	}
	return m.StateRoot
}
func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}
func (m *Manager) logf(format string, a ...any) {
	if m.Log != nil {
		m.Log(fmt.Sprintf(format, a...))
	}
}

// Dir is the account home of key.
func (m *Manager) Dir(key string) string { return filepath.Join(m.homeRoot(), Prefix+key) }

// IsAccountHome reports whether path has the account home shape under root.
func IsAccountHome(root, path string) bool {
	if root == "" {
		root = DefaultHomeRoot
	}
	base := filepath.Base(path)
	return filepath.Dir(path) == root && strings.HasPrefix(base, Prefix) && keyRe.MatchString(strings.TrimPrefix(base, Prefix))
}

func (m *Manager) statePath(key string) string { return filepath.Join(m.stateRoot(), key+".json") }

func (m *Manager) lock(key string) (*os.File, error) {
	if e := os.MkdirAll(m.stateRoot(), 0700); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(m.stateRoot(), key+".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	for i := 0; i < 100; i++ {
		if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e == nil {
			return f, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	f.Close()
	return nil, ErrBusy
}

// Load reads the state of key (nil when there is none).
func (m *Manager) Load(key string) (*State, error) {
	raw, e := os.ReadFile(m.statePath(key))
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var st State
	if json.Unmarshal(raw, &st) != nil || st.Key != key || st.Schema != 1 {
		return nil, ErrUnsafe
	}
	return &st, nil
}

func (m *Manager) save(st *State) error {
	raw, e := json.MarshalIndent(st, "", " ")
	if e != nil {
		return e
	}
	p := m.statePath(st.Key)
	tmp := p + ".new"
	if e = os.WriteFile(tmp, append(raw, '\n'), 0600); e != nil {
		return e
	}
	return os.Rename(tmp, p)
}

func statOf(path string) (os.FileInfo, *syscall.Stat_t, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, nil, e
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, nil, ErrUnsafe
	}
	return info, s, nil
}

func realDirOwned(path string, uid int) bool {
	info, s, e := statOf(path)
	return e == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 && int(s.Uid) == uid
}

func (m *Manager) checkRoot() error {
	info, s, e := statOf(m.homeRoot())
	if e != nil {
		return e
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 || (s.Uid != 0 && int(s.Uid) != os.Geteuid()) {
		return ErrUnsafe
	}
	return nil
}

// PrivateHome is the private home path of a seat that does not hold the
// account home: /home/<seat> when that is a real directory of the seat,
// else /home/<seat>.own (the first name is then the alias symlink).
func (m *Manager) PrivateHome(s Seat) string {
	p := filepath.Join(m.homeRoot(), s.SysUser)
	if info, e := os.Lstat(p); e == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		return p
	}
	return p + OwnSuffix
}

func (m *Manager) ensurePrivate(s Seat) (string, error) {
	p := m.PrivateHome(s)
	info, st, e := statOf(p)
	switch {
	case errors.Is(e, os.ErrNotExist):
		if e = os.Mkdir(p, 0700); e != nil {
			return "", e
		}
		if e = os.Lchown(p, s.UID, s.GID); e != nil {
			return "", e
		}
		return p, os.Chmod(p, 0700)
	case e != nil:
		return "", e
	case !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || int(st.Uid) != s.UID:
		return "", ErrUnsafe
	}
	return p, nil
}

func (m *Manager) setHome(ctx context.Context, sysUser, home string) error {
	if m.SetHome != nil {
		return m.SetHome(ctx, sysUser, home)
	}
	return SetPasswdHome(ctx, m.Runner, "/etc/passwd", sysUser, home)
}

// Ensure brings seat s into the account home rule. newest says whether s is
// the newest active seat of the account (the caller reads that from the
// instance DB). olderHomes is the number of other seats of the account
// whose own homes are still on the node (only used for the note of a first
// adoption).
func (m *Manager) Ensure(ctx context.Context, key string, s Seat, newest bool, olderHomes int) (Result, error) {
	var res Result
	if !keyRe.MatchString(key) || !seatRe.MatchString(s.SysUser) || s.UID <= 0 || s.GID <= 0 {
		return res, ErrKey
	}
	if _, e := os.Lstat(OffSwitch); e == nil && m.HomeRoot == "" {
		res.Off = true
		return res, nil
	}
	if e := m.checkRoot(); e != nil {
		return res, e
	}
	lk, e := m.lock(key)
	if e != nil {
		return res, e
	}
	defer lk.Close()
	st, e := m.Load(key)
	if e != nil {
		return res, e
	}
	dir := m.Dir(key)
	_, derr := os.Lstat(dir)
	exists := derr == nil
	if derr != nil && !errors.Is(derr, os.ErrNotExist) {
		return res, derr
	}
	if !newest {
		// An older seat next to a newer active one: its own private home.
		// While it still holds the account home (the newer seat's pass has
		// not run yet) it is left alone: the newer seat's pass moves it.
		res.Private = true
		if st != nil && st.Holder == s.SysUser {
			res.Private, res.Holder = false, true
			return res, nil
		}
		if s.Home == dir {
			p, e := m.ensurePrivate(s)
			if e != nil {
				return res, e
			}
			if e = m.setHome(ctx, s.SysUser, p); e != nil {
				return res, e
			}
			s.Home = p
			res.Repaired = true
		}
		m.writeNotes(s.Home, s, nil, dir)
		return res, nil
	}
	switch {
	case st != nil && st.Phase == "adopting" && st.Holder == s.SysUser:
		e = m.adopt(ctx, st, s, dir)
		res.Adopted = e == nil
	case !exists:
		// first seat of the account under this rule: its home becomes the account home
		private := filepath.Join(m.homeRoot(), s.SysUser)
		if s.Home != private || !realDirOwned(private, s.UID) {
			return res, ErrUnsafe
		}
		now := m.now().Unix()
		st = &State{Schema: 1, Key: key, Phase: "adopting", Holder: s.SysUser, OwnerUID: s.UID, OwnerGID: s.GID,
			Since: now, AdoptedFrom: s.SysUser, AdoptedAt: now}
		if s.CreatedAt > 0 && s.CreatedAt < now {
			st.Since = s.CreatedAt
		}
		st.Fresh = now-st.Since < 3600 && looksUnused(private)
		if olderHomes > 0 {
			st.Missing = []string{"older_seat_homes_not_merged"}
		}
		if e = m.save(st); e != nil {
			return res, e
		}
		e = m.adopt(ctx, st, s, dir)
		res.Adopted = e == nil
	case st == nil:
		return res, ErrUnsafe // a directory this package did not make
	case st.Holder == s.SysUser && st.Phase == "":
		e = m.verify(ctx, st, s, dir, &res)
		if e == nil && olderHomes == 0 && len(st.Missing) > 0 {
			// the ended seats' own homes are gone (their cleanup): nothing is left unmerged
			if left := removeString(st.Missing, "older_seat_homes_not_merged"); len(left) != len(st.Missing) {
				st.Missing = left
				e = m.save(st)
			}
		}
	default:
		e = m.handover(ctx, st, s, dir)
		res.Carried = e == nil
	}
	if e != nil {
		return res, e
	}
	res.Holder = true
	m.writeNotes(dir, s, st, dir)
	return res, nil
}

// looksUnused reports a home nobody has worked in yet: no shell history, no
// agent sessions, no key of the user's own.
func looksUnused(home string) bool {
	for _, name := range []string{".bash_history", ".zsh_history", ".claude/projects", ".codex/sessions", ".gitconfig"} {
		if _, e := os.Lstat(filepath.Join(home, name)); e == nil {
			return false
		}
	}
	entries, _ := os.ReadDir(filepath.Join(home, ".ssh"))
	for _, e := range entries {
		if e.Name() != "authorized_keys" {
			return false
		}
	}
	return true
}

// adopt renames the seat's home to the account home (same directory, same
// file system: one rename; mounts below move with it, running processes
// keep their files) and leaves the old path as a symlink. Every step is
// repeatable after a crash.
func (m *Manager) adopt(ctx context.Context, st *State, s Seat, dir string) error {
	private := filepath.Join(m.homeRoot(), s.SysUser)
	_, derr := os.Lstat(dir)
	if errors.Is(derr, os.ErrNotExist) {
		if !realDirOwned(private, s.UID) {
			return ErrUnsafe
		}
		if e := os.Rename(private, dir); e != nil {
			return e
		}
	} else if derr != nil {
		return derr
	}
	if !realDirOwned(dir, s.UID) {
		return ErrUnsafe
	}
	if e := m.alias(private, dir); e != nil {
		return e
	}
	if s.Home != dir {
		if e := m.setHome(ctx, s.SysUser, dir); e != nil {
			return e
		}
	}
	if e := os.Chmod(dir, 0700); e != nil {
		return e
	}
	st.Aliases = addString(st.Aliases, private)
	renameProjects(dir, private, dir, s.UID, s.GID, m.logf)
	rewriteConfigs(dir, private, dir, s.UID, s.GID, m.logf)
	st.Phase = ""
	m.logf("account home %s: adopted the home of %s", filepath.Base(dir), s.SysUser)
	return m.save(st)
}

// alias makes path a root-owned symlink to dir (kept when it already is).
func (m *Manager) alias(path, dir string) error {
	info, e := os.Lstat(path)
	if e == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			if t, _ := os.Readlink(path); t == dir {
				return nil
			}
		}
		return ErrUnsafe
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return os.Symlink(dir, path)
}

// verify is the every-pass check of the holding seat: passwd home, owner of
// the top directory and of the workspace mount point below it.
func (m *Manager) verify(ctx context.Context, st *State, s Seat, dir string, res *Result) error {
	info, ds, e := statOf(dir)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrUnsafe
	}
	if int(ds.Uid) != s.UID || st.OwnerUID != s.UID {
		// the seat user was re-created with another uid, or a handover stopped early
		return m.handover(ctx, st, s, dir)
	}
	if s.Home != dir {
		if e = m.setHome(ctx, s.SysUser, dir); e != nil {
			return e
		}
		res.Repaired = true
	}
	m.fixWorkspacePoint(dir, s)
	return nil
}

// fixWorkspacePoint re-owns the (unmounted) ~/workspace mount point: while
// the account workspace is mounted on it a handover cannot reach it.
func (m *Manager) fixWorkspacePoint(dir string, s Seat) {
	ws := filepath.Join(dir, "workspace")
	if m.Mounted != nil {
		if mounted, e := m.Mounted(ws); e != nil || mounted {
			return
		}
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return
	}
	defer root.Close()
	if info, e := root.Lstat("workspace"); e == nil && info.IsDir() {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != s.UID {
			_ = root.Lchown("workspace", s.UID, s.GID)
		}
	}
}

// handover moves the account home to seat s: the previous holder goes back
// to its private home, the tree is re-owned, the managed files are swapped.
func (m *Manager) handover(ctx context.Context, st *State, s Seat, dir string) error {
	info, _, e := statOf(dir)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrUnsafe
	}
	prevName := st.Holder
	if st.Phase == "handover" {
		prevName = st.CarriedFrom
	}
	if prevName == s.SysUser {
		prevName = ""
	}
	st.PrevUIDs = addInt(st.PrevUIDs, st.OwnerUID)
	st.PrevGIDs = addInt(st.PrevGIDs, st.OwnerGID)
	st.Phase, st.Holder, st.OwnerUID, st.OwnerGID = "handover", s.SysUser, s.UID, s.GID
	st.CarriedFrom, st.CarriedAt = prevName, m.now().Unix()
	if e = m.save(st); e != nil {
		return e
	}
	var prev *Seat
	if prevName != "" && m.Lookup != nil {
		if p, ok := m.Lookup(prevName); ok {
			prev = &p
		}
	}
	var prevPrivate string
	if prev != nil {
		// first: the previous holder's passwd home must never stay on a
		// directory it no longer owns (its lock/delete act on its own home)
		if prevPrivate, e = m.ensurePrivate(*prev); e != nil {
			return e
		}
		if prev.Home != prevPrivate {
			if e = m.setHome(ctx, prev.SysUser, prevPrivate); e != nil {
				return e
			}
		}
	}
	// the incoming seat's managed files (written at provisioning into its
	// private home) and the outgoing seat's (in the account home)
	var in, out managed
	if s.Home != dir && realDirOwned(s.Home, s.UID) {
		in = readManaged(s.Home)
	} else if p := m.PrivateHome(s); realDirOwned(p, s.UID) {
		in = readManaged(p)
	}
	out = readManaged(dir)
	uids, gids := map[int]bool{}, map[int]bool{}
	for _, u := range st.PrevUIDs {
		if u > 0 && u != s.UID {
			uids[u] = true
		}
	}
	for _, g := range st.PrevGIDs {
		if g > 0 && g != s.GID {
			gids[g] = true
		}
	}
	n, e := Reown(dir, uids, gids, s.UID, s.GID)
	if e != nil {
		return e
	}
	if e = os.Lchown(dir, s.UID, s.GID); e != nil {
		return e
	}
	if e = os.Chmod(dir, 0700); e != nil {
		return e
	}
	if e = writeManaged(dir, in, s.UID, s.GID); e != nil {
		return e
	}
	if prev != nil {
		if e = writeManaged(prevPrivate, out, prev.UID, prev.GID); e != nil {
			m.logf("account home %s: managed files of %s not restored: %v", filepath.Base(dir), prev.SysUser, e)
		}
	}
	if s.Home != dir {
		if e = m.setHome(ctx, s.SysUser, dir); e != nil {
			return e
		}
	}
	m.fixWorkspacePoint(dir, s)
	m.aliasSeat(st, s, dir)
	st.Phase, st.PrevUIDs, st.PrevGIDs = "", nil, nil
	st.Fresh = false
	st.Missing = removeString(st.Missing, "older_seat_homes_not_merged")
	st.UsageAt = 0
	m.logf("account home %s: moved from %s to %s (%d entries re-owned)", filepath.Base(dir), orDash(prevName), s.SysUser, n)
	return m.save(st)
}

// aliasSeat makes /home/<seat> reach the account home for the holding seat
// too (as it does for the adopted seat): the seat's own unused home moves to
// /home/<seat>.own and the name becomes a root-owned symlink. Best effort.
func (m *Manager) aliasSeat(st *State, s Seat, dir string) {
	p := filepath.Join(m.homeRoot(), s.SysUser)
	if realDirOwned(p, s.UID) {
		if _, e := os.Lstat(p + OwnSuffix); !errors.Is(e, os.ErrNotExist) {
			return
		}
		if os.Rename(p, p+OwnSuffix) != nil {
			return
		}
	}
	if m.alias(p, dir) == nil {
		st.Aliases = addString(st.Aliases, p)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Park is called before the OS account of seat s is deleted. When s holds
// the account home, the top directory goes to root 0700 (a later account
// with a reused uid can never enter) and s gets a private home for userdel
// to remove. It returns the home userdel may remove.
func (m *Manager) Park(ctx context.Context, key string, s Seat) (string, error) {
	if !keyRe.MatchString(key) || !seatRe.MatchString(s.SysUser) {
		return "", ErrKey
	}
	lk, e := m.lock(key)
	if e != nil {
		return "", e
	}
	defer lk.Close()
	dir := m.Dir(key)
	st, e := m.Load(key)
	if e != nil {
		return "", e
	}
	if st != nil && st.Holder == s.SysUser {
		if info, e := os.Lstat(dir); e == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			if e = os.Lchown(dir, 0, 0); e != nil {
				return "", e
			}
			if e = os.Chmod(dir, 0700); e != nil {
				return "", e
			}
		}
		st.Holder, st.Phase = "", ""
	}
	if st != nil {
		// the deleted seat's /home/<seat> symlink goes with it; the adopted
		// seat's stays (old absolute paths in tools and configs use it)
		p := filepath.Join(m.homeRoot(), s.SysUser)
		if s.SysUser != st.AdoptedFrom {
			if info, e := os.Lstat(p); e == nil && info.Mode()&os.ModeSymlink != 0 {
				if t, _ := os.Readlink(p); t == dir && os.Remove(p) == nil {
					st.Aliases = removeString(st.Aliases, p)
				}
			}
		}
		if e = m.save(st); e != nil {
			return "", e
		}
	}
	if st != nil && st.Holder == "" && st.OwnerUID == s.UID {
		m.logf("account home %s: parked (seat %s is deleted)", filepath.Base(dir), s.SysUser)
	}
	if s.Home != dir && !IsAccountHome(m.homeRoot(), s.Home) {
		return s.Home, nil
	}
	p, e := m.ensurePrivate(s)
	if e != nil {
		return "", e
	}
	if e = m.setHome(ctx, s.SysUser, p); e != nil {
		return "", e
	}
	return p, nil
}

// Release removes the account home, its aliases and its state. The caller
// has checked that no seat of the account is left on the node and has
// unmounted the workspace below it.
func (m *Manager) Release(key string) error {
	if !keyRe.MatchString(key) {
		return ErrKey
	}
	lk, e := m.lock(key)
	if e != nil {
		return e
	}
	defer lk.Close()
	dir := m.Dir(key)
	st, e := m.Load(key)
	if e != nil {
		return e
	}
	if st == nil {
		return nil // never made by this package: nothing is touched
	}
	if m.Mounted != nil {
		if mounted, e := m.Mounted(filepath.Join(dir, "workspace")); e != nil || mounted {
			return ErrUnsafe
		}
	}
	if info, e := os.Lstat(dir); e == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		if e = os.RemoveAll(dir); e != nil {
			return e
		}
	}
	for _, a := range st.Aliases {
		if filepath.Dir(a) != m.homeRoot() {
			continue
		}
		if info, e := os.Lstat(a); e == nil && info.Mode()&os.ModeSymlink != 0 {
			if t, _ := os.Readlink(a); t == dir {
				_ = os.Remove(a)
			}
		}
	}
	_ = os.Remove(m.statePath(key))
	_ = os.Remove(filepath.Join(m.stateRoot(), key+".lock"))
	m.logf("account home %s: released", filepath.Base(dir))
	return nil
}

// Usage is the size of the account home in bytes (regular files; the
// workspace, node-installed IDE files and caches left out, see usageSkip).
// The value is reused for UsageTTL.
func (m *Manager) Usage(key string) int64 {
	if !keyRe.MatchString(key) {
		return 0
	}
	st, e := m.Load(key)
	if e != nil || st == nil {
		return 0
	}
	now := m.now().Unix()
	if st.UsageAt > 0 && now-st.UsageAt < int64(UsageTTL/time.Second) {
		return st.UsageBytes
	}
	n := TreeBytes(m.Dir(key))
	if lk, e := m.lock(key); e == nil {
		if cur, e := m.Load(key); e == nil && cur != nil {
			cur.UsageBytes, cur.UsageAt = n, now
			_ = m.save(cur)
		}
		lk.Close()
	}
	return n
}

// usageSkip are trees below the home that do not count toward the account's
// storage: the workspace (counted on its own), what the node itself installs
// into every seat home (the IDE and its extensions, well over 1 GB), and
// caches.
var usageSkip = map[string]bool{"workspace": true, ".local/share/code-server": true, ".vscode-server": true, ".cache": true}

// TreeBytes sums the regular files below dir, never following a symlink and
// never entering a usageSkip tree.
func TreeBytes(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && p != dir {
			if rel, e := filepath.Rel(dir, p); e == nil && usageSkip[rel] {
				return filepath.SkipDir
			}
		}
		if d.Type().IsRegular() {
			if info, e := d.Info(); e == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// Reown gives every entry below dir that is owned by one of uids to uid,
// and every group in gids to gid. The walk holds directory descriptors and
// never follows a symlink (a seat cannot redirect it), does not leave the
// file system of dir, and does not enter the top-level "workspace" (the
// account workspace is mounted there). Entries of other owners are left.
func Reown(dir string, uids, gids map[int]bool, uid, gid int) (int, error) {
	fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return 0, e
	}
	var top unix.Stat_t
	if e = unix.Fstat(fd, &top); e != nil {
		unix.Close(fd)
		return 0, e
	}
	n := 0
	e = reownDir(fd, top.Dev, true, uids, gids, uid, gid, &n, 0)
	return n, e
}

func reownDir(fd int, dev uint64, top bool, uids, gids map[int]bool, uid, gid int, n *int, depth int) error {
	f := os.NewFile(uintptr(fd), "account-home-dir")
	defer f.Close()
	if depth > 512 {
		return nil
	}
	for {
		names, e := f.Readdirnames(256)
		for _, name := range names {
			var st unix.Stat_t
			if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
				continue // vanished
			}
			isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
			if isDir && (st.Dev != dev || (top && name == "workspace")) {
				continue
			}
			nu, ng := -1, -1
			if uids[int(st.Uid)] {
				nu = uid
			}
			if gids[int(st.Gid)] {
				ng = gid
			}
			if nu != -1 || ng != -1 {
				mode := st.Mode & 07777
				if unix.Fchownat(fd, name, nu, ng, unix.AT_SYMLINK_NOFOLLOW) == nil {
					*n++
					// chown drops setuid/setgid; a directory's setgid is kept by the kernel
					if !isDir && st.Mode&unix.S_IFMT == unix.S_IFREG && mode&06000 != 0 {
						_ = unix.Fchmodat(fd, name, mode&^06000, 0)
					}
				}
			}
			if isDir {
				sub, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if e != nil {
					continue
				}
				var again unix.Stat_t
				if unix.Fstat(sub, &again) != nil || again.Dev != st.Dev || again.Ino != st.Ino {
					unix.Close(sub)
					continue
				}
				if e = reownDir(sub, dev, false, uids, gids, uid, gid, n, depth+1); e != nil {
					return e
				}
			}
		}
		if errors.Is(e, io.EOF) || len(names) == 0 {
			return nil
		}
		if e != nil {
			return e
		}
	}
}

func addString(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}
func removeString(list []string, s string) []string {
	var out []string
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}
func addInt(list []int, v int) []int {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// ---- passwd home -------------------------------------------------------

// SetPasswdHome changes the home field of sysUser. usermod is tried first;
// it refuses while the user has running processes (a live seat must not be
// cut for this), so the fallback edits passwdPath under the shadow lock
// (/etc/.pwd.lock), writing a new file and renaming it.
func SetPasswdHome(ctx context.Context, r Runner, passwdPath, sysUser, home string) error {
	if !seatRe.MatchString(sysUser) || !filepath.IsAbs(home) || filepath.Clean(home) != home || strings.ContainsAny(home, ":\n\r") {
		return ErrKey
	}
	if r != nil && passwdPath == "/etc/passwd" {
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, e := r.Run(c, "/usr/sbin/usermod", "--home", home, sysUser)
		cancel()
		if e == nil {
			return nil
		}
	}
	return editPasswdHome(passwdPath, sysUser, home)
}

func editPasswdHome(passwdPath, sysUser, home string) error {
	lock, e := os.OpenFile(filepath.Join(filepath.Dir(passwdPath), ".pwd.lock"), os.O_CREATE|os.O_WRONLY|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	fl := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: io.SeekStart}
	locked := false
	for i := 0; i < 150; i++ {
		if e = syscall.FcntlFlock(lock.Fd(), syscall.F_SETLK, &fl); e == nil {
			locked = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !locked {
		return ErrBusy
	}
	info, e := os.Lstat(passwdPath)
	if e != nil || !info.Mode().IsRegular() {
		return ErrUnsafe
	}
	raw, e := os.ReadFile(passwdPath)
	if e != nil {
		return e
	}
	var out bytes.Buffer
	found := 0
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		f := strings.Split(line, ":")
		if len(f) == 7 && f[0] == sysUser {
			found++
			f[5] = home
			line = strings.Join(f, ":")
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if sc.Err() != nil || found != 1 {
		return ErrUnsafe
	}
	if bytes.Equal(out.Bytes(), raw) {
		return nil
	}
	tmp := passwdPath + "+"
	_ = os.Remove(tmp)
	f, e := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, info.Mode().Perm())
	if e != nil {
		return e
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		_ = f.Chown(int(st.Uid), int(st.Gid))
	}
	_ = f.Chmod(info.Mode().Perm())
	if _, e = f.Write(out.Bytes()); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		_ = os.Remove(tmp)
		return e
	}
	_ = os.WriteFile(passwdPath+"-", raw, info.Mode().Perm()) // the tools' own backup name
	if e = os.Rename(tmp, passwdPath); e != nil {
		_ = os.Remove(tmp)
		return e
	}
	if d, e := os.Open(filepath.Dir(passwdPath)); e == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// ---- Claude / Codex paths after an adoption -----------------------------

// Mangle is how Claude Code names a project directory after its working
// directory: every character that is not a letter or digit becomes "-".
func Mangle(path string) string {
	b := []byte(path)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			b[i] = '-'
		}
	}
	return string(b)
}

// renameProjects renames ~/.claude/projects/<Mangle(oldHome)…> to the new
// home's name and leaves the old name as a relative symlink, so a session
// that is running during the change keeps writing into the same directory
// and `claude --resume` finds every earlier session under the new path.
// Transcript content is not touched.
func renameProjects(home, oldHome, newHome string, uid, gid int, logf func(string, ...any)) {
	root, e := os.OpenRoot(home)
	if e != nil {
		return
	}
	defer root.Close()
	dir, e := root.Open(".claude/projects")
	if e != nil {
		return
	}
	names, _ := dir.Readdirnames(-1)
	dir.Close()
	sort.Strings(names)
	oldP, newP := Mangle(oldHome), Mangle(newHome)
	n := 0
	for _, name := range names {
		if !strings.HasPrefix(name, oldP) || (len(name) > len(oldP) && name[len(oldP)] != '-') {
			continue
		}
		from, to := ".claude/projects/"+name, ".claude/projects/"+newP+name[len(oldP):]
		info, e := root.Lstat(from)
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if _, e = root.Lstat(to); e == nil {
			continue // both exist: left as they are
		}
		if root.Rename(from, to) != nil {
			continue
		}
		if root.Symlink(filepath.Base(to), from) == nil {
			_ = root.Lchown(from, uid, gid)
		}
		n++
	}
	if n > 0 {
		logf("account home %s: %d Claude project folders renamed to the account path", filepath.Base(home), n)
	}
}

// configFiles carry absolute project paths as keys (trust, history).
var configFiles = []string{".claude.json", ".codex/config.toml"}

const maxConfigBytes = 32 << 20

// rewriteConfigs replaces oldHome by newHome (same length) in the agents'
// own config files, so trusted folders stay trusted under the new path.
func rewriteConfigs(home, oldHome, newHome string, uid, gid int, logf func(string, ...any)) {
	if len(oldHome) != len(newHome) {
		return
	}
	root, e := os.OpenRoot(home)
	if e != nil {
		return
	}
	defer root.Close()
	for _, name := range configFiles {
		info, e := root.Lstat(name)
		if e != nil || !info.Mode().IsRegular() || info.Size() > maxConfigBytes {
			continue
		}
		raw, e := root.ReadFile(name)
		if e != nil {
			continue
		}
		out := replacePath(raw, []byte(oldHome), []byte(newHome))
		if bytes.Equal(out, raw) {
			continue
		}
		if writeOwned(root, name, out, info.Mode().Perm(), uid, gid) == nil {
			logf("account home %s: paths in %s point to the account path", filepath.Base(home), name)
		}
	}
}

// replacePath replaces old by new where old ends a path component.
func replacePath(raw, old, new []byte) []byte {
	out := append([]byte{}, raw...)
	for i := 0; ; {
		j := bytes.Index(out[i:], old)
		if j < 0 {
			return out
		}
		at, end := i+j, i+j+len(old)
		if end == len(out) || !pathChar(out[end]) {
			copy(out[at:end], new)
		}
		i = end
	}
}

func pathChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'
}

// writeOwned writes name inside root through a new file and a rename.
func writeOwned(root *os.Root, name string, data []byte, perm os.FileMode, uid, gid int) error {
	tmp := name + ".ow-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	f, e := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	if e == nil {
		e = f.Chown(uid, gid)
	}
	if e == nil {
		e = f.Chmod(perm)
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e == nil {
		e = root.Rename(tmp, name)
	}
	if e != nil {
		_ = root.Remove(tmp)
	}
	return e
}
