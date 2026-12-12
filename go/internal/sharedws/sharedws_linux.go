//go:build linux

// Package sharedws gives every buyer account one workspace per node
// (a local folder is uploaded once per node, never once per
// seat or per agent).
//
// Mechanism: the account is the centre's buyer_ref (cb_<24 hex>), which is
// already a pseudonym per (account, node) and already reaches the node with
// every main-site seat. Its key is sha256 of that ref, cut to 12 hex. The node
// keeps
//
//	/var/lib/openwises/ws            root:root 0711
//	/var/lib/openwises/ws/<key>      root:owa_<key> 2770 + default ACL g::rwx o::---
//
// and bind-mounts the account directory on each seat user's ~/workspace. Only
// the seat users of that account are members of owa_<key>; other accounts get
// EACCES (no "other" bits anywhere). Homes, keys and agent configuration stay
// private per seat: only the files are shared.
//
// A symlink is not used: every workspace open in the node is O_NOFOLLOW.
// Everything here runs as root inside the pinned ops worker, which reads the
// buyer_ref itself from the instance DB, so the web cannot choose a group.
package sharedws

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// DefaultRoot holds the account directories.
const DefaultRoot = "/var/lib/openwises/ws"

// GroupPrefix names the per-account groups.
const GroupPrefix = "owa_"

// DirMode is the account directory mode (setgid, group rwx, no other).
const DirMode = os.ModeDir | os.ModeSetgid | 0770

var (
	buyerRefRe = regexp.MustCompile(`^cb_[0-9a-f]{24}$`)
	keyRe      = regexp.MustCompile(`^[0-9a-f]{12}$`)

	// ErrRef: not a centre buyer_ref.
	ErrRef = errors.New("sharedws: invalid buyer ref")
	// ErrUnsafe: something on disk is not in the shape this package made.
	ErrUnsafe = errors.New("sharedws: unsafe workspace state")
	// ErrStillMounted: an unmount did not take.
	ErrStillMounted = errors.New("sharedws: workspace still mounted")
)

// Key is the account directory / group key of a buyer_ref.
func Key(buyerRef string) (string, error) {
	if !buyerRefRe.MatchString(buyerRef) {
		return "", ErrRef
	}
	sum := sha256.Sum256([]byte("openwises-shared-ws-v1\x00" + buyerRef))
	return hex.EncodeToString(sum[:])[:12], nil
}

// GroupName is the Linux group of a key.
func GroupName(key string) string { return GroupPrefix + key }

// Runner runs one fixed program (ide.Runner).
type Runner interface {
	Run(context.Context, string, ...string) ([]byte, error)
}

// FS is the root-side workspace manager.
type FS struct {
	Root   string
	Runner Runner
	// Log receives one line per merge clash and per repair (no file content).
	Log func(string)
}

func (f *FS) logf(format string, a ...any) {
	if f.Log != nil {
		f.Log(fmt.Sprintf(format, a...))
	}
}

func (f *FS) root() string {
	if f.Root == "" {
		return DefaultRoot
	}
	return f.Root
}

// Dir is the account directory of key.
func (f *FS) Dir(key string) string { return filepath.Join(f.root(), key) }

func lookupGID(name string) (int, error) {
	g, e := user.LookupGroup(name)
	if e != nil {
		return 0, e
	}
	return strconv.Atoi(g.Gid)
}

// Ensure creates (or checks) the group and the account directory.
func (f *FS) Ensure(ctx context.Context, key string) (string, int, error) {
	if !keyRe.MatchString(key) {
		return "", 0, ErrRef
	}
	group := GroupName(key)
	gid, e := lookupGID(group)
	if e != nil {
		var unknown user.UnknownGroupError
		if !errors.As(e, &unknown) {
			return "", 0, e
		}
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, e = f.Runner.Run(c, "/usr/sbin/groupadd", "--system", group)
		cancel()
		if e != nil {
			return "", 0, fmt.Errorf("groupadd: %w", e)
		}
		if gid, e = lookupGID(group); e != nil {
			return "", 0, e
		}
	}
	root := f.root()
	if e = os.MkdirAll(root, 0711); e != nil {
		return "", 0, e
	}
	if e = checkOwned(root, 0, 0, true); e != nil {
		return "", 0, e
	}
	dir := f.Dir(key)
	if e = os.Mkdir(dir, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return "", 0, e
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() {
		return "", 0, ErrUnsafe
	}
	if e = os.Lchown(dir, 0, gid); e != nil {
		return "", 0, e
	}
	if e = os.Chmod(dir, DirMode); e != nil {
		return "", 0, e
	}
	if e = SetDefaultACL(dir); e != nil {
		return "", 0, e
	}
	return dir, gid, nil
}

func checkOwned(path string, uid, gid int, dir bool) error {
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(s.Uid) != uid || int(s.Gid) != gid || st.IsDir() != dir || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 {
		return ErrUnsafe
	}
	return nil
}

// posix ACL xattr (linux/posix_acl_xattr.h): version 2, entries
// {tag u16, perm u16, id u32}, little endian.
const (
	aclUserObj  = 0x01
	aclGroupObj = 0x04
	aclMask     = 0x10
	aclOther    = 0x20
	aclUndef    = 0xffffffff
)

func aclBlob(user, group, mask, other uint16) []byte {
	b := make([]byte, 4+4*8)
	binary.LittleEndian.PutUint32(b, 2)
	for i, e := range [][2]uint16{{aclUserObj, user}, {aclGroupObj, group}, {aclMask, mask}, {aclOther, other}} {
		o := 4 + i*8
		binary.LittleEndian.PutUint16(b[o:], e[0])
		binary.LittleEndian.PutUint16(b[o+2:], e[1])
		binary.LittleEndian.PutUint32(b[o+4:], aclUndef)
	}
	return b
}

// SetDefaultACL makes new entries in dir group rw(x) whatever the creator's
// umask (u::rwx g::rwx m::rwx o::---).
func SetDefaultACL(dir string) error {
	return unix.Lsetxattr(dir, "system.posix_acl_default", aclBlob(7, 7, 7, 0), 0)
}

// Mounted reports whether path is a mount point (/proc/self/mountinfo).
func Mounted(path string) (bool, error) {
	fh, e := os.Open("/proc/self/mountinfo")
	if e != nil {
		return false, e
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) > 4 && unescapeMount(fields[4]) == path {
			return true, nil
		}
	}
	return false, sc.Err()
}

func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, e := strconv.ParseUint(s[i+1:i+4], 8, 8); e == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Seat is one seat user on the node.
type Seat struct {
	SysUser string // u_mk_<12 hex>
	UID     int
	GID     int // primary group
	Home    string
	Tag     string // short seat tag for clash names
}

// Attach joins seat to the account group, merges its existing workspace into
// the account directory (once) and bind-mounts the account directory on
// ~/workspace. Idempotent: an already attached seat only gets the mount back
// (node reboot).
func (f *FS) Attach(ctx context.Context, key string, seat Seat) error {
	dir, gid, e := f.Ensure(ctx, key)
	if e != nil {
		return e
	}
	c, cancel := context.WithTimeout(ctx, 30*time.Second)
	_, e = f.Runner.Run(c, "/usr/sbin/usermod", "--append", "--groups", GroupName(key), seat.SysUser)
	cancel()
	if e != nil {
		return fmt.Errorf("usermod: %w", e)
	}
	if e = checkOwned(seat.Home, seat.UID, seat.GID, true); e != nil {
		return e
	}
	ws := filepath.Join(seat.Home, "workspace")
	mounted, e := Mounted(ws)
	if e != nil {
		return e
	}
	if mounted {
		if same(ws, dir) {
			return nil
		}
		return ErrUnsafe
	}
	// Can this node bind-mount at all (a node in a container may not)? Probe
	// before moving any file, so a refusal leaves the seat's files in place.
	if e = probeBind(f.root(), dir); e != nil {
		return e
	}
	st, e := os.Lstat(ws)
	switch {
	case errors.Is(e, os.ErrNotExist):
		if e = os.Mkdir(ws, 0700); e != nil {
			return e
		}
		if e = os.Lchown(ws, seat.UID, seat.GID); e != nil {
			return e
		}
	case e != nil:
		return e
	case !st.IsDir() || st.Mode()&os.ModeSymlink != 0:
		return ErrUnsafe
	default:
		if e = checkOwned(ws, seat.UID, seat.GID, true); e != nil {
			// a group-writable old workspace is still the seat's own
			if s, ok := st.Sys().(*syscall.Stat_t); !ok || int(s.Uid) != seat.UID {
				return ErrUnsafe
			}
		}
		if e = f.Merge(ws, dir, seat.Tag, gid); e != nil {
			return e
		}
	}
	if e = unix.Mount(dir, ws, "", unix.MS_BIND, ""); e != nil {
		return fmt.Errorf("bind mount: %w", e)
	}
	if !same(ws, dir) {
		_ = unix.Unmount(ws, unix.MNT_DETACH)
		return ErrUnsafe
	}
	return nil
}

func same(a, b string) bool {
	var x, y unix.Stat_t
	return unix.Stat(a, &x) == nil && unix.Stat(b, &y) == nil && x.Dev == y.Dev && x.Ino == y.Ino
}

// Detach unmounts ~/workspace of a seat home and verifies it is gone. It
// must run before any recursive delete of the home (userdel --remove would
// otherwise walk into the account's shared files).
func Detach(home string) error {
	ws := filepath.Join(home, "workspace")
	for i := 0; i < 8; i++ {
		m, e := Mounted(ws)
		if e != nil {
			return e
		}
		if !m {
			return nil
		}
		if e = unix.Unmount(ws, unix.MNT_DETACH); e != nil && !errors.Is(e, unix.EINVAL) {
			return e
		}
	}
	return ErrStillMounted
}

// Merge moves every entry of src into dst. A name that exists on both sides
// keeps both: directories merge recursively, anything else from src becomes
// "<name>.seat-<tag>" (then -2, -3 ...). Each clash is logged. src stays as
// an empty directory. Same file system: renames only, no copies.
func (f *FS) Merge(src, dst, tag string, gid int) error {
	entries, e := os.ReadDir(src)
	if e != nil {
		return e
	}
	for _, ent := range entries {
		name := ent.Name()
		from, to := filepath.Join(src, name), filepath.Join(dst, name)
		ts, e := os.Lstat(to)
		if errors.Is(e, os.ErrNotExist) {
			if e = os.Rename(from, to); e != nil {
				return e
			}
			continue
		}
		if e != nil {
			return e
		}
		fs, e := os.Lstat(from)
		if e != nil {
			return e
		}
		if fs.IsDir() && ts.IsDir() && fs.Mode()&os.ModeSymlink == 0 && ts.Mode()&os.ModeSymlink == 0 {
			if e = f.Merge(from, to, tag, gid); e != nil {
				return e
			}
			if e = os.Remove(from); e != nil {
				return e
			}
			continue
		}
		alt := clashName(dst, name, tag)
		if e = os.Rename(from, filepath.Join(dst, alt)); e != nil {
			return e
		}
		f.logf("merge clash: %s kept as %s", filepath.Join(rel(dst), name), alt)
	}
	return f.Heal(dst, gid)
}

func rel(p string) string { return filepath.Base(p) }

func clashName(dir, name, tag string) string {
	base := name + ".seat-" + tag
	alt := base
	for i := 2; ; i++ {
		if _, e := os.Lstat(filepath.Join(dir, alt)); errors.Is(e, os.ErrNotExist) {
			return alt
		}
		alt = base + "-" + strconv.Itoa(i)
	}
}

// Heal puts every entry under dir back into the shared shape: group = the
// account group, group may read and write (and enter / execute where the
// owner may), no "other" bits, directories setgid with the default ACL.
// It repairs what an agent changed on purpose (chmod 600, files moved in from
// /tmp with the seat's own group); symlinks are re-grouped only, never
// followed.
func (f *FS) Heal(dir string, gid int) error { return f.heal(dir, gid, 0) }

// HealChanged is Heal limited to entries whose ctime is at or after since
// (a chmod, chgrp, create or rename-in sets ctime): the quick pass for
// accounts with two or more seats. Older entries are only walked, not
// changed; the full pass (Heal, every attach) still covers everything.
func (f *FS) HealChanged(dir string, gid int, since time.Time) error {
	return f.heal(dir, gid, since.UnixNano())
}

func (f *FS) heal(dir string, gid int, since int64) error {
	return filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // vanished while walking
		}
		st, e := os.Lstat(p)
		if e != nil {
			return nil
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		if since > 0 && s.Ctim.Nano() < since {
			return nil
		}
		if st.Mode()&os.ModeSymlink != 0 {
			if int(s.Gid) != gid {
				_ = os.Lchown(p, -1, gid)
			}
			return nil
		}
		if !st.IsDir() && !st.Mode().IsRegular() {
			return nil // sockets, fifos: leave
		}
		if int(s.Gid) != gid {
			if e = os.Lchown(p, -1, gid); e != nil {
				return nil
			}
		}
		perm := uint32(s.Mode) & 07777
		want := perm &^ 0007
		want |= 0060
		if perm&0100 != 0 {
			want |= 0010
		}
		if st.IsDir() {
			want |= 02070
		}
		if p != dir && want != perm {
			if e = unix.Fchmodat(unix.AT_FDCWD, p, want, 0); e == nil {
				f.logf("repaired mode %04o -> %04o: %s", perm, want, filepath.Base(p))
			}
		}
		if st.IsDir() && p != dir {
			_ = SetDefaultACL(p)
		}
		return nil
	})
}

// Release removes the account directory and its group. The caller has
// checked that no seat of the account is left on the node (the retention of
// the last one has ended).
func (f *FS) Release(ctx context.Context, key string) error {
	if !keyRe.MatchString(key) {
		return ErrRef
	}
	dir := f.Dir(key)
	if e := os.RemoveAll(dir); e != nil {
		return e
	}
	if _, e := lookupGID(GroupName(key)); e == nil {
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, e = f.Runner.Run(c, "/usr/sbin/groupdel", GroupName(key))
		cancel()
		return e
	}
	return nil
}

// WorkspaceOK is the owner check for a seat's ~/workspace that is an account
// directory: root-owned, mode 2770 exactly, group owa_<12 hex>, and uid a
// member of that group. Anything else is refused (the private per-seat shape
// is checked by the caller's old rule).
func WorkspaceOK(s *syscall.Stat_t, uid uint32) bool {
	if s == nil || s.Uid != 0 || s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Mode&07777 != 02770 {
		return false
	}
	g, e := user.LookupGroupId(strconv.FormatUint(uint64(s.Gid), 10))
	if e != nil || !strings.HasPrefix(g.Name, GroupPrefix) || !keyRe.MatchString(strings.TrimPrefix(g.Name, GroupPrefix)) {
		return false
	}
	u, e := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if e != nil {
		return false
	}
	ids, e := u.GroupIds()
	if e != nil {
		return false
	}
	for _, id := range ids {
		if id == g.Gid {
			return true
		}
	}
	return false
}

// MountedFrom reports whether mountpoint is a bind mount of the account
// directory of key (mountinfo root ends in /ws/<key>). Readable without
// privileges, so the unprivileged web can tell Desktop the account path.
func MountedFrom(mountpoint, key string) bool {
	if !keyRe.MatchString(key) {
		return false
	}
	fh, e := os.Open("/proc/self/mountinfo")
	if e != nil {
		return false
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) > 4 && unescapeMount(f[4]) == mountpoint && strings.HasSuffix(unescapeMount(f[3]), "/ws/"+key) {
			return true
		}
	}
	return false
}

func probeBind(root, dir string) error {
	p, e := os.MkdirTemp(root, ".probe-")
	if e != nil {
		return e
	}
	defer os.Remove(p)
	if e = unix.Mount(dir, p, "", unix.MS_BIND, ""); e != nil {
		return fmt.Errorf("bind mount not available: %w", e)
	}
	return unix.Unmount(p, unix.MNT_DETACH)
}
