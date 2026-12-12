//go:build linux

// Package runtimes supplies the filesystem adapter missing from the pure
// runtime configuration helpers. This first slice writes Claude native or
// extension settings on an explicitly supplied Linux runtime root. It does
// not discover homes, grant access, run a CLI, restart an IDE, or verify it.
package runtimes

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"openwises/platform/internal/claudesettings"
)

var (
	ErrSettingsPath      = errors.New("runtimes: explicit scoped settings path required")
	ErrSettingsOwnership = errors.New("runtimes: private single-owner runtime files required")
	ErrSettingsSize      = errors.New("runtimes: settings exceed size limit")
	ErrSettingsConflict  = errors.New("runtimes: settings changed while preparing write")
	ErrSettingsSync      = errors.New("runtimes: settings replaced but directory sync failed")
)

const MaxSettingsBytes = 1 << 20

// ClaudeSettingsRequest describes one authorized target, not an authorization
// claim. Root must already be a private directory of the explicit UID/GID.
// RelativePath is canonical and relative to it. Only newly created objects
// are chowned; existing homes/files are never recursively repaired.
type ClaudeSettingsRequest struct {
	Root, RelativePath string
	OwnerUID, OwnerGID int
	Mode               claudesettings.Mode
	Managed            []claudesettings.EnvVar
}

func (ClaudeSettingsRequest) String() string     { return "ClaudeSettingsRequest(redacted)" }
func (r ClaudeSettingsRequest) GoString() string { return r.String() }

// SettingsWrite reports filesystem state only. Status is configured_only,
// never CLI/extension_verified. An ErrSettingsSync result has Changed=true:
// callers must not assume a failing post-rename fsync means nothing changed.
type SettingsWrite struct {
	Changed bool
	Status  string
}

// private: owned by uid:gid. Files are owner-only (no group/other bits).
// Directories only refuse group/other WRITE: code-server and the login
// skeleton create ~/.local, ~/.local/share, ~/.local/share/code-server and
// its User dir 0755 inside the 0700 home, and every real workspace has them
// so (the Python writer accepted them). Nobody else can replace an entry in
// such a directory, which is what the path walk relies on.
func private(info os.FileInfo, uid, gid int, directory bool) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(s.Uid) != uid || int(s.Gid) != gid {
		return false
	}
	if directory {
		return info.Mode().Perm()&0022 == 0 && info.IsDir() && info.Mode()&os.ModeSymlink == 0
	}
	return info.Mode().Perm()&0077 == 0 && info.Mode().IsRegular() && s.Nlink == 1
}

func ownNew(f *os.File, uid, gid int) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ErrSettingsOwnership
	}
	if int(s.Uid) == uid && int(s.Gid) == gid {
		return nil
	}
	return f.Chown(uid, gid)
}

func readSettings(root *os.Root, name string, uid, gid int) ([]byte, bool, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !private(info, uid, gid, false) {
		return nil, false, ErrSettingsOwnership
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxSettingsBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > MaxSettingsBytes {
		return nil, false, ErrSettingsSize
	}
	return b, true, nil
}

// ApplyClaudeSettings performs one real, atomic settings merge. Cooperating
// writers serialize on a private root lock; the existing file is checked
// again before rename. Uncooperative same-UID editors must coordinate too;
// this is not an OS account isolation or multi-file transaction guarantee.
func validSettingsPath(root, relative string) bool {
	return filepath.IsAbs(root) && filepath.Clean(root) == root && filepath.IsLocal(relative) && filepath.Clean(relative) == relative && relative != "." && !strings.ContainsAny(relative, "\\\x00\r\n")
}

func ApplyClaudeSettings(req ClaudeSettingsRequest) (SettingsWrite, error) {
	if !validSettingsPath(req.Root, req.RelativePath) || req.OwnerUID < 0 || req.OwnerGID < 0 {
		return SettingsWrite{}, ErrSettingsPath
	}
	if _, err := claudesettings.Merge([]byte(`{}`), req.Managed, req.Mode); err != nil {
		return SettingsWrite{}, err
	}
	return applySettingsJSON(req, func(existing []byte) ([]byte, error) { return claudesettings.Merge(existing, req.Managed, req.Mode) })
}

func applySettingsJSON(req ClaudeSettingsRequest, transform func([]byte) ([]byte, error)) (SettingsWrite, error) {
	if !validSettingsPath(req.Root, req.RelativePath) || req.OwnerUID < 0 || req.OwnerGID < 0 {
		return SettingsWrite{}, ErrSettingsPath
	}
	info, err := os.Lstat(req.Root)
	if err != nil {
		return SettingsWrite{}, err
	}
	if !private(info, req.OwnerUID, req.OwnerGID, true) {
		return SettingsWrite{}, ErrSettingsOwnership
	}
	root, err := os.OpenRoot(req.Root)
	if err != nil {
		return SettingsWrite{}, err
	}
	defer root.Close()
	info, err = root.Stat(".")
	if err != nil {
		return SettingsWrite{}, err
	}
	if !private(info, req.OwnerUID, req.OwnerGID, true) {
		return SettingsWrite{}, ErrSettingsOwnership
	}
	const lockName = ".openwises-runtime-settings.lock"
	lock, err := root.OpenFile(lockName, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err == nil {
		if err = ownNew(lock, req.OwnerUID, req.OwnerGID); err != nil {
			lock.Close()
			return SettingsWrite{}, err
		}
	} else if errors.Is(err, os.ErrExist) {
		lock, err = root.OpenFile(lockName, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	}
	if err != nil {
		return SettingsWrite{}, err
	}
	defer lock.Close()
	info, err = lock.Stat()
	if err != nil {
		return SettingsWrite{}, err
	}
	if !private(info, req.OwnerUID, req.OwnerGID, false) {
		return SettingsWrite{}, ErrSettingsOwnership
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return SettingsWrite{}, err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	parent := root
	var opened []*os.Root
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			opened[i].Close()
		}
	}()
	parts := strings.Split(req.RelativePath, string(filepath.Separator))
	for _, part := range parts[:len(parts)-1] {
		created := false
		if err = parent.Mkdir(part, 0700); err == nil {
			created = true
		} else if !errors.Is(err, os.ErrExist) {
			return SettingsWrite{}, err
		}
		info, err = parent.Lstat(part)
		if err != nil {
			return SettingsWrite{}, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return SettingsWrite{}, ErrSettingsOwnership
		}
		next, err := parent.OpenRoot(part)
		if err != nil {
			return SettingsWrite{}, err
		}
		opened = append(opened, next)
		if created {
			f, e := next.Open(".")
			if e != nil {
				return SettingsWrite{}, e
			}
			e = ownNew(f, req.OwnerUID, req.OwnerGID)
			f.Close()
			if e != nil {
				return SettingsWrite{}, e
			}
		}
		info, err = next.Stat(".")
		if err != nil {
			return SettingsWrite{}, err
		}
		if !private(info, req.OwnerUID, req.OwnerGID, true) {
			return SettingsWrite{}, ErrSettingsOwnership
		}
		parent = next
	}
	name := parts[len(parts)-1]
	before, existed, err := readSettings(parent, name, req.OwnerUID, req.OwnerGID)
	if err != nil {
		return SettingsWrite{}, err
	}
	existing := before
	if !existed {
		existing = []byte(`{}`)
	}
	merged, err := transform(existing)
	if err != nil {
		return SettingsWrite{}, err
	}
	merged = append(merged, '\n')
	if len(merged) > MaxSettingsBytes {
		return SettingsWrite{}, ErrSettingsSize
	}
	result := SettingsWrite{Status: claudesettings.VerificationStatus(true, false, false, false)}
	if existed && bytes.Equal(before, merged) {
		return result, nil
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return SettingsWrite{}, err
	}
	temp := ".openwises-settings-" + hex.EncodeToString(nonce[:])
	f, err := parent.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return SettingsWrite{}, err
	}
	defer parent.Remove(temp)
	if err = ownNew(f, req.OwnerUID, req.OwnerGID); err == nil {
		_, err = f.Write(merged)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return SettingsWrite{}, err
	}
	now, present, err := readSettings(parent, name, req.OwnerUID, req.OwnerGID)
	if err != nil {
		return SettingsWrite{}, err
	}
	if present != existed || !bytes.Equal(now, before) {
		return SettingsWrite{}, ErrSettingsConflict
	}
	if err = parent.Rename(temp, name); err != nil {
		return SettingsWrite{}, err
	}
	result.Changed = true
	dir, err := parent.Open(".")
	if err != nil {
		return result, ErrSettingsSync
	}
	defer dir.Close()
	if err = dir.Sync(); err != nil {
		return result, ErrSettingsSync
	}
	return result, nil
}
