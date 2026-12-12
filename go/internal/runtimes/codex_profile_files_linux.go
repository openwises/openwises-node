//go:build linux

package runtimes

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"syscall"

	"openwises/platform/internal/codexownership"
)

// LegacyCodexSetupLock coordinates with the existing managed Python profile;
// keeping this compatibility identifier prevents a parallel lock namespace.
const LegacyCodexSetupLock = ".codex/openwises/setup.lock"

type codexLockedFiles struct {
	root    *os.Root
	locks   []*os.File
	context codexownership.FileContext
	last    map[string][]byte
	changed []string
}

func (f *codexLockedFiles) close() {
	for n := len(f.locks) - 1; n >= 0; n-- {
		syscall.Flock(int(f.locks[n].Fd()), syscall.LOCK_UN)
		f.locks[n].Close()
	}
	f.root.Close()
}
func (f *codexLockedFiles) noteChanged(path string) {
	for _, p := range f.changed {
		if p == path {
			return
		}
	}
	f.changed = append(f.changed, path)
}
func lockCodexFiles(c codexownership.FileContext) (*codexLockedFiles, error) {
	if !validSettingsPath(c.Home, CodexConfigPath) || c.UID <= 0 || c.GID < 0 {
		return nil, ErrSettingsPath
	}
	root, e := os.OpenRoot(c.Home)
	if e != nil {
		return nil, e
	}
	f := &codexLockedFiles{root: root, context: c, last: map[string][]byte{}}
	fail := func(e error) (*codexLockedFiles, error) { f.close(); return nil, e }
	i, e := root.Stat(".")
	if e != nil || !private(i, c.UID, c.GID, true) || i.Mode().Perm() != 0700 {
		return fail(ErrSettingsOwnership)
	}
	for _, path := range []string{".openwises-runtime-settings.lock", LegacyCodexSetupLock} {
		parent, name, e := f.parent(path, true)
		if e != nil {
			return fail(e)
		}
		lock, e := parent.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
		if e == nil {
			e = ownNew(lock, c.UID, c.GID)
		} else if os.IsExist(e) {
			lock, e = parent.OpenFile(name, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		}
		parent.Close()
		if e != nil {
			if lock != nil {
				lock.Close()
			}
			return fail(e)
		}
		i, e := lock.Stat()
		if e != nil || !private(i, c.UID, c.GID, false) {
			lock.Close()
			return fail(ErrSettingsOwnership)
		}
		if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
			lock.Close()
			return fail(e)
		}
		f.locks = append(f.locks, lock)
	}
	return f, nil
}
func (f *codexLockedFiles) parent(path string, create bool) (*os.Root, string, error) {
	if path != CodexConfigPath && path != LegacyCodexSetupLock && path != ".openwises-runtime-settings.lock" && path != LegacyCodexProviderPath && path != LegacyCodexMarkerPath && path != ".local/share/code-server/User/settings.json" && path != ".local/share/code-server/Machine/settings.json" {
		return nil, "", ErrSettingsPath
	}
	parent, e := f.root.OpenRoot(".")
	if e != nil {
		return nil, "", e
	}
	parts := strings.Split(path, "/")
	for _, part := range parts[:len(parts)-1] {
		created := false
		if create {
			if e = parent.Mkdir(part, 0700); e == nil {
				created = true
			} else if !os.IsExist(e) {
				parent.Close()
				return nil, "", e
			}
		}
		i, e := parent.Lstat(part)
		if os.IsNotExist(e) {
			parent.Close()
			return nil, "", e
		}
		if e != nil || i.Mode()&os.ModeSymlink != 0 || !i.IsDir() {
			parent.Close()
			return nil, "", ErrSettingsOwnership
		}
		next, e := parent.OpenRoot(part)
		parent.Close()
		if e != nil {
			return nil, "", e
		}
		parent = next
		if created {
			d, e := parent.Open(".")
			if e != nil {
				parent.Close()
				return nil, "", e
			}
			e = ownNew(d, f.context.UID, f.context.GID)
			d.Close()
			if e != nil {
				parent.Close()
				return nil, "", e
			}
		}
		i, e = parent.Stat(".")
		if e != nil || !codexParentAllowed(i, f.context.UID, f.context.GID, path) {
			parent.Close()
			return nil, "", ErrSettingsOwnership
		}
	}
	return parent, parts[len(parts)-1], nil
}
func (f *codexLockedFiles) read(path string) ([]byte, bool, error) {
	p, n, e := f.parent(path, false)
	if e != nil {
		return nil, false, e
	}
	defer p.Close()
	return readSettings(p, n, f.context.UID, f.context.GID)
}
func (f *codexLockedFiles) write(path string, data []byte) error {
	if len(data) > MaxSettingsBytes {
		return ErrSettingsSize
	}
	p, n, e := f.parent(path, true)
	if e != nil {
		return e
	}
	defer p.Close()
	before, existed, e := readSettings(p, n, f.context.UID, f.context.GID)
	if e != nil {
		return e
	}
	if existed && bytes.Equal(before, data) {
		return nil
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	temp := ".openwises-codex-" + hex.EncodeToString(nonce[:])
	file, e := p.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer p.Remove(temp)
	if e = ownNew(file, f.context.UID, f.context.GID); e == nil {
		_, e = file.Write(data)
	}
	if e == nil {
		e = file.Sync()
	}
	closeErr := file.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	now, present, e := readSettings(p, n, f.context.UID, f.context.GID)
	if e != nil {
		return e
	}
	if present != existed || !bytes.Equal(now, before) {
		return ErrSettingsConflict
	}
	if e = p.Rename(temp, n); e != nil {
		return e
	}
	f.noteChanged(path)
	f.last[path] = append([]byte(nil), data...)
	d, e := p.Open(".")
	if e != nil {
		return ErrSettingsSync
	}
	defer d.Close()
	if e = d.Sync(); e != nil {
		return ErrSettingsSync
	}
	return nil
}

func (f *codexLockedFiles) readOptional(path string) ([]byte, bool, error) {
	p, n, e := f.parent(path, false)
	if e != nil {
		if errors.Is(e, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, e
	}
	defer p.Close()
	return readSettings(p, n, f.context.UID, f.context.GID)
}
