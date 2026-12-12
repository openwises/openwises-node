//go:build linux

package ide

// Existing seats get the managed Claude Code start mode in
// ~/.claude/settings.json at the node update (2026-11-21: acceptEdits),
// not only at their next IDE start: ide-settings-migrate -claude-first-run.
// Only permissions.defaultMode changes (claudesettings.NativePermissionDefault:
// a user's own non-auto choice is kept); a missing file is left to the IDE.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"syscall"

	"openwises/platform/internal/claudesettings"
)

// MigrateNativePermission reports "added", "unchanged" or "no_settings".
func MigrateNativePermission(home ManagedHome) (string, error) {
	fd, e := syscall.Open(home.Path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return "", e
	}
	root := os.NewFile(uintptr(fd), "ide-home")
	defer root.Close()
	if info, e := root.Stat(); e != nil || !ownPasswordPrivate(info, home, true) {
		return "", ErrSettingsUnsafe
	}
	dir, e := openOwnedDir(int(root.Fd()), ".claude", home)
	if errors.Is(e, syscall.ENOENT) {
		return "no_settings", nil
	}
	if e != nil {
		return "", e
	}
	defer dir.Close()
	cur, e := readOwnedFile(dir, "settings.json", home, 1<<20)
	if errors.Is(e, syscall.ENOENT) {
		return "no_settings", nil
	}
	if e != nil {
		return "", e
	}
	next, e := claudesettings.NativePermissionDefault(cur)
	if e != nil {
		return "not_plain_json", nil
	}
	if bytes.Equal(next, cur) {
		return "unchanged", nil
	}
	var nonce [8]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return "", e
	}
	temp := ".openwises-settings-" + hex.EncodeToString(nonce[:])
	if e = writeAt(dir, temp, append(next, '\n'), home, 0o600); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return "", e
	}
	if e = syscall.Renameat(int(dir.Fd()), temp, int(dir.Fd()), "settings.json"); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return "", e
	}
	return "added", nil
}
