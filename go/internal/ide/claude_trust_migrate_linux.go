//go:build linux

package ide

// Claude folder trust (owner 2026-11-14): Claude Code reads a folder's
// trust from projects[<dir>].hasTrustDialogAccepted in the account's
// ~/.claude.json (folders below a trusted one inherit it; the home
// folder's trust is never recorded). The managed Claude profile writes it
// at the next IDE start; MigrateClaudeTrust writes it now for an existing
// workspace (run as root, like MigrateIDESettings): only that one record
// changes, the file is copied to .claude.json.openwises-bak-<UTC time>
// first, and a missing file is created with just the record.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"openwises/platform/internal/claudesettings"
)

// MigrateClaudeTrust trusts <home>/workspace for Claude Code.
func MigrateClaudeTrust(home ManagedHome, now time.Time, dryRun bool) (SettingsMigration, error) {
	return migrateClaudeJSON(home, now, dryRun, false)
}

// MigrateClaudeFirstRun trusts <home>/workspace and marks Claude Code's
// first run as done (claudesettings.SeedOnboarding): no theme picker and
// no auto-mode offer at a seat's first claude (1.0.13; existing seats get
// it at the node update).
func MigrateClaudeFirstRun(home ManagedHome, now time.Time, dryRun bool) (SettingsMigration, error) {
	return migrateClaudeJSON(home, now, dryRun, true)
}

func migrateClaudeJSON(home ManagedHome, now time.Time, dryRun, onboarding bool) (SettingsMigration, error) {
	fd, e := syscall.Open(home.Path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return SettingsMigration{}, e
	}
	dir := os.NewFile(uintptr(fd), "ide-home")
	defer dir.Close()
	if info, e := dir.Stat(); e != nil || !ownPasswordPrivate(info, home, true) {
		return SettingsMigration{}, ErrSettingsUnsafe
	}
	const name = ".claude.json"
	var raw []byte
	mode := os.FileMode(0o600)
	exists := false
	sfd, e := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	switch {
	case errors.Is(e, syscall.ENOENT):
		raw = []byte("{}")
	case e != nil:
		return SettingsMigration{}, e
	default:
		exists = true
		sf := os.NewFile(uintptr(sfd), "claude-json")
		info, e := sf.Stat()
		if e != nil {
			sf.Close()
			return SettingsMigration{}, e
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || st.Nlink != 1 || int(st.Uid) != home.UID || info.Mode().Perm()&0022 != 0 || info.Size() > 8*settingsMaxBytes {
			sf.Close()
			return SettingsMigration{}, ErrSettingsUnsafe
		}
		mode = info.Mode().Perm()
		raw, e = io.ReadAll(io.LimitReader(sf, 8*settingsMaxBytes+1))
		sf.Close()
		if e != nil {
			return SettingsMigration{}, e
		}
	}
	trusted, e := claudesettings.TrustProject(raw, filepath.Join(home.Path, "workspace"))
	if e != nil {
		return SettingsMigration{Status: "not_plain_json"}, nil
	}
	var added []string
	if string(trusted) != string(raw) {
		added = append(added, "projects["+filepath.Join(home.Path, "workspace")+"].hasTrustDialogAccepted")
	}
	next := trusted
	if onboarding {
		if next, e = claudesettings.SeedOnboarding(trusted); e != nil {
			return SettingsMigration{Status: "not_plain_json"}, nil
		}
		if string(next) != string(trusted) {
			added = append(added, "onboarding")
		}
	}
	if exists && len(added) == 0 {
		return SettingsMigration{Status: "unchanged"}, nil
	}
	out := SettingsMigration{Status: "added", Added: added}
	if dryRun {
		return out, nil
	}
	if exists {
		out.Backup = name + ".openwises-bak-" + now.UTC().Format("20060102T150405Z")
		if e = writeAt(dir, out.Backup, raw, home, mode); e != nil {
			return SettingsMigration{}, e
		}
	}
	var nonce [8]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return SettingsMigration{}, e
	}
	temp := ".openwises-claude-" + hex.EncodeToString(nonce[:])
	if e = writeAt(dir, temp, append(next, '\n'), home, mode); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return SettingsMigration{}, e
	}
	if e = syscall.Renameat(int(dir.Fd()), temp, int(dir.Fd()), name); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return SettingsMigration{}, e
	}
	_ = dir.Sync()
	return out, nil
}
