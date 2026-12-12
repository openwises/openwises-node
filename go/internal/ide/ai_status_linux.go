//go:build linux

package ide

// The IDE status bar (claude-startup ai-status.js) reads only the private
// snapshot ~/.config/openwises/ide-ai-status.json. Nothing wrote it after
// the Go port, so every workspace showed "Codex: Not configured" even when
// ide.codex.configure succeeded (owner 2026-11-14). The Codex bridge now
// publishes the outcome after each attempt.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"syscall"
	"time"

	"openwises/platform/internal/idecodexsetup"
)

// codexSnapshotCode maps a bridge outcome to a snapshot code ("" = none).
func codexSnapshotCode(outcome string) string {
	switch outcome {
	case CodexOutcomeConfigured:
		return "configured"
	case CodexOutcomeUnavailable:
		return "unavailable"
	case CodexOutcomeNotReady:
		return "not_configured"
	}
	return ""
}

// WriteAIStatusSnapshot writes the Codex snapshot into home (root caller).
func WriteAIStatusSnapshot(home ManagedHome, origin, code string, now time.Time) error {
	if origin == "" || code == "" {
		return errors.New("ide: no snapshot origin/code")
	}
	fd, e := syscall.Open(home.Path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	dir := os.NewFile(uintptr(fd), "ide-home")
	defer func() { dir.Close() }()
	if info, e := dir.Stat(); e != nil || !ownPasswordPrivate(info, home, true) {
		return ErrSettingsUnsafe
	}
	for _, part := range []string{".config", "openwises"} {
		if e = syscall.Mkdirat(int(dir.Fd()), part, 0o700); e == nil {
			if e = syscall.Fchownat(int(dir.Fd()), part, home.UID, home.GID, 0x100); e != nil {
				return e
			}
		} else if !errors.Is(e, syscall.EEXIST) {
			return e
		}
		next, e := openOwnedDir(int(dir.Fd()), part, home)
		if e != nil {
			return e
		}
		dir.Close()
		dir = next
	}
	// the reader requires ~/.config/openwises to be exactly 0700
	if info, e := dir.Stat(); e != nil || info.Mode().Perm() != 0o700 {
		return ErrSettingsUnsafe
	}
	body := idecodexsetup.SnapshotJSON(origin, now.Unix(), idecodexsetup.State{Code: code})
	var nonce [8]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	temp := ".ide-ai-status-" + hex.EncodeToString(nonce[:])
	if e = writeAt(dir, temp, []byte(body), home, 0o600); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return e
	}
	if e = syscall.Renameat(int(dir.Fd()), temp, int(dir.Fd()), "ide-ai-status.json"); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return e
	}
	return dir.Sync()
}

// publishCodexSnapshot is best effort: the status bar is informational.
func (b *codexStartBridge) publishCodexSnapshot(name string, now time.Time) {
	code := codexSnapshotCode(b.outcome)
	if code == "" || b.lookup == nil || b.cfg.PortalOrigin == "" {
		return
	}
	sys, e := SystemUsername(name)
	if e != nil {
		return
	}
	home, e := b.lookup(sys)
	if e != nil {
		return
	}
	_ = WriteAIStatusSnapshot(home, b.cfg.PortalOrigin, code, now)
}
