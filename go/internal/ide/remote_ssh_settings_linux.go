//go:build linux

package ide

// VS Code Remote-SSH (Desktop 「在 VS Code 中打开」, owner 2026-11-14): the
// user's local VS Code runs extensions in ~/.vscode-server on the node. The
// Codex extension there must use the same scoped launcher as the web IDE,
// so ~/.vscode-server/data/Machine/settings.json gets chatgpt.cliExecutable.
// Claude Code needs nothing: it reads ~/.claude/settings.json. Other keys in
// the file are kept; a file that is not plain JSON is left alone.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

const remoteSSHSettingsKey = "chatgpt.cliExecutable"

// EnsureRemoteSSHSettings sets chatgpt.cliExecutable for Remote-SSH (root
// caller; directories created owner-only, no link followed).
func EnsureRemoteSSHSettings(home ManagedHome) error {
	fd, e := syscall.Open(home.Path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	dir := os.NewFile(uintptr(fd), "ide-home")
	defer func() { dir.Close() }()
	if info, e := dir.Stat(); e != nil || !ownPasswordPrivate(info, home, true) {
		return ErrSettingsUnsafe
	}
	for _, part := range []string{".vscode-server", "data", "Machine"} {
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
	settings := map[string]json.RawMessage{}
	raw, e := readOwnedFile(dir, "settings.json", home, settingsMaxBytes)
	switch {
	case errors.Is(e, syscall.ENOENT):
	case e != nil:
		return e
	case len(bytes.TrimSpace(raw)) > 0:
		if json.Unmarshal(raw, &settings) != nil || settings == nil {
			return nil // comments or other content: not ours to rewrite
		}
	}
	want, _ := json.Marshal(filepath.Join(home.Path, ".codex/openwises/launcher.py"))
	if bytes.Equal(settings[remoteSSHSettingsKey], want) {
		return nil
	}
	settings[remoteSSHSettingsKey] = want
	out, e := json.MarshalIndent(settings, "", "  ")
	if e != nil {
		return e
	}
	var nonce [8]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	temp := ".openwises-settings-" + hex.EncodeToString(nonce[:])
	if e = writeAt(dir, temp, append(out, '\n'), home, 0o600); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return e
	}
	if e = syscall.Renameat(int(dir.Fd()), temp, int(dir.Fd()), "settings.json"); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return e
	}
	return nil
}
