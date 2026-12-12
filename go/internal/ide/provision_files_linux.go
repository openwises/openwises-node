//go:build linux

package ide

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"openwises/platform/internal/sharedws"
	"os"
	"strings"
	"syscall"
)

const provisionSettings = `{"workbench.startupEditor":"none","extensions.autoUpdate":false,"extensions.autoCheckUpdates":false,"workbench.secondarySideBar.defaultVisibility":"hidden","chatgpt.openOnStartup":false,"claudeCode.preferredLocation":"panel","telemetry.telemetryLevel":"off","terminal.integrated.profiles.linux":{"bash":{"path":"/bin/bash","args":["-l"]}},"terminal.integrated.defaultProfile.linux":"bash","editor.pasteAs.enabled":true,"editor.dropIntoEditor.enabled":true,"markdown.editor.filePaste.enabled":"always","markdown.editor.drop.enabled":"always","markdown.editor.filePaste.copyIntoWorkspace":"mediaFiles","markdown.editor.drop.copyIntoWorkspace":"mediaFiles","markdown.copyFiles.destination":{"**/*":"images/"},"explorer.confirmPasteNative":false,"workbench.view.alwaysShowHeaderActions":true,"editor.minimap.enabled":false,"terminal.integrated.rightClickBehavior":"copyPaste","terminal.integrated.enableMultiLinePasteWarning":"never"}` + "\n"

func provisionDir(root *os.File, parts []string, home ManagedHome) (*os.File, error) {
	fd, e := syscall.Dup(int(root.Fd()))
	if e != nil {
		return nil, e
	}
	current := os.NewFile(uintptr(fd), "ide-parent")
	for _, part := range parts {
		created := false
		if e = syscall.Mkdirat(int(current.Fd()), part, 0700); e == nil {
			created = true
		} else if e != syscall.EEXIST {
			current.Close()
			return nil, e
		}
		next, e := syscall.Openat(int(current.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		current.Close()
		if e != nil {
			return nil, e
		}
		current = os.NewFile(uintptr(next), "ide-managed-directory")
		if created {
			if e = current.Chown(home.UID, home.GID); e != nil {
				current.Close()
				return nil, e
			}
		}
		info, e := current.Stat()
		if e != nil {
			current.Close()
			return nil, e
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		shared := ok && part == "workspace" && len(parts) == 1 && sharedws.WorkspaceOK(st, uint32(home.UID))
		if !shared && (!ok || int(st.Uid) != home.UID || int(st.Gid) != home.GID || !info.IsDir() || info.Mode().Perm()&0022 != 0) {
			current.Close()
			return nil, ErrProvisionDependency
		}
	}
	return current, nil
}
func provisionOnlyMissing(root *os.File, path string, data []byte, home ManagedHome) error {
	parts := strings.Split(path, "/")
	parent, e := provisionDir(root, parts[:len(parts)-1], home)
	if e != nil {
		return e
	}
	defer parent.Close()
	name := parts[len(parts)-1]
	fd, e := syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e == nil {
		f := os.NewFile(uintptr(fd), "existing-user-file")
		defer f.Close()
		info, e := f.Stat()
		if e != nil {
			return e
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || st.Nlink != 1 || int(st.Uid) != home.UID || info.Mode().Perm()&0022 != 0 {
			return ErrProvisionDependency
		}
		return nil
	}
	if e != syscall.ENOENT {
		return e
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	temp := ".openwises-ide-seed-" + hex.EncodeToString(nonce[:])
	fd, e = syscall.Openat(int(parent.Fd()), temp, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "new-user-default")
	defer f.Close()
	defer syscall.Unlinkat(int(parent.Fd()), temp)
	if e = f.Chown(home.UID, home.GID); e != nil {
		return e
	}
	if _, e = f.Write(data); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	prefix := fmt.Sprintf("/proc/self/fd/%d/", parent.Fd())
	if e = os.Link(prefix+temp, prefix+name); e != nil && !errors.Is(e, os.ErrExist) {
		return e
	}
	return parent.Sync()
}
func provisionBootstrap(home ManagedHome, locale string) error {
	fd, e := syscall.Open(home.Path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	root := os.NewFile(uintptr(fd), "ide-home")
	defer root.Close()
	info, e := root.Stat()
	if e != nil || !ownPasswordPrivate(info, home, true) {
		return ErrProvisionDependency
	}
	if e = provisionOnlyMissing(root, ".local/share/code-server/User/settings.json", []byte(provisionSettings), home); e != nil {
		return e
	}
	// UI language is not forced (owner 2026-11-14): code-server follows the
	// browser/default; our extension localises its own strings.
	_ = EnsureCLIShims(home)    // terminal claude/codex (best effort)
	_ = EnsureAgentGuides(home) // how files reach the workspace (best effort)
	_ = EnsureRemoteSSHSettings(home)
	_, _ = EnsureUserTmpdir(home) // TMPDIR off the shared /tmp (best effort)
	workspace, e := provisionDir(root, []string{"workspace"}, home)
	if e != nil {
		return e
	}
	return workspace.Close()
}

// codeServerLocale is the code-server UI language for an account language
// (owner 2026-11-14): Chinese for zh accounts and accounts without a
// language (the node default), English for every other language.
func codeServerLocale(lang string) string {
	l := strings.ToLower(strings.TrimSpace(lang))
	if l == "" || strings.HasPrefix(l, "zh") {
		return "zh-cn"
	}
	return "en"
}
