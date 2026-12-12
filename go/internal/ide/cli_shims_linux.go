//go:build linux

package ide

// Terminal `claude` and `codex` for workspace users (owner 2026-11-14:
// Desktop 「打开 Claude」 runs `command -v claude` in a login shell). The
// node ships no system CLI; these two shims in ~/.local/bin (on PATH for
// login shells) run the binaries already inside the pinned IDE extensions:
//   - claude: Claude Code's bundled native binary. ~/.claude/settings.json
//     (written by the Claude setup) routes it through the OpenWises gateway
//     in default mode, exactly like the IDE panel.
//   - codex: the scoped Codex launcher the IDE uses, which supplies the
//     gateway key from the private provider file and pins the provider.
// Nothing is downloaded; no key is written into the shims.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"openwises/platform/internal/ideextensions"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// claudeShim prefers the node-pinned extension version: with several
// anthropic.claude-code-* directories (an auto-updated or older copy) the last
// glob match used to win and the CLI drifted from the pin (pilot node 2026-11-20).
var claudeShim = `#!/bin/sh
# OpenWises: Claude Code CLI from the IDE extension; ~/.claude/settings.json
# sends it through the OpenWises gateway. Managed file, rewritten at IDE start.
c=
for b in "$HOME"/.local/share/code-server/extensions/anthropic.claude-code-*/resources/native-binary/claude; do
  [ -x "$b" ] && c=$b
done
for b in "$HOME"/.local/share/code-server/extensions/anthropic.claude-code-` + ideextensions.ClaudeCodePinnedVersion + `-*/resources/native-binary/claude; do
  [ -x "$b" ] && c=$b
done
# The version is pinned by the node: no self-update, no update warning.
export DISABLE_AUTOUPDATER=1
[ -n "$c" ] || [ ! -x /usr/local/bin/claude ] || c=/usr/local/bin/claude
[ -n "$c" ] || { echo 'claude: Claude Code is not installed on this node yet.' >&2; exit 127; }
exec "$c" "$@"
`

const codexShim = `#!/bin/sh
# OpenWises: Codex CLI through the scoped launcher the IDE uses (OpenWises
# gateway, key never on the command line). Managed file, rewritten at IDE start.
# The signed node release supplies this public, non-setuid launcher. Existing
# profiles get current startup defaults without first opening the IDE.
g="/opt/openwises/current/bin/openwises-codex-scoped-launcher"
if [ -L /opt/openwises/current ] && [ ! -d /opt/openwises/current ]; then
  echo 'codex: the node launcher release is unavailable.' >&2
  exit 78
fi
if [ -e "$g" ] || [ -L "$g" ]; then
  exec "$g" "$@"
  exit 78
fi
# Legacy nodes have no public entry. Never fallback after its refusal/failure.
l="$HOME/.codex/openwises/launcher.py"
[ -x "$l" ] || { echo 'codex: Codex is not set up in this workspace (not in the plan, or open the IDE once).' >&2; exit 127; }
exec "$l" "$@"
`

// EnsureCLIShims writes ~/.local/bin/claude and ~/.local/bin/codex when
// missing or different. A user's own file of the same name that is not ours
// is left alone. Root caller; no link is followed.
func EnsureCLIShims(home ManagedHome) error {
	fd, e := syscall.Open(home.Path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	dir := os.NewFile(uintptr(fd), "ide-home")
	defer func() { dir.Close() }()
	if info, e := dir.Stat(); e != nil || !ownPasswordPrivate(info, home, true) {
		return ErrSettingsUnsafe
	}
	for _, part := range []string{".local", "bin"} {
		if e = syscall.Mkdirat(int(dir.Fd()), part, 0o755); e == nil {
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
	var first error
	for name, body := range map[string]string{"claude": claudeShim, "codex": codexShim} {
		if e := writeShim(dir, name, body, home); e != nil && first == nil {
			first = e
		}
	}
	return first
}

func writeShim(dir *os.File, name, body string, home ManagedHome) error {
	cur, e := readOwnedFile(dir, name, home, 64<<10)
	if e != nil && name == "claude" && claudeSelfInstalled(dir) {
		// Claude Code's own installer replaced our shim with a link into
		// ~/.local/share/claude/versions (self-update). The version is pinned
		// by the node: put the shim back (the link only, nothing deleted).
		e = syscall.ENOENT
	}
	switch {
	case e == nil && string(cur) == body:
		return nil
	case e == nil && !isOurShim(cur):
		return nil // the user's own command: never replaced
	case e != nil && !errors.Is(e, syscall.ENOENT):
		return e
	}
	var nonce [8]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	temp := ".openwises-" + name + "-" + hex.EncodeToString(nonce[:])
	if e = writeAt(dir, temp, []byte(body), home, 0o755); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return e
	}
	if e = syscall.Renameat(int(dir.Fd()), temp, int(dir.Fd()), name); e != nil {
		syscall.Unlinkat(int(dir.Fd()), temp)
		return e
	}
	return nil
}

func isOurShim(b []byte) bool {
	return strings.Contains(string(b), "# OpenWises: Claude Code CLI") || strings.Contains(string(b), "# OpenWises: Codex CLI")
}

// readOwnedFile reads a regular, single-link file owned by the home user.
func readOwnedFile(dir *os.File, name string, home ManagedHome, max int64) ([]byte, error) {
	fd, e := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return nil, e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || st.Nlink != 1 || int(st.Uid) != home.UID || info.Size() > max {
		return nil, ErrSettingsUnsafe
	}
	return io.ReadAll(io.LimitReader(f, max+1))
}

// claudeSelfInstalled: ~/.local/bin/claude is a symbolic link made by
// Claude Code's native installer/updater (target in .local/share/claude/).
func claudeSelfInstalled(dir *os.File) bool {
	target, e := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(dir.Fd())) + "/claude")
	return e == nil && strings.Contains(target, "/.local/share/claude/")
}
