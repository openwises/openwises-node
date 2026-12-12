//go:build linux

package ideextensions

// Pinned extensions for VS Code Remote-SSH (owner 2026-11-14): Desktop
// 「在 VS Code 中打开」 runs the user's local VS Code with its extensions in
// ~/.vscode-server on the node. China users often cannot reach the
// marketplace, and versions must match the web IDE, so the extensions run
// installs the same pinned Codex and Claude Code VSIXs there, through the
// VS Code server that the user's own first connect placed under
// ~/.vscode-server/cli/servers. No server yet: nothing to do (Desktop's
// remote.SSH.defaultExtensions marketplace install remains the fallback,
// and the next extensions run pins it).

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type remotePin struct {
	id, version, digest string
	file                *os.File
}

// remoteServerCLI is the newest VS Code server CLI in the user's home, or "".
func remoteServerCLI(home string, uid int) string {
	matches, _ := filepath.Glob(filepath.Join(home, ".vscode-server/cli/servers/Stable-*/server/bin/code-server"))
	best, bestTime := "", time.Time{}
	for _, m := range matches {
		info, e := os.Lstat(m)
		if e != nil || !info.Mode().IsRegular() {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != uid || info.Mode().Perm()&0022 != 0 {
			continue
		}
		if info.ModTime().After(bestTime) {
			best, bestTime = m, info.ModTime()
		}
	}
	return best
}

func remoteInstalled(home, id, version string) bool {
	m, _ := filepath.Glob(filepath.Join(home, ".vscode-server/extensions", strings.ToLower(id)+"-"+version+"*"))
	return len(m) > 0
}

func installRemoteSSH(ctx context.Context, env installEnvironment, files InstallFiles, result *InstallResult) {
	if env.remoteCLI == nil {
		return
	}
	cli := env.remoteCLI()
	if cli == "" {
		return
	}
	pins := []remotePin{{CodexExtensionID, ApprovedExtensionVersion, env.approvedDigest, files.Codex}}
	if files.ClaudeCodeSHA256 != "" {
		pins = append(pins, remotePin{ClaudeCodeExtensionID, ClaudeCodePinnedVersion, files.ClaudeCodeSHA256, files.ClaudeCode})
	}
	for _, p := range pins {
		if ctx.Err() != nil {
			return
		}
		if p.file == nil || remoteInstalled(env.home, p.id, p.version) {
			continue
		}
		path, cleanup, e := copyInstallArtifact(p.file, p.digest, MaxVSIXBytes)
		if e == nil {
			c, cancel := context.WithTimeout(ctx, 300*time.Second)
			cmd := exec.CommandContext(c, cli, "--install-extension", path, "--force")
			cmd.Dir = env.home
			cmd.Env = []string{"HOME=" + env.home, "PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
			cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
			cmd.WaitDelay = time.Second
			if cmd.Run() == nil && remoteInstalled(env.home, p.id, p.version) {
				result.Installed = append(result.Installed, "remote-ssh:"+p.id)
			}
			// best effort: a failure never makes the web IDE incomplete
			cancel()
		}
		if cleanup() != nil {
			result.CleanupPending = true
		}
	}
}
