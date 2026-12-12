//go:build linux

package ideextensions

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallRemoteSSHPinned(t *testing.T) {
	home := t.TempDir()
	vsix := filepath.Join(t.TempDir(), "c.vsix")
	if err := os.WriteFile(vsix, []byte("pinned"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("pinned"))
	f, _ := os.Open(vsix)
	defer f.Close()
	cli := filepath.Join(home, ".vscode-server/cli/servers/Stable-abc/server/bin/code-server")
	_ = os.MkdirAll(filepath.Dir(cli), 0o700)
	// fake server CLI: records the call and "installs" Claude Code
	script := "#!/bin/sh\necho \"$@\" >> " + home + "/calls\nmkdir -p " + home + "/.vscode-server/extensions/anthropic.claude-code-" + ClaudeCodePinnedVersion + "-linux-x64\n"
	if err := os.WriteFile(cli, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	env := installEnvironment{home: home, uid: os.Getuid(), approvedDigest: strings.Repeat("0", 64), remoteCLI: func() string { return remoteServerCLI(home, os.Getuid()) }}
	files := InstallFiles{ClaudeCode: f, ClaudeCodeSHA256: hex.EncodeToString(sum[:])}
	r := InstallResult{}
	installRemoteSSH(context.Background(), env, files, &r)
	if strings.Join(r.Installed, ",") != "remote-ssh:"+ClaudeCodeExtensionID {
		t.Fatalf("result %+v", r)
	}
	r = InstallResult{}
	installRemoteSSH(context.Background(), env, files, &r)
	calls, _ := os.ReadFile(filepath.Join(home, "calls"))
	if len(r.Installed) != 0 || strings.Count(string(calls), "--install-extension") != 1 {
		t.Fatalf("pinned version reinstalled: %s %+v", calls, r)
	}
	_ = os.RemoveAll(filepath.Join(home, ".vscode-server/cli"))
	_ = os.RemoveAll(filepath.Join(home, ".vscode-server/extensions"))
	installRemoteSSH(context.Background(), env, files, &r)
	if len(r.Installed) != 0 {
		t.Fatal("installed without a VS Code server")
	}
}
