//go:build linux

package codexprocess

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestTerminalInvocationDoesNotRecurseIntoAppServer(t *testing.T) {
	for _, args := range [][]string{nil, {"fix the bug"}, {"--model", "codex/gpt-6.1-sol"}, {"-m", "gpt-5.1", "fix the bug"}} {
		if !terminalInvocation(args) {
			t.Fatal("terminal did not request defaults", args)
		}
	}
	for _, args := range [][]string{{"app-server", "--stdio"}, {"-c", "features.code_mode_host=true", "app-server"}, {"--help"}, {"-V"}} {
		if terminalInvocation(args) {
			t.Fatal("nonterminal invocation entered defaults", args)
		}
	}
	for _, model := range []string{"codex/gpt-6.1-sol", "gpt-5.1", "openai/gpt-5.1", "o3", "o4-mini", "deepseek/deepseek-chat", "gemini/gemini-2.5-pro", "qwen3-coder", "glm-4.5"} {
		if !codexModel(model) {
			t.Fatal("Codex/gateway model refused", model)
		}
	}
	for _, model := range []string{"claude/claude-sonnet-4-5", "claude-sonnet-4-5", "openai/claude-sonnet-4-5", "codex/", "openai/", "/leading", "trailing/", "bad//slash"} {
		if codexModel(model) {
			t.Fatal("disallowed model accepted", model)
		}
	}
}

func TestOwnPreferencesLocksAndPrivateFilesRejectLinks(t *testing.T) {
	home := t.TempDir()
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{".codex", ".codex/openwises"} {
		if err := os.Mkdir(filepath.Join(home, path), 0700); err != nil {
			t.Fatal(err)
		}
	}
	root, err := openHome(home, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	locks, err := terminalPreferencesLocks(context.Background(), root, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	closePreferencesLocks(locks)
	path := filepath.Join(home, ".codex/config.toml")
	if err := os.WriteFile(path, []byte("# private preference fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := privatePreferenceFile(root, uint32(os.Geteuid()), ".codex/config.toml", 1024)
	if err != nil {
		t.Fatal(err)
	}
	after, err := privatePreferenceFile(root, uint32(os.Geteuid()), ".codex/config.toml", 1024)
	if err != nil || !samePreferenceFile(before, after) {
		t.Fatal("reading a private file changed its content identity", err)
	}
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	if _, err := privatePreferenceFile(root, uint32(os.Geteuid()), ".codex/config.toml", 1024); err == nil {
		t.Fatal("configuration symlink accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	if _, err := privatePreferenceFile(root, uint32(os.Geteuid()), ".codex/config.toml", 1024); err == nil {
		t.Fatal("configuration hardlink accepted")
	}
}
