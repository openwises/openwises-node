//go:build linux

package ide

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMergeAgentGuide(t *testing.T) {
	if got := mergeAgentGuide(nil); string(got) != AgentGuide {
		t.Fatalf("empty: %q", got)
	}
	own := []byte("# My notes\nuse tabs\n")
	once := mergeAgentGuide(own)
	if !bytes.HasPrefix(once, own) || !bytes.HasSuffix(once, []byte(AgentGuide)) {
		t.Fatalf("append: %q", once)
	}
	if twice := mergeAgentGuide(once); !bytes.Equal(twice, once) {
		t.Fatal("not idempotent")
	}
	// an old block is replaced in place, text after it kept
	old := []byte("top\n" + agentGuideBegin + "\nold words\n" + agentGuideEnd + "\nbottom\n")
	got := string(mergeAgentGuide(old))
	if strings.Contains(got, "old words") || !strings.HasPrefix(got, "top\n") || !strings.HasSuffix(got, "bottom\n") {
		t.Fatalf("replace: %q", got)
	}
	for _, w := range []string{"OneDrive", "打开本地文件夹", "rclone", "claude.ai", "~/workspace"} {
		if !strings.Contains(AgentGuide, w) {
			t.Fatalf("guide lacks %q", w)
		}
	}
}

func TestEnsureAgentGuides(t *testing.T) {
	home, _ := settingsHome(t, "")
	if err := os.MkdirAll(filepath.Join(home.Path, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home.Path, ".claude", "CLAUDE.md"), []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureAgentGuides(home); err != nil {
		t.Fatal(err)
	}
	c, _ := os.ReadFile(filepath.Join(home.Path, ".claude", "CLAUDE.md"))
	a, _ := os.ReadFile(filepath.Join(home.Path, ".codex", "AGENTS.md"))
	if !strings.HasPrefix(string(c), "mine\n") || !strings.Contains(string(c), agentGuideBegin) || string(a) != AgentGuide {
		t.Fatalf("%q / %q", c, a)
	}
	if err := EnsureAgentGuides(home); err != nil {
		t.Fatal(err)
	}
	c2, _ := os.ReadFile(filepath.Join(home.Path, ".claude", "CLAUDE.md"))
	if !bytes.Equal(c, c2) {
		t.Fatal("second run changed the file")
	}
}
