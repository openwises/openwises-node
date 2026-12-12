//go:build linux

package runtimes

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Node 1.0.35: seats made before the root worker wrote ~/.profile get the
// managed gateway block once, from the base URL and key already in their
// own ~/.claude/settings.json; nothing when the file or the values are
// missing, and never twice.
func TestBackfillGatewayProfileFromClaudeSettings(t *testing.T) {
	r := gatewayProfileFixture(t)
	put := func(rel, raw string) {
		p := filepath.Join(r.Home, rel)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		_ = os.Chown(filepath.Dir(p), r.OwnerUID, r.OwnerGID)
		if e := os.WriteFile(p, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(p, r.OwnerUID, r.OwnerGID); e != nil {
			t.Fatal(e)
		}
	}
	// no settings file: skipped, no error, no profile
	if w, e := BackfillGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID); w || e != nil {
		t.Fatalf("no settings: %v %v", w, e)
	}
	if _, e := os.Stat(filepath.Join(r.Home, GatewayProfilePath)); !os.IsNotExist(e) {
		t.Fatal("profile written without settings")
	}
	// settings without the key: skipped
	put(ClaudeNativeSettings, `{"env":{"ANTHROPIC_BASE_URL":"https://gw.node.example"}}`)
	if w, e := BackfillGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID); w || e != nil {
		t.Fatalf("no key: %v %v", w, e)
	}
	put(ClaudeNativeSettings, `{"env":{"ANTHROPIC_BASE_URL":"https://gw.node.example","ANTHROPIC_API_KEY":"sk-seat-synthetic-1","DISABLE_AUTOUPDATER":"1"},"x":1}`)
	put(GatewayProfilePath, "# mine\nexport KEEP=1\n")
	w, e := BackfillGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID)
	if !w || e != nil {
		t.Fatalf("backfill: %v %v", w, e)
	}
	raw, _ := os.ReadFile(filepath.Join(r.Home, GatewayProfilePath))
	s := string(raw)
	if !strings.HasPrefix(s, "# mine\nexport KEEP=1\n") || !strings.Contains(s, LegacyGatewayBlockStart) ||
		!strings.Contains(s, "sk-seat-synthetic-1") || !strings.Contains(s, "https://gw.node.example") {
		t.Fatalf("profile after backfill lacks the block or lost content")
	}
	// already there: no second write even when settings.json changes
	put(ClaudeNativeSettings, `{"env":{"ANTHROPIC_BASE_URL":"https://gw.node.example","ANTHROPIC_API_KEY":"sk-other"}}`)
	if w, e := BackfillGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID); w || e != nil {
		t.Fatalf("second backfill: %v %v", w, e)
	}
	raw2, _ := os.ReadFile(filepath.Join(r.Home, GatewayProfilePath))
	if string(raw2) != s {
		t.Fatal("block rewritten by backfill")
	}
}
