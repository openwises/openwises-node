package ops

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The feed's version string must never steer the work or staging
// directory outside <data>/updates (an intentional difference from Python).
func TestUpdateWorkDirRefusesUnsafeVersions(t *testing.T) {
	base := filepath.Join(t.TempDir(), "data", "updates")
	for _, ok := range []string{"1.0.61", "v2", "2026.11.08-rc9", "A_b-1.2", strings.Repeat("9", 64)} {
		got, err := UpdateWorkDir(base, ok)
		if err != nil || got != filepath.Join(base, ok) {
			t.Errorf("%q: %q %v", ok, got, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "../x", "../../etc", "a/../../b", "a/b", "/abs", "1..2", ".hidden",
		"-x", "_x", "a\\b", "a b", "a\x00b", "x\n", "版本1", strings.Repeat("9", 65), "1.0.61/", "~root"} {
		if got, err := UpdateWorkDir(base, bad); err != ErrUnsafeUpdateVersion {
			t.Errorf("%q accepted: %q %v", bad, got, err)
		}
	}
	if _, err := UpdateWorkDir("", "1.0"); err != ErrUnsafeUpdateVersion {
		t.Errorf("empty base: %v", err)
	}
}

func TestStageUpdateUnsafeVersionChangesNothing(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	victim := filepath.Join(root, "victim")
	os.MkdirAll(data, 0o700)
	os.MkdirAll(victim, 0o700)
	os.WriteFile(filepath.Join(victim, "keep"), []byte("x"), 0o600)
	rt := &fakeRT{body: []byte("never fetched")}
	for _, v := range []string{"../victim", "../../victim", "../data", ".."} {
		_, err := StageUpdate(context.Background(), StageRequest{Version: v, PackageURL: "https://example.invalid/p.tar.gz",
			SHA256: strings.Repeat("a", 64), UpdatesDir: filepath.Join(data, "updates"),
			HTTP: UpdateHTTP{Client: &http.Client{Transport: rt}}})
		if err != ErrUnsafeUpdateVersion || !IsUpdateError(err) {
			t.Fatalf("%q: %v", v, err)
		}
	}
	if rt.ua != "" {
		t.Error("package was fetched for an unsafe version")
	}
	if _, err := os.Stat(filepath.Join(data, "updates")); !os.IsNotExist(err) {
		t.Errorf("updates dir created: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(victim, "keep")); err != nil || string(b) != "x" {
		t.Errorf("victim changed: %q %v", b, err)
	}
	ents, _ := os.ReadDir(data)
	if len(ents) != 0 {
		t.Errorf("data dir changed: %v", ents)
	}
}
