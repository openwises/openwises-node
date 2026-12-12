//go:build linux

package testsupport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// BuildScopedLauncher builds the actual fixed project command. It never runs
// the resulting launcher/native CLI and does not fabricate artifact evidence.
func BuildScopedLauncher(t testing.TB) (string, string) {
	t.Helper()
	root, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	for {
		b, e := os.ReadFile(filepath.Join(root, "go.mod"))
		if e == nil && strings.HasPrefix(string(b), "module openwises/platform\n") {
			break
		}
		next := filepath.Dir(root)
		if next == root {
			t.Fatal("OpenWises module source unavailable")
		}
		root = next
	}
	path := filepath.Join(NewPrivateTemp(t), "openwises-codex-scoped-launcher")
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	// Match the release's stripped static artifact rather than enlarging the
	// existing launcher-observer limit for debug symbols or host CGO linkage.
	cmd := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin/go"), "build", "-p=1", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", path, "./cmd/codex-scoped-launcher")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOMAXPROCS=2", "CGO_ENABLED=0")
	if output, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("actual project launcher build: %v %s", e, output)
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(b)
	return path, hex.EncodeToString(sum[:])
}
