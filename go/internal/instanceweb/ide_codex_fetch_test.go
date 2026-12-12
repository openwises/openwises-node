package instanceweb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"openwises/platform/internal/ideextensions"
)

func codexFetchRig(t *testing.T, body []byte, pinnedBody []byte) (*App, ideextensions.PinnedFile) {
	t.Helper()
	a, _ := simpleAdmin(t)
	a.Settings.DataDir = t.TempDir()
	t.Setenv("HOME", t.TempDir())
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(pinnedBody)
	pin := ideextensions.PinnedFile{ID: "openai.chatgpt", Version: "test", File: "codex-test.pkg", URL: srv.URL + "/pkg", SHA256: hex.EncodeToString(sum[:])}
	oldC, oldP := codexFetchClient, codexPin
	codexFetchClient, codexPin = srv.Client(), func() ideextensions.PinnedFile { return pin }
	t.Cleanup(func() { codexFetchClient, codexPin = oldC, oldP })
	a.Settings.IDEEnabled = true
	return a, pin
}

// The pinned file is downloaded once into the data dir's extension cache
// (through ~/.cache) and the run ends.
func TestCodexExtensionFetchDownloads(t *testing.T) {
	body := []byte("pinned")
	a, pin := codexFetchRig(t, body, body)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	RunCodexExtensionFetch(ctx, a, time.Hour)
	if b, err := os.ReadFile(filepath.Join(a.Settings.DataDir, "ide-extension-cache", pin.File)); err != nil || string(b) != "pinned" {
		t.Fatalf("cache: %q %v", b, err)
	}
	if n := countRows(t, a, "SELECT count(*) FROM audit_log WHERE action='ide.codex_extension_fetched'"); n != 1 {
		t.Fatalf("audit %d", n)
	}
}

// Bytes that are not the pinned ones: refused, audited once, nothing in
// the cache, retried later.
func TestCodexExtensionFetchRefusedIsAudited(t *testing.T) {
	a, pin := codexFetchRig(t, []byte("not it"), []byte("pinned"))
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	RunCodexExtensionFetch(ctx, a, 50*time.Millisecond)
	if _, err := os.Stat(filepath.Join(a.Settings.DataDir, "ide-extension-cache", pin.File)); !os.IsNotExist(err) {
		t.Fatal("refused file reached the cache")
	}
	if n := countRows(t, a, "SELECT count(*) FROM audit_log WHERE action='ide.codex_extension_refused'"); n != 1 {
		t.Fatalf("audit rows %d", n)
	}
}
