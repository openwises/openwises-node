package ideextensions

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// The pin agrees with the constants the jobs verify against.
func TestPinnedCodexMatchesApproved(t *testing.T) {
	p := PinnedCodex()
	if p.ID != CodexExtensionID || p.Version != ApprovedExtensionVersion || p.SHA256 != ApprovedVSIXSHA256 || p.File != ApprovedCodexVSIXName {
		t.Fatalf("pin %+v", p)
	}
}

func testPin(t *testing.T, body []byte, url string) PinnedFile {
	sum := sha256.Sum256(body)
	return PinnedFile{ID: "x", Version: "1", File: "x-1.pkg", URL: url, SHA256: hex.EncodeToString(sum[:])}
}

// Downloaded once, verified, moved into the cache; the next call finds it.
func TestFetchPinnedDownloadsOnce(t *testing.T) {
	body := []byte("pinned extension bytes")
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; w.Write(body) }))
	defer srv.Close()
	cache, tmp := filepath.Join(t.TempDir(), "cache"), filepath.Join(t.TempDir(), "dl")
	p := testPin(t, body, srv.URL+"/pkg")
	res, err := FetchPinned(context.Background(), srv.Client(), p, cache, tmp, 1<<20)
	if err != nil || res != FetchDownloaded {
		t.Fatalf("%v %v", res, err)
	}
	if b, _ := os.ReadFile(filepath.Join(cache, p.File)); string(b) != string(body) {
		t.Fatal("cache content")
	}
	if st, _ := os.Stat(filepath.Join(cache, p.File)); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if res, err := FetchPinned(context.Background(), srv.Client(), p, cache, tmp, 1<<20); err != nil || res != FetchPresent || hits != 1 {
		t.Fatalf("second: %v %v hits=%d", res, err, hits)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatal("download leftovers")
	}
}

// Other bytes than the pinned ones never reach the cache.
func TestFetchPinnedRefusesMismatch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("something else")) }))
	defer srv.Close()
	cache, tmp := filepath.Join(t.TempDir(), "cache"), filepath.Join(t.TempDir(), "dl")
	p := testPin(t, []byte("the pinned bytes"), srv.URL)
	if _, err := FetchPinned(context.Background(), srv.Client(), p, cache, tmp, 1<<20); !errors.Is(err, ErrFetchMismatch) {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Stat(filepath.Join(cache, p.File)); !os.IsNotExist(err) {
		t.Fatal("mismatching file reached the cache")
	}
	// too large is refused the same way
	big := []byte("0123456789")
	srv2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(big) }))
	defer srv2.Close()
	if _, err := FetchPinned(context.Background(), srv2.Client(), testPin(t, big, srv2.URL), cache, tmp, 5); !errors.Is(err, ErrFetchMismatch) {
		t.Fatalf("oversize: %v", err)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatal("download leftovers")
	}
}

// A corrupt cached file is replaced by a verified download.
func TestFetchPinnedReplacesCorruptCache(t *testing.T) {
	body := []byte("good")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	cache := filepath.Join(t.TempDir(), "cache")
	p := testPin(t, body, srv.URL)
	os.MkdirAll(cache, 0o700)
	os.WriteFile(filepath.Join(cache, p.File), []byte("bad"), 0o600)
	if res, err := FetchPinned(context.Background(), srv.Client(), p, cache, filepath.Join(t.TempDir(), "dl"), 100); err != nil || res != FetchDownloaded {
		t.Fatalf("%v %v", res, err)
	}
}
