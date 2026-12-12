package instanceweb

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckJobConfigsWarnsOnWorkerMismatch(t *testing.T) {
	a := publicOffersApp(t)
	d := t.TempDir()
	w := filepath.Join(d, "worker")
	os.WriteFile(w, []byte("worker-bytes"), 0o755)
	h := sha256.Sum256([]byte("worker-bytes"))
	good := filepath.Join(d, "good.json")
	os.WriteFile(good, []byte(`{"worker_path":"`+w+`","worker_sha256":"`+hex.EncodeToString(h[:])+`"}`), 0o600)
	bad := filepath.Join(d, "bad.json")
	os.WriteFile(bad, []byte(`{"worker_path":"`+w+`","worker_sha256":"`+strings.Repeat("a", 64)+`"}`), 0o600)
	missing := filepath.Join(d, "missing.json")
	os.WriteFile(missing, []byte(`{"worker_path":"/nonexistent/w","worker_sha256":"`+strings.Repeat("b", 64)+`"}`), 0o600)
	CheckJobConfigs(a, good, "")
	if len(a.jobConfigWarnings()) != 0 {
		t.Fatalf("good config warned: %v", a.jobConfigWarnings())
	}
	CheckJobConfigs(a, good, bad, missing)
	got := a.jobConfigWarnings()
	if len(got) != 2 || !strings.Contains(got[0], "bad.json") || !strings.Contains(got[0], "aaaaaaaaaaaa") || !strings.Contains(got[1], "missing") {
		t.Fatalf("warnings %v", got)
	}
}
