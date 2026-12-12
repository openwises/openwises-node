package ideextensions

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"openwises/platform/internal/legacybrand"
)

const vsixFixtureSHA = "abfca48f586f0c2db425dbf2ea58df814a38a1160c0521d09018ca82c08f1c43"

func privateDir(t *testing.T, name string) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), name)
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func dirEntries(t *testing.T, d string) int {
	t.Helper()
	es, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	return len(es)
}

func TestVSIXSourceOracleReplay(t *testing.T) {
	raw, err := legacybrand.ReadFixture(filepath.Join("..", "..", "fixtures", "ideextensions-vsix", "source.json"))
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != vsixFixtureSHA {
		t.Fatal("oracle fixture changed")
	}
	var d struct {
		Basename string `json:"approved_basename"`
		SHA      string `json:"approved_sha256"`
		Cases    []struct {
			Name      string   `json:"name"`
			Result    *bool    `json:"result"`
			Tripwires []string `json:"tripwires"`
			Layout    *string  `json:"layout"`
			Metadata  struct {
				Version *string `json:"version"`
				Pinned  bool    `json:"pinned"`
			} `json:"metadata"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if d.Basename != ApprovedCodexVSIXName || d.SHA != ApprovedVSIXSHA256 || len(d.Cases) != 10 {
		t.Fatal("fixed pins differ from the source oracle")
	}
	for _, c := range d.Cases {
		if c.Result == nil || len(c.Tripwires) != 0 {
			t.Fatalf("%s: oracle case not a clean pre-staging result", c.Name)
		}
		plan, err := PlanExtensionInstall(c.Metadata.Version, c.Metadata.Pinned, false)
		if err != nil {
			t.Fatal(err)
		}
		if c.Layout == nil {
			if !*c.Result || plan.Action != "preserve" {
				t.Fatalf("%s: preserve case", c.Name)
			}
			continue // the primitive is never called for preserve
		}
		cache, scratch := privateDir(t, "cache"), privateDir(t, "scratch")
		art := filepath.Join(cache, ApprovedCodexVSIXName)
		switch *c.Layout {
		case "no_dir":
			cache = filepath.Join(cache, "absent")
		case "no_file":
		case "symlink":
			other := filepath.Join(t.TempDir(), "elsewhere.vsix")
			_ = os.WriteFile(other, []byte("synthetic"), 0o600)
			_ = os.Symlink(other, art)
		case "directory":
			_ = os.Mkdir(art, 0o700)
		case "fifo":
			_ = syscall.Mkfifo(art, 0o600)
		case "wrong_digest":
			b := make([]byte, 32)
			_, _ = rand.Read(b)
			_ = os.WriteFile(art, b, 0o600)
		case "empty":
			_ = os.WriteFile(art, nil, 0o600)
		case "parent_symlink":
			real := privateDir(t, "real-cache")
			_ = os.WriteFile(filepath.Join(real, ApprovedCodexVSIXName), []byte("synthetic"), 0o600)
			link := filepath.Join(t.TempDir(), "cache-link")
			_ = os.Symlink(real, link)
			cache = link
		default:
			t.Fatalf("unknown layout %s", *c.Layout)
		}
		s, err := StageApprovedCodexVSIX(cache, scratch)
		if *c.Result || s != nil || err == nil {
			t.Fatalf("%s: source False, go %v %v", c.Name, s, err)
		}
		if dirEntries(t, scratch) != 0 {
			t.Fatalf("%s: stage left behind", c.Name)
		}
	}
}

func syntheticArtifact(t *testing.T, cache string, n int) ([]byte, string) {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, ApprovedCodexVSIXName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return b, hex.EncodeToString(h[:])
}

func TestVSIXSeamSameBytesAndModes(t *testing.T) {
	cache, scratch := privateDir(t, "cache"), privateDir(t, "scratch")
	want, digest := syntheticArtifact(t, cache, 300_000)
	s, err := stageVSIX(cache, scratch, ApprovedCodexVSIXName, digest, MaxVSIXBytes, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(s.Path())
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("staged bytes differ")
	}
	fi, _ := os.Stat(s.Path())
	di, _ := os.Stat(filepath.Dir(s.Path()))
	if fi.Mode().Perm() != 0o400 || di.Mode().Perm() != 0o700 {
		t.Fatalf("modes %o %o", fi.Mode().Perm(), di.Mode().Perm())
	}
	if b, _ := json.Marshal(s); bytes.Contains(b, []byte(scratch)) {
		t.Fatal("stage path leaked in JSON")
	}
	if err := s.Remove(); err != nil || dirEntries(t, scratch) != 0 {
		t.Fatalf("remove: %v", err)
	}
	src, _ := os.ReadFile(filepath.Join(cache, ApprovedCodexVSIXName))
	if !bytes.Equal(src, want) {
		t.Fatal("cache modified")
	}
}

func TestVSIXFixedRouteRefusesFakeBytes(t *testing.T) {
	cache, scratch := privateDir(t, "cache"), privateDir(t, "scratch")
	syntheticArtifact(t, cache, 4096)
	s, err := StageApprovedCodexVSIX(cache, scratch)
	if !errors.Is(err, ErrArtifactUnverified) || s != nil || dirEntries(t, scratch) != 0 {
		t.Fatalf("fake bytes on the fixed route = %v %v", s, err)
	}
}

func TestVSIXBoundedFailureCleanup(t *testing.T) {
	cache, scratch := privateDir(t, "cache"), privateDir(t, "scratch")
	_, digest := syntheticArtifact(t, cache, 10_000)
	if s, err := stageVSIX(cache, scratch, ApprovedCodexVSIXName, digest, 9_999, nil); !errors.Is(err, ErrArtifactUnavailable) || s != nil {
		t.Fatalf("over ceiling = %v", err)
	}
	if dirEntries(t, scratch) != 0 {
		t.Fatal("over-ceiling stage left behind")
	}
}

func TestVSIXReplacementAfterOpenUsesOpenedBytes(t *testing.T) {
	cache, scratch := privateDir(t, "cache"), privateDir(t, "scratch")
	want, digest := syntheticArtifact(t, cache, 50_000)
	path := filepath.Join(cache, ApprovedCodexVSIXName)
	s, err := stageVSIX(cache, scratch, ApprovedCodexVSIXName, digest, MaxVSIXBytes, func() {
		_ = os.Rename(path, path+".old")
		_ = os.WriteFile(path, []byte("replacement written after open"), 0o600)
	})
	if err != nil {
		t.Fatalf("stage after replacement: %v", err)
	}
	got, _ := os.ReadFile(s.Path())
	if !bytes.Equal(got, want) {
		t.Fatal("staged bytes are not the originally opened bytes")
	}
	_ = s.Remove()
}

func TestVSIXSizeChangeDuringCopy(t *testing.T) {
	cache, scratch := privateDir(t, "cache"), privateDir(t, "scratch")
	_, digest := syntheticArtifact(t, cache, 50_000)
	path := filepath.Join(cache, ApprovedCodexVSIXName)
	for name, mutate := range map[string]func(){
		"grow": func() {
			f, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
			_, _ = f.Write(make([]byte, 100))
			_ = f.Close()
		},
		"truncate": func() { _ = os.Truncate(path, 10) },
	} {
		_, d2 := syntheticArtifact(t, cache, 50_000)
		_ = digest
		if s, err := stageVSIX(cache, scratch, ApprovedCodexVSIXName, d2, MaxVSIXBytes, mutate); !errors.Is(err, ErrArtifactUnavailable) || s != nil {
			t.Fatalf("%s during copy = %v", name, err)
		}
		if dirEntries(t, scratch) != 0 {
			t.Fatalf("%s: stage left behind", name)
		}
	}
}

func TestVSIXUntrustedDirectories(t *testing.T) {
	cache := privateDir(t, "cache")
	syntheticArtifact(t, cache, 100)
	open := privateDir(t, "scratch")
	_ = os.Chmod(open, 0o770)
	if _, err := StageApprovedCodexVSIX(cache, open); !errors.Is(err, ErrArtifactUnavailable) {
		t.Fatal("group-writable scratch accepted")
	}
	if _, err := StageApprovedCodexVSIX("relative/cache", privateDir(t, "s2")); !errors.Is(err, ErrArtifactUnavailable) {
		t.Fatal("relative cache accepted")
	}
	_ = os.Chmod(cache, 0o720)
	if _, err := StageApprovedCodexVSIX(cache, privateDir(t, "s3")); !errors.Is(err, ErrArtifactUnavailable) {
		t.Fatal("group-writable cache accepted")
	}
}

// Q41.c.R1 regression (Root 09:38): partial cleanup returns a neutral typed
// error, keeps the failed owned entry for retry and preserves foreign files.
func TestR1PartialCleanupRetainsOwnedEntriesForRetry(t *testing.T) {
	cache, scratch := privateDir(t, "cache"), privateDir(t, "scratch")
	_, digest := syntheticArtifact(t, cache, 1000)
	s, err := stageVSIX(cache, scratch, ApprovedCodexVSIXName, digest, MaxVSIXBytes, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(s.Path())
	owned := s.Path()
	foreign := filepath.Join(dir, "foreign-entry")
	if err := os.WriteFile(foreign, []byte("not ours"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = s.Remove()
	if !errors.Is(err, ErrStageCleanup) || strings.Contains(err.Error(), scratch) || strings.Contains(err.Error(), dir) {
		t.Fatalf("partial cleanup error = %v, want neutral ErrStageCleanup", err)
	}
	if _, e := os.Stat(owned); !os.IsNotExist(e) {
		t.Fatal("owned file not removed")
	}
	if b, e := os.ReadFile(foreign); e != nil || string(b) != "not ours" {
		t.Fatal("foreign entry touched")
	}
	if _, e := os.Stat(dir); e != nil {
		t.Fatal("stage directory vanished despite a foreign entry")
	}
	_ = os.Remove(foreign)
	if err := s.Remove(); err != nil {
		t.Fatalf("retry = %v", err)
	}
	if _, e := os.Stat(dir); !os.IsNotExist(e) {
		t.Fatal("retry reported success but the owned stage directory remains")
	}
	if err := s.Remove(); err != nil {
		t.Fatal("Remove after success not idempotent")
	}
}
