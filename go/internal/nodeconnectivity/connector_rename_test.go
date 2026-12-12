package connectivity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// The openwises- names are used unless only the pre-rename
// manifest exists (one release of compatibility before the host
// migration renames the files).
func TestRenameConnectorUnitFallsBackToLegacyManifest(t *testing.T) {
	dir := t.TempDir()
	h := sha256Hex([]byte("instance-A"))
	if got := connectorUnitFor(dir, "instance-A"); got != "openwises-connector-"+h+".service" {
		t.Fatalf("fresh dir: %s", got)
	}
	legacy := legacybrand.Word + "-connector-" + h + ".service"
	if err := os.WriteFile(filepath.Join(dir, legacy+".json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := connectorUnitFor(dir, "instance-A"); got != legacy {
		t.Fatalf("legacy only: %s", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "openwises-connector-"+h+".service.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := connectorUnitFor(dir, "instance-A"); got != "openwises-connector-"+h+".service" {
		t.Fatalf("both: %s", got)
	}
}

func TestRenameLegacyConnectorUnitContent(t *testing.T) {
	cur := connectorUnitContent("/b", "/t")
	old := legacyConnectorUnitContent("/b", "/t")
	if !strings.Contains(cur, "Description=OpenWises instance connector") || strings.Contains(cur, legacybrand.Title) {
		t.Fatalf("current: %q", cur)
	}
	if strings.Replace(old, legacybrand.Title, "OpenWises", 1) != cur {
		t.Fatalf("legacy: %q", old)
	}
}

func TestRenameWebUnitPattern(t *testing.T) {
	for name, want := range map[string]bool{
		"openwises-pilot-web.service":           true,
		legacybrand.Word + "-pilot-web.service": true,
		"other-web.service":                     false,
	} {
		if webUnitPattern.MatchString(name) != want {
			t.Fatalf("%s", name)
		}
	}
	dir := t.TempDir()
	if got := preferNew(filepath.Join(dir, "new"), filepath.Join(dir, "old")); got != filepath.Join(dir, "new") {
		t.Fatal(got)
	}
	_ = os.WriteFile(filepath.Join(dir, "old"), nil, 0o600)
	if got := preferNew(filepath.Join(dir, "new"), filepath.Join(dir, "old")); got != filepath.Join(dir, "old") {
		t.Fatal(got)
	}
}
