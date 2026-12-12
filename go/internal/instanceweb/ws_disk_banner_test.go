package instanceweb

import (
	"strings"
	"testing"
)

// The node owner sees one line when the node disk is nearly full, and never
// otherwise; the line exists in all eight languages.
func TestAdminDiskFullBanner(t *testing.T) {
	a, ck := simpleAdmin(t)
	if body := adminPage(t, a, ck, "/admin", "zh"); strings.Contains(body, `id="node-disk-full"`) {
		t.Fatal("banner without a measurement")
	}
	wsUsageMu.Lock()
	wsDisk[a] = wsDiskState{Total: 100 << 30, Free: 1 << 30, Full: true, Known: true}
	wsUsageMu.Unlock()
	t.Cleanup(func() { wsUsageMu.Lock(); delete(wsDisk, a); wsUsageMu.Unlock() })
	for lang, w := range map[string]string{"zh": "节点磁盘快满了", "en": "The node disk is almost full"} {
		if body := adminPage(t, a, ck, "/admin", lang); !strings.Contains(body, `id="node-disk-full"`) || !strings.Contains(body, w) {
			t.Errorf("%s: banner missing", lang)
		}
	}
	for _, en := range []string{"The node disk is almost full.", "Free up space on this machine. User files are never deleted automatically."} {
		for _, lang := range []string{"fr", "de", "es", "id", "th", "vi"} {
			if got := l8(lang, en, "zh"); got == en || got == "" {
				t.Errorf("%s untranslated: %s", lang, en)
			}
		}
	}
}
