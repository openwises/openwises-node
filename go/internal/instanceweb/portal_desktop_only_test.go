package instanceweb

import (
	"net/http"
	"strings"
	"testing"
)

// Desktop-first: the portal shows only the OpenWises Desktop
// way in; no browser IDE, VS Code / SSH setup or API usage.
func TestPortalDesktopOnly(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	grantAPIAll(t, a)
	a.PortalDesktopOnly = true
	uc := userCookie(t, a, 31)
	for lang, want := range map[string]string{"zh": "OpenWises 桌面端", "en": "OpenWises Desktop"} {
		body := nodeReq(a, "GET", "https://node.example.invalid/portal?lang="+lang, []*http.Cookie{uc}).Body.String()
		_ = want
		if !strings.Contains(body, `id="desktop-open"`) && !strings.Contains(body, `id="desktop-guide"`) {
			t.Fatalf("%s: no desktop way in", lang)
		}
		for _, bad := range []string{`id="tab-web"`, `id="panel-web"`, `id="panel-local"`, `id="panel-api"`, `id="ssh-setup"`, "Remote-SSH", "打开工作台", "export ANTHROPIC_BASE_URL="} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: still shows %q", lang, bad)
			}
		}
	}
	a.PortalDesktopOnly = false
	if body := nodeReq(a, "GET", "https://node.example.invalid/portal?lang=en", []*http.Cookie{uc}).Body.String(); !strings.Contains(body, `id="panel-web"`) {
		t.Fatal("all methods: browser IDE panel missing")
	}
}
