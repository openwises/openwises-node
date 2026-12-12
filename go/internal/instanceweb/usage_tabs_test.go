package instanceweb

import (
	"net/http"
	"strings"
	"testing"
)

// The portal's usage methods are one compact text tab row: no cards, no
// arrows, no intro sentence, no product-name label (owner 2026-11-14).
func TestPortalUsageTabRow(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	grantAPIAll(t, a)
	uc := userCookie(t, a, 31)
	for lang, want := range map[string][]string{"zh": {"<strong>浏览器 IDE</strong>", "<strong>桌面端</strong>", "<strong>本机 VS Code</strong>", "<strong>API 接口</strong>", "用密钥接入你自己的工具"}, "en": {"<strong>Browser IDE</strong>", "<strong>Desktop</strong>", "<strong>VS Code on your computer</strong>", "<strong>API</strong>", "Connect your own tools with your key"}} {
		body := nodeReq(a, "GET", "https://node.example.invalid/portal?lang="+lang, []*http.Cookie{uc}).Body.String()
		i := strings.Index(body, `<div class="ow-tabrow" role="tablist"`)
		if i < 0 {
			t.Fatalf("%s: no tab row", lang)
		}
		row := body[i : i+strings.Index(body[i:], "</div>")]
		if strings.Contains(row, "↗") {
			t.Errorf("%s: arrow in the tab row", lang)
		}
		for _, w := range want {
			if !strings.Contains(row, w) {
				t.Errorf("%s: tab %q missing", lang, w)
			}
		}
		if !strings.Contains(body, `class="api-region-notice"`) || !strings.Contains(body, map[string]string{"zh": "包括中国大陆", "en": "including mainland China"}[lang]) {
			t.Errorf("%s: no region notice in the API panel", lang)
		}
		if !strings.Contains(body, `class="claude-mode-note"`) || !strings.Contains(body, "Shift+Tab") {
			t.Errorf("%s: no Claude mode note in the browser IDE panel", lang)
		}
		for _, w := range []string{`id="claude-cli-setup"`, "export ANTHROPIC_BASE_URL=", "ANTHROPIC_AUTH_TOKEN", `"env": {`, "/v1</code>"} {
			if !strings.Contains(body, w) {
				t.Errorf("%s: CLI setup missing %q", lang, w)
			}
		}
		if strings.Contains(row, "01 /") || strings.Contains(row, " / ") {
			t.Errorf("%s: numbering in the tab row", lang)
		}
		for _, bad := range []string{"method-arrow", "data-openwises-usage-tabs", "智慧AI网关", "四种方式可按场景搭配使用", "method-description"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: still has %q", lang, bad)
			}
		}
	}
}
