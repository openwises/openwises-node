package instanceweb

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

var helpOpenPanelRE = regexp.MustCompile(`data-help-panel="([a-z]+)"[^>]*>`)

// The settings help panels carry a tab for each of the 8 site languages and
// open in the language the page speaks (1.0.16: every surface).
func TestSettingsHelpEightLanguages(t *testing.T) {
	a, ck := simpleAdmin(t)
	page := func(path string, cookies ...*http.Cookie) string {
		req, _ := http.NewRequest("GET", "https://node.example.invalid"+path, nil)
		req.RemoteAddr = "testclient:50000"
		req.AddCookie(ck)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := getWithReq(a, req)
		if rec.Code != 200 {
			t.Fatalf("GET %s: %d", path, rec.Code)
		}
		return rec.Body.String()
	}
	open := func(body string) []string {
		var out []string
		for _, m := range helpOpenPanelRE.FindAllStringSubmatch(body, -1) {
			if !strings.Contains(m[0], " hidden") {
				out = append(out, m[1])
			}
		}
		return out
	}
	for _, c := range []struct {
		path, lang, ui, want, text string
	}{
		{"/admin/settings/smtp", "zh", "", "zh", "选择服务商。"},
		{"/admin/settings/smtp", "en", "", "en", "Choose a provider."},
		{"/admin/settings/smtp", "en", "fr", "fr", "Choisissez un fournisseur."},
		{"/admin/settings/login", "en", "de", "de", "Passkey ist optional."},
		{"/admin/settings/login", "en", "vi", "vi", "Dùng ứng dụng OAuth riêng"},
	} {
		cookies := []*http.Cookie{{Name: "lang", Value: c.lang}}
		if c.ui != "" {
			cookies = append(cookies, &http.Cookie{Name: "ui_lang", Value: c.ui})
		}
		body := page(c.path, cookies...)
		if n := strings.Count(body, `data-help-lang="th"`); n == 0 {
			t.Errorf("%s %s/%s: no Thai tab", c.path, c.lang, c.ui)
		}
		for _, code := range SiteLanguages {
			if !strings.Contains(body, `data-help-panel="`+code+`"`) {
				t.Errorf("%s: no %s panel", c.path, code)
			}
		}
		if !strings.Contains(body, `data-help-default-lang="`+c.want+`"`) {
			t.Errorf("%s %s/%s: default not %s", c.path, c.lang, c.ui, c.want)
		}
		for _, o := range open(body) {
			if o != c.want {
				t.Errorf("%s %s/%s: panel %s open", c.path, c.lang, c.ui, o)
			}
		}
		if !strings.Contains(body, c.text) {
			t.Errorf("%s %s/%s: lacks %q", c.path, c.lang, c.ui, c.text)
		}
	}
}
