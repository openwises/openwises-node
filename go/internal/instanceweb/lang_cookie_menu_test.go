package instanceweb

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"openwises/platform/internal/i18n"
)

// Node 1.0.33: the shared lang cookie of openwises.com may carry any site
// language (vi fr de es id th). The node page then speaks English (its
// zh/en text), and the header and footer language menus (all visible
// languages) mark the visitor's language. /lang/<code> (ui_lang) still wins.
func TestSharedLangCookieMarksMenus(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	cur := regexp.MustCompile(`aria-current="true">([^<]*)</a>`)
	for _, tc := range []struct{ cookie, page, native string }{
		{"lang=vi", "en", "Tiếng Việt"},
		{"lang=th", "en", "ไทย"},
		{"lang=zh", "zh", "中文"},
		{"lang=en", "en", "English"},
		{"lang=en; ui_lang=fr", "en", "Français"},
		{"lang=vi; ui_lang=de", "en", "Deutsch"},
	} {
		req := httptest.NewRequest("GET", "http://x/portal/login", nil)
		req.Header.Set("Cookie", tc.cookie)
		req.Header.Set("Accept-Language", "zh-CN")
		if got := a.lang(req); got != tc.page {
			t.Errorf("%s: page language %s, want %s", tc.cookie, got, tc.page)
		}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		body := rec.Body.String()
		foot := body[strings.LastIndex(body, `<footer class="ow-chrome"`):]
		if !strings.Contains(foot, `<details class="owc-lang owc-footer-lang"`) {
			t.Fatalf("%s: footer without the language dropdown", tc.cookie)
		}
		if m := cur.FindAllStringSubmatch(foot, -1); len(m) != 1 || m[0][1] != tc.native {
			t.Errorf("%s: footer marks %v, want %s", tc.cookie, m, tc.native)
		}
		if n := strings.Count(foot, `data-lang="`); n != 8 {
			t.Errorf("%s: footer lists %d languages", tc.cookie, n)
		}
	}
}

// The shared lang cookie also translates the page itself (not only the
// menus): every visible site language renders /admin/login with text that
// differs from the English page outside the header and footer.
func TestSharedLangCookieTranslatesPage(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	main := func(cookie string) string {
		req := httptest.NewRequest("GET", "http://x/admin/login", nil)
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		b := rec.Body.String()
		if i := strings.Index(b, `</header>`); i >= 0 {
			b = b[i:]
		}
		if i := strings.LastIndex(b, `<footer class="ow-chrome"`); i >= 0 {
			b = b[:i]
		}
		return b
	}
	en := main("lang=en")
	for _, l := range i18n.Visible() {
		if l.Code == "en" {
			continue
		}
		if got := main("lang=" + l.Code); got == en {
			t.Errorf("%s: /admin/login body is the English page", l.Code)
		}
	}
}
