package instanceweb

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// 1.0.35: node page language = the visitor's explicit choice
// (shared lang cookie / ui_lang), else the browser's Accept-Language best
// match among the 8 site languages, else English (never Chinese by default).
func TestNodeLanguageResolutionOrder(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	cur := regexp.MustCompile(`aria-current="true">([^<]*)</a>`)
	for _, tc := range []struct{ name, cookie, accept, page, native string }{
		{"cookie wins over browser", "lang=vi", "fr-FR,fr;q=0.9", "en", "Tiếng Việt"},
		{"ui_lang wins over lang", "lang=vi; ui_lang=de", "fr", "en", "Deutsch"},
		{"explicit zh wins over browser", "lang=zh", "fr-FR,fr;q=0.9", "zh", "中文"},
		{"explicit en wins over browser", "lang=en", "th", "en", "English"},
		{"browser fr", "", "fr-FR,fr;q=0.9,en;q=0.5", "en", "Français"},
		{"browser best q", "", "de;q=0.4,es;q=0.8", "en", "Español"},
		{"browser zh", "", "zh-CN,zh;q=0.9", "zh", "中文"},
		{"browser en", "", "en-US,en;q=0.9", "en", "English"},
		{"browser unsupported -> English", "", "ja-JP,ja;q=0.9,ko;q=0.8", "en", "English"},
		{"nothing -> English", "", "", "en", "English"},
	} {
		req := httptest.NewRequest("GET", "http://x/admin/login", nil)
		if tc.cookie != "" {
			req.Header.Set("Cookie", tc.cookie)
		}
		if tc.accept != "" {
			req.Header.Set("Accept-Language", tc.accept)
		}
		if got := a.lang(req); got != tc.page {
			t.Errorf("%s: page language %s, want %s", tc.name, got, tc.page)
		}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		body := rec.Body.String()
		head := body[:strings.Index(body, "</header>")]
		foot := body[strings.LastIndex(body, `<footer class="ow-chrome"`):]
		for part, s := range map[string]string{"header": head, "footer": foot} {
			if !strings.Contains(s, `class="owc-lang`) {
				t.Errorf("%s: no language dropdown in the %s", tc.name, part)
			}
			if m := cur.FindAllStringSubmatch(s, -1); len(m) != 1 || m[0][1] != tc.native {
				t.Errorf("%s: %s marks %v, want %s", tc.name, part, m, tc.native)
			}
		}
	}
}
