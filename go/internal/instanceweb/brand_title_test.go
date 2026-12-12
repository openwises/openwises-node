package instanceweb

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

var titleRE = regexp.MustCompile(`<title>(.*?)</title>`)

// Every page shell names the product once: zh titles are "<page> -
// 「AI智慧平台」", never the bare AI智慧平台 nor the brand twice. The node
// home (2026-11-12) titles itself with the node's name and carries the
// main site's header lockup, named by aria-label.
func TestBrandTitlesAndLandingHeading(t *testing.T) {
	g := loadGolden(t)
	for _, lang := range []string{"zh", "en"} {
		brand := "OpenWises" // literal in every language (owner 2026-11-13)
		a, _ := goldenApp(t, g, "base")
		for _, path := range []string{"/", "/portal/login", "/admin/login"} {
			req := httptest.NewRequest("GET", "https://node.example.invalid"+path, nil)
			req.Header.Set("Cookie", "lang="+lang)
			rec := httptest.NewRecorder()
			a.ServeHTTP(rec, req)
			body := rec.Body.String()
			m := titleRE.FindStringSubmatch(body)
			if m == nil {
				t.Fatalf("%s %s: no title (status %d)", lang, path, rec.Code)
			}
			title := m[1]
			if strings.Count(title, brand) != 1 || !strings.HasSuffix(title, " - "+brand) {
				t.Errorf("%s %s: title %q", lang, path, title)
			}
			if strings.Contains(title, "AI智慧平台") {
				t.Errorf("%s %s: old product name in title %q", lang, path, title)
			}
			if path == "/" && !strings.Contains(body, `<a class="owc-brand" href="https://openwises.com/" aria-label="OpenWises">`) {
				t.Errorf("%s landing header link lost its accessible name", lang)
			}
		}
	}
}
