package sitekit

import (
	"regexp"
	"strings"
	"testing"

	"openwises/platform/internal/i18n"
)

// Node 1.0.33 (languages in sync): the footer language control is the
// site's dropdown (<details class="owc-lang owc-footer-lang">) listing every
// visible language of i18n/languages.json by its own name, the current one
// marked; the header menu lists the same set.
func TestFooterLanguageDropdownAllLanguages(t *testing.T) {
	vis := i18n.Visible()
	if len(vis) < 8 {
		t.Fatalf("languages.json lists %d visible languages", len(vis))
	}
	for _, tc := range []struct {
		c       Chrome
		current string
		summary string
	}{
		{Chrome{Lang: "zh"}, "zh", "中文"},
		{Chrome{Lang: "en", LangURL: func(c string) string { return "/lang/" + c }}, "en", "EN"},
		{Chrome{Lang: "en", UILang: "vi", LangURL: func(c string) string { return "/lang/" + c }}, "vi", "VI"},
		{Chrome{Lang: "en", UILang: "xx"}, "en", "EN"},
	} {
		f := tc.c.Footer()
		m := regexp.MustCompile(`(?s)<details class="owc-lang owc-footer-lang" data-ow-nav="lang"><summary aria-label="[^"]+">([^<]*)</summary><span class="site-language-list">(.*?)</span></details></footer>$`).FindStringSubmatch(f)
		if m == nil {
			t.Fatalf("no footer dropdown: %s", f)
		}
		if m[1] != tc.summary {
			t.Errorf("summary %q, want %q", m[1], tc.summary)
		}
		for _, l := range vis {
			cur := "false"
			if l.Code == tc.current {
				cur = "true"
			}
			want := `data-lang="` + l.Code + `" href="` + tc.c.langURL(l.Code) + `" aria-current="` + cur + `">` + l.Native + `</a>`
			if !strings.Contains(m[2], want) {
				t.Errorf("footer lacks %s", want)
			}
			if !strings.Contains(tc.c.Header(), want) {
				t.Errorf("header lacks %s", want)
			}
		}
		if strings.Count(m[2], "<a ") != len(vis) || strings.Contains(f, `class="owc-footer-lang">`) {
			t.Errorf("footer language list: %s", m[2])
		}
	}
}
