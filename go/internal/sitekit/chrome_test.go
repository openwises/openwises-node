package sitekit

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

var hrefRE = regexp.MustCompile(`href="([^"]*)"`)

func hrefs(s string) []string {
	var out []string
	for _, m := range hrefRE.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

// The footer carries only home, network, desktop, help, terms, privacy and the
// language links (owner 2026-11-12; -15l: every visible language of
// i18n/languages.json), on the main site and on a node.
func TestFooterDestinations(t *testing.T) {
	var query, node []string
	for _, l := range []string{"en", "zh", "vi", "fr", "de", "es", "id", "th"} {
		query = append(query, "?lang="+l)
		node = append(node, "/lang/"+l)
	}
	for _, tc := range []struct {
		c    Chrome
		want []string
	}{
		{Chrome{Lang: "zh"}, []string{"/", "/network/", "/desktop/", "/help", "/terms", "/privacy"}},
		{Chrome{Lang: "en", Center: HomeURL, LangURL: func(c string) string { return "/lang/" + c }},
			[]string{HomeURL + "/", HomeURL + "/network/", HomeURL + "/desktop/", HomeURL + "/help", HomeURL + "/terms", HomeURL + "/privacy"}},
	} {
		if strings.HasPrefix(tc.want[0], "/") {
			tc.want = append(tc.want, query...)
		} else {
			tc.want = append(tc.want, node...)
		}
		if got := hrefs(tc.c.Footer()); strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("footer hrefs %v, want %v", got, tc.want)
		}
	}
}

// No leftover wording anywhere in the chrome.
func TestChromeDenylist(t *testing.T) {
	deny := regexp.MustCompile(`(?i)admin sign|管理登录|contact our team|customization|客制化|请联系官方|` + legacybrand.Word + `|api\.wises\.me|/admin|password|register\b.*forgot`)
	for _, lang := range []string{"zh", "en"} {
		for _, c := range []Chrome{{Lang: lang}, {Lang: lang, Center: HomeURL}, StaticChrome()} {
			for _, part := range []string{c.Header(), c.Footer()} {
				if m := deny.FindString(part); m != "" {
					t.Errorf("chrome (%s) contains %q", lang, m)
				}
			}
		}
	}
}

// The header has the fixed slots in order and the same skeleton in both
// languages and on every surface.
func TestHeaderSkeleton(t *testing.T) {
	slot := regexp.MustCompile(`data-ow-nav="([a-z]+)"`)
	skeleton := func(s string) string {
		s = regexp.MustCompile(`>[^<]*<`).ReplaceAllString(s, "><")
		s = regexp.MustCompile(`(href|aria-label|aria-current)="[^"]*"`).ReplaceAllString(s, `$1=""`)
		return s
	}
	base := skeleton(Chrome{Lang: "zh"}.Header())
	for _, c := range []Chrome{{Lang: "en"}, {Lang: "en", Center: HomeURL, LoginURL: "/portal/login"}, StaticChrome()} {
		h := c.Header()
		var got []string
		for _, m := range slot.FindAllStringSubmatch(h, -1) {
			got = append(got, m[1])
		}
		if strings.Join(got, ",") != "network,desktop,forum,account,lang,theme" {
			t.Errorf("slots %v", got)
		}
		if skeleton(h) != base {
			t.Errorf("header skeleton differs:\n%s\n%s", skeleton(h), base)
		}
		for _, native := range []string{"English", "中文", "Tiếng Việt", "Français", "Deutsch", "Español", "Bahasa Indonesia", "ไทย"} {
			if !strings.Contains(h, `">`+native+`</a>`) {
				t.Errorf("language menu lacks %s", native)
			}
		}
		if strings.Contains(h, "ລາວ") {
			t.Error("lo is hidden")
		}
	}
	if h := (Chrome{Lang: "en", Account: `<a href="/portal">My panel</a>`}).Header(); !strings.Contains(h, `data-ow-nav="account"><a href="/portal">My panel</a></span>`) {
		t.Error("account slot override")
	}
}

// The embedded stylesheet and script are byte copies of shared/ui/chrome,
// and the static website carries exactly the rendered chrome
// (scripts/build_site_chrome.py keeps all of them in step).
func TestChromeCopiesInSync(t *testing.T) {
	dirs := []string{"../../../shared/ui/chrome/"}
	if raw, err := os.ReadFile("../../../website/index.html"); err == nil && strings.Contains(string(raw), "<!--ow:header-->") {
		dirs = append(dirs, "../../../website/")
	}
	for name, got := range map[string]string{"site-chrome.css": ChromeCSS(), "site-chrome.js": ChromeJS()} {
		for _, dir := range dirs {
			want := centreFile(t, dir+name)
			if string(want) != got {
				t.Errorf("%s%s differs from the embedded copy: run scripts/build_site_chrome.py", dir, name)
			}
		}
	}
	c := StaticChrome()
	for _, page := range []string{"../../../website/index.html", "../../../website/desktop/index.html"} {
		raw := centreFile(t, page)
		s := string(raw)
		if !strings.Contains(s, "<!--ow:header-->") {
			t.Skipf("%s has no chrome markers in this tree (website/ is released from the centre branch)", page)
		}
		for _, want := range []string{"<!--ow:header-->" + c.Header() + "<!--/ow:header-->", "<!--ow:footer-->" + c.Footer() + "<!--/ow:footer-->"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: chrome out of date: run scripts/build_site_chrome.py", page)
			}
		}
		if strings.Count(s, "<header") != 1 || strings.Count(s, "<footer") != 1 {
			t.Errorf("%s: exactly one header and one footer", page)
		}
	}
}

// The centre CSP allows no inline scripts, so the chrome script must be an
// external file whose cache key matches the static pages.
func TestChromeHeadScriptIsExternal(t *testing.T) {
	h := ChromeHead()
	if !strings.Contains(h, `<script data-ow-chrome="js" src="/site-chrome.js?v=`+ChromeVersion()+`"></script>`) {
		t.Fatalf("chrome script not external: %.200s", h[strings.Index(h, "<script"):])
	}
	if strings.Contains(h, chromeJS) {
		t.Fatal("chrome script still inlined")
	}
}

// A translated language renders the English chrome through the catalog,
// marks itself current and sets <html lang>.
func TestChromeTranslated(t *testing.T) {
	c := Chrome{Lang: "fr"}
	h := c.Header()
	if !strings.Contains(h, `data-lang="fr" href="?lang=fr" aria-current="true"`) || !strings.Contains(h, `<summary aria-label="`) || !strings.Contains(h, `>FR</summary>`) {
		t.Errorf("fr header: %s", h)
	}
	if strings.Contains(h, ">Sign in<") || strings.Contains(h, "登录") {
		t.Errorf("fr header not translated: %s", h)
	}
	if p := c.Page("t", "", ""); !strings.Contains(p, `<html lang="fr">`) {
		t.Error("fr page lang")
	}
	if p := (Chrome{Lang: "zh"}).Page("t", "", ""); !strings.Contains(p, `<html lang="zh-CN">`) {
		t.Error("zh page lang")
	}
}

// -15c1: the footer language list is the header's compact dropdown
// (current language + ▾) in every language and in Page.
func TestFooterLanguageDropdown(t *testing.T) {
	for _, lang := range []string{"zh", "en", "vi", "th"} {
		c := Chrome{Lang: lang}
		f := c.Footer()
		want := `<details class="owc-lang owc-footer-lang" data-ow-nav="lang"><summary aria-label="`
		if !strings.Contains(f, want) || !strings.Contains(f, `">`+LangLabel(c.code())+`</summary><span class="site-language-list">`) {
			t.Fatalf("%s footer: %s", lang, f)
		}
		if strings.Count(f, `data-lang="`) != strings.Count(c.Header(), `data-lang="`) {
			t.Fatalf("%s: footer and header list different languages", lang)
		}
		if strings.Contains(f, `<span class="owc-footer-lang">`) || !strings.Contains(c.Page("t", "", "b"), want) {
			t.Fatalf("%s: old footer list / page without the dropdown", lang)
		}
	}
	if !strings.Contains(ChromeCSS(), `.owc-footer-lang>.site-language-list{top:auto!important;bottom:calc(100% + 8px)!important}`) {
		t.Fatal("footer menu does not open upwards")
	}
}
