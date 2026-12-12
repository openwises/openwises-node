package sitekit

import (
	"strings"
	"testing"

	"openwises/platform/internal/i18n"
)

// Self-hosting notice: on every surface that renders the
// chrome, in every visible language, above the header, with the guide link.
func TestSelfHostNoticeEverySurface(t *testing.T) {
	surfaces := []Chrome{StaticChrome(), {Lang: "en", Center: HomeURL, LoginURL: "/portal/login"}}
	for _, l := range i18n.Visible() {
		surfaces = append(surfaces, Chrome{Lang: l.Code}, Chrome{Lang: l.Code, Center: HomeURL})
	}
	for _, c := range surfaces {
		h := c.Header()
		n, hd := strings.Index(h, `data-ow-chrome="notice"`), strings.Index(h, `data-ow-chrome="header"`)
		if n < 0 || hd < 0 || n > hd || strings.Count(h, `data-ow-chrome="notice"`) != 1 {
			t.Fatalf("%q/%q: notice missing or not above the header", c.Lang, c.Center)
		}
		if !strings.Contains(h, `href="`+c.Center+SelfHostPath+`"`) || !strings.Contains(h, "data-ow-notice-close") {
			t.Fatalf("%q: notice lacks the guide link or the close button", c.Lang)
		}
		if p := c.Page("T", "", "x"); !strings.Contains(p, `data-ow-chrome="notice"`) {
			t.Fatalf("%q: plain page lacks the notice", c.Lang)
		}
	}
	// Static website pages carry the rendered notice.
	for _, page := range []string{"index.html", "desktop/index.html", "404.html"} {
		raw := centreFile(t, "../../../website/"+page)
		if !strings.Contains(string(raw), `data-ow-chrome="notice"`) || !strings.Contains(string(raw), "只有使用本站节点才需付费") {
			t.Fatalf("website/%s lacks the notice", page)
		}
	}
	// Dismissal: 30 days in localStorage, guarded, applied before paint.
	js, css := ChromeJS(), ChromeCSS()
	for _, want := range []string{"ow-selfhost-notice-until", "30*864e5", "try{if(+localStorage.getItem(NOTICE)>Date.now())"} {
		if !strings.Contains(js, want) {
			t.Errorf("chrome script lacks %q", want)
		}
	}
	if !strings.Contains(css, "html[data-ow-notice-hidden] body div.ow-chrome") {
		t.Error("chrome css lacks the dismissed rule")
	}
}

// Every translated site language has the notice strings.
func TestSelfHostNoticeLanguages(t *testing.T) {
	for _, en := range []string{
		"You only pay when you use nodes on OpenWises · Running your own node is welcome, and free",
		"How to run your own node →", "Close notice",
	} {
		for _, l := range i18n.Visible() {
			if l.Code == "zh" || l.Code == "en" {
				continue
			}
			if got := i18n.T(l.Code, en); got == en || strings.TrimSpace(got) == "" {
				t.Errorf("%s: %q untranslated", l.Code, en)
			}
		}
	}
	raw := centreFile(t, "../../../website/site-language.js")
	for _, zh := range []string{"只有使用本站节点才需付费 · 欢迎自行部署节点，自己部署免费", "如何自行部署 →"} {
		if !strings.Contains(string(raw), `"`+zh+`":`) {
			t.Errorf("site-language.js lacks %q", zh)
		}
	}
}

// The GitHub link follows github_url: hidden while empty, in the header
// and the footer once set.
func TestGitHubLinkFollowsConfig(t *testing.T) {
	if GitHubURL() != "" {
		t.Fatalf("github_url must stay empty until the repo is public, got %q", GitHubURL())
	}
	c := Chrome{Lang: "en"}
	if strings.Contains(c.Header()+c.Footer(), "owc-gh") || strings.Contains(c.Header()+c.Footer(), "GitHub") {
		t.Fatal("GitHub link shown while github_url is empty")
	}
	old := config.GitHubURL
	config.GitHubURL = "https://github.com/example/repo"
	defer func() { config.GitHubURL = old }()
	h, f := c.Header(), c.Footer()
	if !strings.Contains(h, `data-ow-gh="header" href="https://github.com/example/repo"`) || !strings.Contains(f, `data-ow-gh="footer" href="https://github.com/example/repo"`) {
		t.Fatal("GitHub link missing once github_url is set")
	}
}
