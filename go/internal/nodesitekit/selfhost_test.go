package sitekit

import (
	"strings"
	"testing"
)

// Node 1.0.27: node pages carry the same self-hosting notice as the centre
// (go-centre-85): above the header, guide link on the centre, close button,
// 30-day dismissal before first paint (same storage key as the centre).
func TestSelfHostNoticeOnNodePages(t *testing.T) {
	for _, c := range []Chrome{{Lang: "zh", Center: "https://openwises.com"}, {Lang: "en", Center: "https://openwises.com"}} {
		h := c.Header()
		n, hd := strings.Index(h, `data-ow-chrome="notice"`), strings.Index(h, `data-ow-chrome="header"`)
		if n < 0 || hd < 0 || n > hd || strings.Count(h, `data-ow-chrome="notice"`) != 1 {
			t.Fatalf("%s: notice missing or not above the header", c.Lang)
		}
		if !strings.Contains(h, `href="https://openwises.com/help/install-node#self-host"`) || !strings.Contains(h, "data-ow-notice-close") {
			t.Fatalf("%s: notice lacks the guide link or the close button", c.Lang)
		}
		want := map[string]string{"zh": "只有使用本站节点才需付费", "en": "You only pay when you use nodes on OpenWises"}[c.Lang]
		if !strings.Contains(h, want) {
			t.Fatalf("%s: notice text missing", c.Lang)
		}
		if p := c.Page("T", "", "x"); !strings.Contains(p, `data-ow-chrome="notice"`) {
			t.Fatalf("%s: plain page lacks the notice", c.Lang)
		}
	}
	js, css := ChromeJS(), ChromeCSS()
	for _, want := range []string{"ow-selfhost-notice-until", "30*864e5", "try{if(+localStorage.getItem(NOTICE)>Date.now())"} {
		if !strings.Contains(js, want) {
			t.Errorf("chrome script lacks %q", want)
		}
	}
	for _, want := range []string{"html[data-ow-notice-hidden] body div.ow-chrome", "[data-ow-chrome=notice] .owc-notice-x"} {
		if !strings.Contains(css, want) {
			t.Errorf("chrome css lacks %q", want)
		}
	}
}
