package sitekit

import (
	"regexp"
	"strings"
	"testing"
)

// One appearance control (owner 2026-11-23): the header has exactly one
// theme slot, the chrome script mounts one button into it (system -> light
// -> dark) and the retired palette dots are gone.
func TestOneThemeControl(t *testing.T) {
	for _, lang := range []string{"zh", "en", "fr"} {
		h := Chrome{Lang: lang}.Header()
		// The self-hosting notice above the header has its own close
		// button (selfhost.go); the rule is about the header itself.
		h = h[strings.Index(h, "<header"):]
		if n := strings.Count(h, `data-ow-nav="theme"`); n != 1 {
			t.Errorf("%s: %d theme slots", lang, n)
		}
		if strings.Contains(h, "palette") || strings.Contains(h, "<button") {
			t.Errorf("%s: header markup carries a palette or a server-rendered button", lang)
		}
	}
	js, css := ChromeJS(), ChromeCSS()
	for _, bad := range []string{"owc-palette", "owc-dot", "PALETTES", "明亮", "暗黑"} {
		if strings.Contains(js, bad) || strings.Contains(css, bad) {
			t.Errorf("chrome still carries %q", bad)
		}
	}
	if !strings.Contains(js, "MODES=['system','light','dark']") || !strings.Contains(js, "slot.append(b);") {
		t.Error("chrome script: one button cycling system -> light -> dark")
	}
	if !regexp.MustCompile(`removeItem\('ow-palette'\)`).MatchString(js) || !strings.Contains(js, "delete root.dataset[f+'Palette']") {
		t.Error("a stored palette must be cleared and never applied")
	}
}
