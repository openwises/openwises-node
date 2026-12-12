package hubroutes

import (
	"strings"
	"testing"
)

// The bind step asks for listing consent once, visibly, ticked by
// default (Kris 11-22): no longer hidden under 「高级」.
func TestBindListingConsentVisible(t *testing.T) {
	for _, en := range []bool{false, true} {
		text := func(zh, eng string) string {
			if en {
				return eng
			}
			return zh
		}
		h := ownerListingConsentHTML(text)
		if !strings.Contains(h, `name="auto_network" value="1" checked`) || strings.Contains(h, "<details") {
			t.Fatalf("consent: %s", h)
		}
		if want := text("公开展示这个节点", "show it publicly"); !strings.Contains(h, want) {
			t.Fatalf("consent copy lacks %q", want)
		}
	}
}

// Agent 1.0.15 adds "tz" (and Desktop "locale") to the exact-key bodies;
// popLocale takes them out validated, so old and new bodies pass the
// same checks.
func TestPopLocale(t *testing.T) {
	body := map[string]any{"instance_id": "i", "parameters": map[string]any{}, "tz": "Asia/Shanghai", "locale": "zh-CN"}
	tz, loc := popLocale(body)
	if tz != "Asia/Shanghai" || loc != "zh-CN" || !keysAre(body, "instance_id", "parameters") {
		t.Fatalf("pop: %q %q %v", tz, loc, body)
	}
	body = map[string]any{"code": "c", "instance_id": "i", "tz": "../../etc"}
	if tz, _ := popLocale(body); tz != "" || !keysAre(body, "code", "instance_id") {
		t.Fatalf("invalid tz: %q %v", tz, body)
	}
	body = map[string]any{"code": "c", "instance_id": "i"}
	if tz, loc := popLocale(body); tz != "" || loc != "" || len(body) != 2 {
		t.Fatal("old body changed")
	}
}
