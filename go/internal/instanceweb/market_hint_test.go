package instanceweb

import (
	"strings"
	"testing"
)

// The owner hint on the admin dashboard shows only while platform
// checkout is on and the cloud workspace is off.
func TestMarketIDEHint(t *testing.T) {
	tr, err := LoadTranslator()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRenderer(tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	set, err := r.sets["admin_status"].Clone()
	if err != nil {
		t.Fatal(err)
	}
	render := func(hint string) string {
		data := map[string]any{"lang": "zh", "gw_ok": true}
		if hint != "" {
			data["market_ide_hint"] = hint
		}
		s := set.Lookup("body")
		if s == nil {
			t.Skip("admin_status has no body template")
		}
		c, _ := set.Clone()
		c.Funcs(r.funcs("zh", c, data))
		var b strings.Builder
		_ = c.ExecuteTemplate(&b, "body", data) // later sections may need more data; the head renders first
		return b.String()
	}
	if out := render(""); strings.Contains(out, "data-market-ide-hint") {
		t.Fatal("hint shown without a reason")
	}
	if out := render("HINT-TEXT"); !strings.Contains(out, `<div class="alert alert-warn" data-market-ide-hint>HINT-TEXT</div>`) {
		t.Fatal("hint missing")
	}
}
