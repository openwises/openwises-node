package i18n

import (
	"strings"
	"testing"
)

// Batch 6 (admin): strict translation is whole strings only. A label made
// of catalog parts ("Seats sold · Last 30 days") is translated part by
// part by the normal pass but stays English in strict mode; a whole entry
// is translated in both.
func TestTranslateHTMLStrictWholeStringsOnly(t *testing.T) {
	cat := Catalog("vi")
	a, b := "Seats sold", "Last 30 days"
	if cat[a] == "" || cat[b] == "" {
		t.Skip("catalog lacks the sample entries")
	}
	mixed := "<p>" + a + " · " + b + "</p>"
	if got := string(TranslateHTML("vi", []byte(mixed))); !strings.Contains(got, cat[a]) {
		t.Fatalf("normal pass should translate the parts: %s", got)
	}
	if got := string(TranslateHTMLStrict("vi", []byte(mixed))); got != mixed {
		t.Fatalf("strict pass must not translate parts: %s", got)
	}
	whole := "<p>" + a + "</p>"
	if got := string(TranslateHTMLStrict("vi", []byte(whole))); !strings.Contains(got, cat[a]) {
		t.Fatalf("strict pass must translate a whole entry: %s", got)
	}
}

// Numbers inside a whole sentence are data: a {n} catalog pattern whose
// slots are numbers translates in strict mode; a slot holding words does not.
func TestStrictDataPattern(t *testing.T) {
	c := &catalog{strict: true}
	if p, ok := compilePattern("{0} nodes ready", "{0} nút sẵn sàng"); ok {
		c.patterns = append(c.patterns, p)
	} else {
		t.Fatal("pattern")
	}
	if out, ok := c.lookup("12 nodes ready", 0); !ok || out != "12 nút sẵn sàng" {
		t.Fatalf("numeric slot: %q %v", out, ok)
	}
	if _, ok := c.lookup("Some nodes ready", 0); ok {
		t.Fatal("a word slot must not translate in strict mode")
	}
}
