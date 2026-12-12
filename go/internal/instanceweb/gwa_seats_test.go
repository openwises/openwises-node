package instanceweb

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUpstreamSeatLine(t *testing.T) {
	a := opsTestApp(t, "base")
	ctx := context.Background()
	// without the production gateway the page has no seat line
	page := map[string]any{}
	req := httptest.NewRequest("GET", "/admin/upstreams", nil)
	a.gwaSeatContext(req, page)
	if _, ok := page["seat_line"]; ok {
		t.Fatal("seat line without a wired gateway")
	}
	gwaSeatMu.Lock()
	gwaSeatSrc[a] = &gwaSeatSource{run: func(context.Context) (string, error) {
		return `[{"agent":"claude","user":"alice@example.com","plan":"max"},{"agent":"codex","user":"bob@example.com","plan":"pro"}]`, nil
	}}
	gwaSeatMu.Unlock()
	t.Cleanup(func() { gwaWireSeats(a, nil) })
	a.gwaSeatContext(req, page)
	line, _ := page["seat_line"].(string)
	if !strings.HasPrefix(line, "Upstream seats: up to 9 (Claude Max 5x ×1 = 4, Codex Pro ×1 = 5); ") ||
		!strings.Contains(page["seat_warn"].(string), "Max 5x or Ultra") {
		t.Fatalf("%v", page)
	}
	accts := page["seat_accounts"].([]any)
	if len(accts) != 1 || !strings.HasPrefix(accts[0].(map[string]any)["label"].(string), "Claude · al***@") {
		t.Fatalf("%v", accts)
	}
	// the template renders the line and the declare form
	tr, err := LoadTranslator()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRenderer(tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	page["lang"], page["csrf"] = "en", "c"
	page["preset_groups"] = map[string]any{"cn": []any{}, "foreign": []any{}}
	page["ups"], page["importable"] = []any{}, []any{}
	set, err := r.sets["admin_upstreams"].Clone()
	if err != nil {
		t.Fatal(err)
	}
	set.Funcs(r.funcs("en", set, page))
	var b bytes.Buffer
	if err := set.ExecuteTemplate(&b, "body", page); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, `<div class="card" id="seats"><p style="margin:0">Upstream seats: up to 9`) ||
		!strings.Contains(out, `<option value="claude-ultra">Claude Ultra (8)</option>`) {
		t.Fatalf("%s", out)
	}
	_ = ctx
}
