package instanceweb

import (
	"context"
	"net/http/httptest"
	"testing"
)

// A lapsed account is named with its own 重新登录 (1.0.14).
func TestUpstreamLapsedNamed(t *testing.T) {
	a := opsTestApp(t, "base")
	gwaSeatMu.Lock()
	gwaSeatSrc[a] = &gwaSeatSource{run: func(context.Context) (string, error) {
		return `[{"agent":"claude","user":"lucky@example.com","plan":"max","lapsed":"sign-in expired"},{"agent":"codex","user":"bob@example.com","plan":"pro"}]`, nil
	}}
	gwaSeatMu.Unlock()
	t.Cleanup(func() { gwaWireSeats(a, nil) })
	page := map[string]any{}
	a.gwaSeatContext(httptest.NewRequest("GET", "/admin/upstreams", nil), page)
	l, _ := page["seat_lapsed"].([]any)
	if len(l) != 1 {
		t.Fatalf("%v", page["seat_lapsed"])
	}
	m := l[0].(map[string]any)
	if m["method"] != "native:claude" || m["label"] != "Claude · lu***@example.com" {
		t.Fatalf("%v", m)
	}
}
