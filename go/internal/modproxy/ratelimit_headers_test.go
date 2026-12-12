package modproxy

import (
	"io"
	"net/http"
	"testing"
)

// The upstream account's rate-limit windows and utilisation and the
// gateway's own account/route headers never reach an API client, on a
// reply or an error; other headers do.
func TestUpstreamRateLimitHeadersStripped(t *testing.T) {
	r := newRig(t, nil)
	status := 200
	r.handle = func(w http.ResponseWriter, q *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Anthropic-Ratelimit-Unified-5h-Utilization", "0.42")
		h.Set("Anthropic-Ratelimit-Unified-Status", "allowed")
		h.Set("X-Ratelimit-Remaining-Requests", "10")
		h.Set("Ratelimit-Limit", "100")
		h.Set("X-Codex-Primary-Used-Percent", "12")
		h.Set("X-Openwises-Gateway-Account", "someone@example.invalid")
		h.Set("X-Request-Id", "req-1")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}
	for _, s := range []int{200, 400} {
		status = s
		w := r.send("POST", "/v1/responses", testKey, postBody)
		if w.Code != s {
			t.Fatalf("status %d, want %d: %s", w.Code, s, w.Body)
		}
		for _, k := range []string{"Anthropic-Ratelimit-Unified-5h-Utilization", "Anthropic-Ratelimit-Unified-Status", "X-Ratelimit-Remaining-Requests",
			"Ratelimit-Limit", "X-Codex-Primary-Used-Percent", "X-Openwises-Gateway-Account"} {
			if v := w.Header().Get(k); v != "" {
				t.Errorf("%d: %s reached the client: %q", s, k, v)
			}
		}
		if w.Header().Get("X-Request-Id") != "req-1" {
			t.Errorf("%d: other headers dropped too: %v", s, w.Header())
		}
	}
}
