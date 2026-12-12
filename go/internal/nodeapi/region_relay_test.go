package nodeapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Claude requests from unsupported regions are refused before the
// upstream; other models and supported regions pass, the body intact.
func TestClaudeRegionRefusal(t *testing.T) {
	rl, _, last, _ := newRelay(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	for _, tc := range []struct {
		country, path, body string
		code                int
	}{
		{"CN", "/v1/messages", `{"model":"claude-sonnet-4-5"}`, 451},
		{"HK", "/v1/chat/completions", `{"model":"Claude-opus-4-5","messages":[]}`, 451},
		{"T1", "/v1/messages", `{}`, 451},
		{"CN", "/v1/chat/completions", `{"model":"gpt-5.1"}`, 200},
		{"US", "/v1/messages", `{"model":"claude-sonnet-4-5"}`, 200},
		{"", "/v1/messages", `{"model":"claude-sonnet-4-5"}`, 200},
	} {
		req := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		if tc.country != "" {
			req.Header.Set("Cf-Ipcountry", tc.country)
		}
		rec := serve(rl, req)
		if rec.Code != tc.code {
			t.Errorf("%s %s: %d", tc.country, tc.path, rec.Code)
			continue
		}
		if tc.code == 451 && !strings.Contains(rec.Body.String(), "Anthropic") {
			t.Errorf("%s: no refusal text", tc.country)
		}
		if tc.code == 200 && last.Load().(seen).body != tc.body {
			t.Errorf("%s %s: body changed", tc.country, tc.path)
		}
	}
	// a client cannot fake the country on a non-tunnel peer: the header is
	// ignored (and stripped) when the peer is not the local connector
	req := httptest.NewRequest("POST", "/v1/messages", strings.NewReader(`{"model":"claude-x"}`))
	req.RemoteAddr = "198.51.100.7:4000"
	req.Header.Set("Cf-Ipcountry", "CN")
	if rec := serve(rl, req); rec.Code == 451 {
		t.Error("untrusted peer header used")
	}
}
