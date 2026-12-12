package modproxy

// Per-AI-family allowances through the proxy: a Claude block that is used
// up refuses (and cuts) Claude only; Codex keeps working; the usage
// endpoint lists the family windows.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/metering"
)

func TestFamilyAllowanceCutsOnlyThatFamily(t *testing.T) {
	r := meterRig(t, metering.ModeEnforce)
	r.exec("UPDATE plans SET models='*' WHERE id=1")
	r.p.Meter.Prices.Set("claude-test-1", testPrice)
	r.p.Meter.Prices.Set("gpt-test-1", testPrice)
	path := filepath.Join(t.TempDir(), "limits.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"plans":{"1":{"claude":{"h5":"0.05","week":"10"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.p.Meter.Family = &metering.FileFamilyLimits{DB: r.db, Path: path, Now: r.p.Now}
	upstreamGone := make(chan struct{})
	streamed := false
	r.handle = func(w http.ResponseWriter, q *http.Request) {
		if streamed {
			t.Error("second claude request reached the gateway")
			return
		}
		streamed = true
		w.Header().Set("Content-Type", "text/event-stream")
		start := msgStart("msg_fam", 10000, 0) // $0.03 of input
		start["message"].(map[string]any)["model"] = "claude-test-1"
		sse(w, "message_start", start)
		for i := 0; i < 5000; i++ {
			select {
			case <-q.Context().Done():
				close(upstreamGone)
				return
			default:
			}
			sse(w, "content_block_delta", textDelta(strings.Repeat("x", 30)))
		}
		t.Error("stream not cut")
	}
	srv := httptest.NewServer(r.p)
	defer srv.Close()
	resp, cancel := postStream(t, srv.URL, "/v1/messages", `{"model":"claude-test-1","stream":true,"messages":[{"role":"user","content":"hi"}]}`)
	defer cancel()
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Claude 本 5 小时额度已用完，约 5 小时后恢复。") ||
		!strings.Contains(string(body), "Claude's 5-hour allowance is used up; it resets in about 5 hours.") {
		t.Fatalf("no family cut event:\n%s", tail(string(body)))
	}
	<-upstreamGone
	waitEntries(t, r, 1)
	hits := r.hits.Load()
	w := r.send("POST", "/v1/messages", testKey, `{"model":"claude-test-1","messages":[]}`)
	if w.Code != 429 || r.hits.Load() != hits || !strings.Contains(w.Body.String(), "Claude 本 5 小时额度已用完") || w.Header().Get("Retry-After") == "" {
		t.Fatalf("claude after cut: %d %s", w.Code, w.Body)
	}
	r.handle = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"chatcmpl-1","model":"gpt-test-1","usage":{"prompt_tokens":10,"completion_tokens":1}}`)
	}
	if w := r.send("POST", "/v1/chat/completions", testKey, `{"model":"gpt-test-1","messages":[]}`); w.Code != 200 {
		t.Fatalf("codex refused: %d %s", w.Code, w.Body)
	}
	w = r.send("GET", UsagePath, testKey, "")
	var out struct {
		Families []struct {
			Family  string `json:"family"`
			Window  string `json:"window"`
			Percent int    `json:"percent"`
		} `json:"families"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Families) != 2 ||
		out.Families[0].Family != "claude" || out.Families[0].Window != "h5" || out.Families[0].Percent != 100 || out.Families[1].Window != "week" {
		t.Fatalf("usage: %s", w.Body)
	}
}
