package modproxy

// 1.0.18: when no Claude/Codex account of the node is on (used up, or
// switched off by the weekly guard), the node gateway drops the family's
// models and answers 404 "unknown model". Claude Code shows that as "There's
// an issue with the selected model", so the proxy answers with the node's
// weekly-allowance 429 instead; other models keep their 404.

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/metering"
)

func TestGatewayUnknownModelBecomesWeeklyAllowance429(t *testing.T) {
	r := meterRig(t, metering.ModeEnforce)
	r.exec("UPDATE plans SET models='*' WHERE id=1")
	r.p.Meter.Prices.Set("claude-test-1", testPrice)
	r.p.Meter.Prices.Set("local-test-1", testPrice)
	path := filepath.Join(t.TempDir(), "limits.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"plans":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.p.Meter.Family = &metering.FileFamilyLimits{DB: r.db, Path: path, Now: r.p.Now}
	r.handle = func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		model := "claude-test-1"
		if strings.Contains(string(b), "local-test-1") {
			model = "local-test-1"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(404)
		fmt.Fprintf(w, `{"type":"error","error":{"type":"not_found_error","message":"unknown model %s"}}`, model)
	}
	w := r.send("POST", "/v1/messages", testKey, `{"model":"claude-test-1","messages":[]}`)
	body := w.Body.String()
	if w.Code != 429 || !strings.Contains(body, "节点本周总额度已用完") || !strings.Contains(body, "weekly upstream allowance is used up") ||
		!strings.Contains(body, `"node_paused"`) || strings.Contains(body, "model") || w.Header().Get("Retry-After") == "" {
		t.Fatalf("claude with no account on: %d %s", w.Code, body)
	}
	// a model outside the Claude/Codex families keeps the plain 404
	if w := r.send("POST", "/v1/messages", testKey, `{"model":"local-test-1","messages":[]}`); w.Code != 404 {
		t.Fatalf("other model: %d %s", w.Code, w.Body)
	}
	// with the node-wide pause written (guard switched the account off at
	// 100%), the refusal comes before the gateway and carries the date
	until := r.p.Now().Add(50 * time.Hour)
	if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"schema_version":1,"plans":{},"paused":{"claude":{"until":%d,"pct":100}}}`, until.Unix())), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2100 * time.Millisecond) // the limits file is re-read at most every 2 s
	hits := r.hits.Load()
	w = r.send("POST", "/v1/messages", testKey, `{"model":"claude-test-1","messages":[]}`)
	want := metering.ExhaustedMessage(until)
	if w.Code != 429 || r.hits.Load() != hits || !strings.Contains(w.Body.String(), want[strings.Index(want, "/ ")+2:]) {
		t.Fatalf("paused at 100%%: %d %s (want %q)", w.Code, w.Body, want)
	}
}
