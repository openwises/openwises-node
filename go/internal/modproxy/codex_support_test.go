package modproxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/codexmodels"
)

// A ChatGPT-login upstream refuses gpt-a and gpt-c and accepts gpt-b; an
// API-key vendor ("openai/") serves gpt-a too.
func codexUpstream(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if q.Method == http.MethodGet && q.URL.Path == "/v1/models" {
		io.WriteString(w, `{"object":"list","data":[{"id":"codex/gpt-a","owned_by":"codex"},{"id":"codex/gpt-b","owned_by":"codex"},`+
			`{"id":"codex/gpt-c","owned_by":"codex"},{"id":"openai/gpt-a","owned_by":"openai"}]}`)
		return
	}
	var b struct {
		Model     string            `json:"model"`
		Reasoning map[string]string `json:"reasoning"`
	}
	raw, _ := io.ReadAll(q.Body)
	_ = json.Unmarshal(raw, &b)
	m := codexmodels.Bare(b.Model)
	if strings.HasPrefix(b.Model, "openai/") {
		io.WriteString(w, `{"id":"r1","status":"completed"}`)
		return
	}
	if m == "gpt-a" || m == "gpt-c" {
		w.WriteHeader(400)
		io.WriteString(w, `{"error":{"code":null,"message":"The '`+m+`' model is not supported when using Codex with a ChatGPT account.","param":null,"type":"invalid_request_error"}}`)
		return
	}
	if b.Reasoning["effort"] == codexmodels.ProbeEffort {
		w.WriteHeader(400)
		io.WriteString(w, `{"error":{"code":null,"message":"Invalid value: '`+codexmodels.ProbeEffort+`'. Supported values are: 'low'.","param":null,"type":"invalid_request_error"}}`)
		return
	}
	io.WriteString(w, `{"id":"r2","status":"completed"}`)
}

func TestCodexRefusedModelLeavesSeatList(t *testing.T) {
	r := newRig(t, nil)
	r.exec("UPDATE plans SET models='*' WHERE id=1")
	r.handle = codexUpstream
	// Before any verdict the list is relayed whole (and a probe starts).
	w := r.send("GET", "/v1/models", testKey, "")
	if w.Code != 200 || len(codexmodels.ListIDs(w.Body.Bytes())) != 4 {
		t.Fatalf("first list: %d %s", w.Code, w.Body)
	}
	waitProbe(t, r)
	// The seat's default (gpt-a) is refused: relayed as is, and recorded.
	w = r.send("POST", "/v1/responses", testKey, `{"model":"gpt-a","input":"hi"}`)
	if w.Code != 400 || !strings.Contains(w.Body.String(), codexmodels.ChatGPTUnsupportedText) {
		t.Fatalf("refusal: %d %s", w.Code, w.Body)
	}
	w = r.send("GET", "/v1/models", testKey, "")
	l, ok := codexmodels.ParseList(w.Body.Bytes())
	es := l.Data
	if w.Code != 200 || !ok {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	var ids []string
	for _, e := range es {
		ids = append(ids, e.ID)
	}
	if strings.Join(ids, " ") != "codex/gpt-b openai/gpt-a" || !es[0].Verified || es[1].Verified || strings.Join(l.Refused, " ") != "gpt-a gpt-c" {
		t.Fatalf("filtered list %+v", es)
	}
	if w.Header().Get("Content-Length") != "" && w.Header().Get("Content-Length") != itoa(int64(w.Body.Len())) {
		t.Fatalf("content length %s vs %d", w.Header().Get("Content-Length"), w.Body.Len())
	}
	// The launcher's choice for a seat whose profile says gpt-a.
	if m, replace := codexmodels.DefaultModel("gpt-a", l); !replace || m != "gpt-b" {
		t.Fatalf("default %q %v", m, replace)
	}
	// The record survives a restart (kv), and holds verdicts only.
	v, ok, err := (KV{DB: r.db, Cipher: r.c}).Get(context.Background(), CodexSupportKey)
	if err != nil || !ok || strings.Contains(v, testKey) {
		t.Fatalf("kv: %v %v", ok, err)
	}
	var s codexmodels.Support
	if json.Unmarshal([]byte(v), &s) != nil || !s.Rejected("gpt-a", r.p.Now().Unix()) || !s.Verified("gpt-b", r.p.Now().Unix()) {
		t.Fatalf("record %s", v)
	}
	// The probes were never metered as seat calls nor recorded as errors.
	r.p.seatErr.mu.Lock()
	n := len(r.p.seatErr.last)
	r.p.seatErr.mu.Unlock()
	if n != 0 {
		t.Fatalf("seat errors from probe: %d", n)
	}
}

func waitProbe(t *testing.T, r *rig) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.p.codex.mu.Lock()
		done := r.p.codex.s.ProbedAt != 0 && !r.p.codex.probing
		r.p.codex.mu.Unlock()
		if done {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("probe did not finish")
}

// An API-key-only upstream: nothing is probed, nothing hidden.
func TestCodexListAPIKeyUntouched(t *testing.T) {
	r := newRig(t, nil)
	r.exec("UPDATE plans SET models='*' WHERE id=1")
	body := `{"object":"list","data":[{"id":"openai/gpt-a"},{"id":"deepseek/v4"}]}`
	r.handle = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, body)
	}
	hits := r.hits.Load()
	w := r.send("GET", "/v1/models", testKey, "")
	time.Sleep(100 * time.Millisecond)
	if w.Code != 200 || w.Body.String() != body || r.hits.Load() != hits+1 {
		t.Fatalf("api-key list: %d %s hits %d", w.Code, w.Body, r.hits.Load()-hits)
	}
}
