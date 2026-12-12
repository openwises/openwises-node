//go:build ow_teststub

package modproxy

// stub_teststub.go — TEST BUILDS ONLY (go build -tags ow_teststub; release
// builds never set it, scripts/test_modproxy_teststub_gate.py proves the
// symbol is absent there). With OPENWISES_TEST_UPSTREAM_STUB=1 in the
// moderation proxy's environment, an authenticated seat's POST /v1/messages
// gets a fake completion instead of the upstream: streamed as Anthropic SSE
// when the request asks for a stream (small text chunks 200 ms apart, so a
// relay stall shows), otherwise one JSON message. No model is called, no
// usage is metered. /v1/messages/count_tokens answers a fixed count.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

var testStub = func(w http.ResponseWriter, r *http.Request, path string, body []byte) bool {
	if os.Getenv("OPENWISES_TEST_UPSTREAM_STUB") != "1" || r.Method != http.MethodPost {
		return false
	}
	switch path {
	case "/v1/messages/count_tokens":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(`{"input_tokens":8}`))
		return true
	case "/v1/messages":
	default:
		return false
	}
	var req struct {
		Model    string `json:"model"`
		Stream   bool   `json:"stream"`
		Messages []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	_ = json.Unmarshal(body, &req)
	text := "OpenWises test stub reply."
	if n := len(req.Messages); n > 0 {
		var s string
		if json.Unmarshal(req.Messages[n-1].Content, &s) == nil && s != "" {
			if len(s) > 200 {
				s = s[:200]
			}
			text = "stub echo: " + s
		}
	}
	model := req.Model
	if model == "" {
		model = "claude-test-stub"
	}
	id := fmt.Sprintf("msg_stub_%d", time.Now().UnixNano())
	if !req.Stream {
		out, _ := json.Marshal(map[string]any{"id": id, "type": "message", "role": "assistant", "model": model,
			"content": []any{map[string]any{"type": "text", "text": text}}, "stop_reason": "end_turn", "stop_sequence": nil,
			"usage": map[string]any{"input_tokens": 8, "output_tokens": len(strings.Fields(text))}})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write(out)
		return true
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(200)
	fl, _ := w.(http.Flusher)
	ev := func(name string, v any) {
		b, _ := json.Marshal(v)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, b)
		if fl != nil {
			fl.Flush()
		}
	}
	ev("message_start", map[string]any{"type": "message_start", "message": map[string]any{"id": id, "type": "message", "role": "assistant",
		"model": model, "content": []any{}, "stop_reason": nil, "stop_sequence": nil, "usage": map[string]any{"input_tokens": 8, "output_tokens": 1}}})
	ev("content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
	words := strings.Fields(text)
	for i, wd := range words {
		if i > 0 {
			wd = " " + wd
		}
		select {
		case <-r.Context().Done():
			return true
		case <-time.After(200 * time.Millisecond):
		}
		ev("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": wd}})
	}
	ev("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
	ev("message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil},
		"usage": map[string]any{"output_tokens": len(words)}})
	ev("message_stop", map[string]any{"type": "message_stop"})
	return true
}
