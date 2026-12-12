//go:build ow_teststub

package modproxy

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTestStubStreamsFakeCompletion(t *testing.T) {
	t.Setenv("OPENWISES_TEST_UPSTREAM_STUB", "1")
	rec := httptest.NewRecorder()
	body := []byte(`{"model":"claude-sonnet-4-5","stream":true,"messages":[{"role":"user","content":"ping pong"}]}`)
	if !testStub(rec, httptest.NewRequest("POST", "/v1/messages", nil), "/v1/messages", body) {
		t.Fatal("stub did not answer")
	}
	out := rec.Body.String()
	for _, want := range []string{"event: message_start", "event: content_block_delta", "stub", "ping", "event: message_stop"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stream lacks %q", want)
		}
	}
	rec = httptest.NewRecorder()
	if !testStub(rec, httptest.NewRequest("POST", "/v1/messages", nil), "/v1/messages", []byte(`{"messages":[{"role":"user","content":"hi"}]}`)) ||
		!strings.Contains(rec.Body.String(), `"type":"message"`) {
		t.Fatalf("json reply %s", rec.Body.String())
	}
	t.Setenv("OPENWISES_TEST_UPSTREAM_STUB", "")
	if testStub(httptest.NewRecorder(), httptest.NewRequest("POST", "/v1/messages", nil), "/v1/messages", body) {
		t.Fatal("stub answered with the switch off")
	}
}
