package modproxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"openwises/platform/internal/metering"
)

func kvGet(t *testing.T, r *rig, key string) (string, bool) {
	t.Helper()
	v, ok, err := (KV{DB: r.db, Cipher: r.c}).Get(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return v, ok
}

func TestSeatErrorPersistedAndCleared(t *testing.T) {
	r := meterRig(t, metering.ModeEnforce)
	r.exec("UPDATE plans SET models='*' WHERE id=1")
	r.p.Meter.Prices.Set("claude-test-1", testPrice)
	r.handle = func(w http.ResponseWriter, q *http.Request) {
		w.WriteHeader(502)
		io.WriteString(w, `{"error":{"type":"api_error","message":"x"}}`)
	}
	r.send("POST", "/v1/messages", testKey, `{"model":"claude-test-1","messages":[]}`)
	v, ok := kvGet(t, r, SeatErrorKey(1))
	var e SeatError
	if !ok || json.Unmarshal([]byte(v), &e) != nil || e.Class != SeatErrUpstreamError || e.Status != 502 {
		t.Fatalf("persisted: %q %v", v, ok)
	}
	r.handle = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"m","model":"claude-test-1","usage":{"input_tokens":1,"output_tokens":1}}`)
	}
	r.send("POST", "/v1/messages", testKey, `{"model":"claude-test-1","messages":[]}`)
	if v, ok := kvGet(t, r, SeatErrorKey(1)); !ok || v != "" {
		t.Fatalf("not cleared: %q %v", v, ok)
	}
}

func TestIDEDiagnostics(t *testing.T) {
	r := meterRig(t, metering.ModeEnforce)
	if w := r.send("POST", DiagnosticsPath, "sk-wrong", `{"kind":"diagnose","result":"ok"}`); w.Code != 401 {
		t.Fatalf("wrong key: %d", w.Code)
	}
	if w := r.send("POST", DiagnosticsPath, testKey, `{"kind":"other","result":"ok"}`); w.Code != 400 {
		t.Fatalf("bad kind: %d", w.Code)
	}
	body := `{"kind":"diagnose","app_version":"1.7.0","result":"warning","summary":"node ok","checks":[{"name":"seat","ok":true,"detail":"5h 12%"},{"name":"key","ok":true,"detail":"Bearer sk-abc"}]}`
	if w := r.send("POST", DiagnosticsPath, testKey, body); w.Code != 200 || !strings.Contains(w.Body.String(), `"stored":true`) {
		t.Fatalf("diagnose: %d %s", w.Code, w.Body)
	}
	v, ok := kvGet(t, r, IDEDiagKey(1))
	if !ok || !strings.Contains(v, `"5h 12%"`) || strings.Contains(v, "sk-abc") || !strings.Contains(v, `"app_version":"1.7.0"`) {
		t.Fatalf("stored: %q", v)
	}
	if w := r.send("POST", DiagnosticsPath, testKey, `{"kind":"opt_out"}`); w.Code != 200 {
		t.Fatalf("opt out: %d", w.Code)
	}
	if w := r.send("POST", DiagnosticsPath, testKey, body); w.Code != 200 || !strings.Contains(w.Body.String(), `"stored":false`) {
		t.Fatalf("after opt out: %d %s", w.Code, w.Body)
	}
	if v, _ := kvGet(t, r, IDEDiagOptOutKey(1)); v != "1" {
		t.Fatalf("opt-out flag: %q", v)
	}
	r.send("POST", DiagnosticsPath, testKey, `{"kind":"opt_in"}`)
	if v, _ := kvGet(t, r, IDEDiagOptOutKey(1)); v != "" {
		t.Fatalf("opt-in flag: %q", v)
	}
}
