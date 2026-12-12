package modproxy

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/metering"
)

type usageSeatOut struct {
	Seat struct {
		Plan string `json:"plan"`
		Node string `json:"node"`
	} `json:"seat"`
	LastError *SeatError `json:"last_error"`
	LastOK    int64      `json:"last_ok"`
}

func seatUsage(t *testing.T, r *rig) usageSeatOut {
	t.Helper()
	w := r.send("GET", UsagePath, testKey, "")
	if w.Code != 200 {
		t.Fatalf("usage: %d %s", w.Code, w.Body)
	}
	var out usageSeatOut
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The usage endpoint names the seat's latest refused or failed call (for the
// IDE extension) until a later call goes through.
func TestSeatErrorOnUsageEndpoint(t *testing.T) {
	r := meterRig(t, metering.ModeEnforce)
	r.exec("UPDATE plans SET models='*' WHERE id=1")
	r.p.Meter.Prices.Set("claude-test-1", testPrice)
	if out := seatUsage(t, r); out.LastError != nil || out.LastOK != 0 {
		t.Fatalf("fresh seat: %+v", out)
	}
	// upstream refuses its key
	r.handle = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		io.WriteString(w, `{"error":{"type":"authentication_error","message":"bad key"}}`)
	}
	r.send("POST", "/v1/messages", testKey, `{"model":"claude-test-1","messages":[]}`)
	out := seatUsage(t, r)
	if out.LastError == nil || out.LastError.Class != SeatErrUpstreamAuth || out.LastError.Status != 401 {
		t.Fatalf("after 401: %+v", out.LastError)
	}
	// a bad request is the caller's own: no seat error
	r.handle = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		io.WriteString(w, `{"error":{"type":"invalid_request_error","message":"x"}}`)
	}
	r.send("POST", "/v1/messages", testKey, `{"model":"claude-test-1","messages":[]}`)
	if out := seatUsage(t, r); out.LastError == nil || out.LastError.Class != SeatErrUpstreamAuth {
		t.Fatalf("400 replaced the error: %+v", out.LastError)
	}
	// a call that goes through clears it
	r.handle = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"msg_ok","model":"claude-test-1","usage":{"input_tokens":10,"output_tokens":1}}`)
	}
	if w := r.send("POST", "/v1/messages", testKey, `{"model":"claude-test-1","messages":[]}`); w.Code != 200 {
		t.Fatalf("ok call: %d %s", w.Code, w.Body)
	}
	if out := seatUsage(t, r); out.LastError != nil || out.LastOK == 0 {
		t.Fatalf("after success: %+v", out)
	}
	// a used-up family allowance
	path := filepath.Join(t.TempDir(), "limits.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"plans":{"1":{"claude":{"h5":"0.000001","week":"10"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.p.Meter.Family = &metering.FileFamilyLimits{DB: r.db, Path: path, Now: r.p.Now}
	r.send("POST", "/v1/messages", testKey, `{"model":"claude-test-1","messages":[]}`)
	w := r.send("POST", "/v1/messages", testKey, `{"model":"claude-test-1","messages":[]}`)
	if w.Code != 429 {
		t.Fatalf("over allowance: %d %s", w.Code, w.Body)
	}
	out = seatUsage(t, r)
	if out.LastError == nil || out.LastError.Class != SeatErrAllowance || out.LastError.Family != "claude" || out.LastError.Window != "h5" {
		t.Fatalf("allowance: %+v", out.LastError)
	}
}

func TestForwardClass(t *testing.T) {
	for status, want := range map[int]string{0: "", 200: "", 400: "", 404: "", 401: SeatErrUpstreamAuth, 403: SeatErrUpstreamAuth,
		402: SeatErrKeySpent, 429: SeatErrRateLimited, 500: SeatErrUpstreamError, 502: SeatErrUpstreamError} {
		if got := forwardClass(status, nil); got != want {
			t.Errorf("%d: %q want %q", status, got, want)
		}
	}
	if got := forwardClass(429, &seatCall{class: SeatErrNodeBusy}); got != SeatErrNodeBusy {
		t.Errorf("own busy: %q", got)
	}
	if f, w := cutWindow("claude-h5"); f != "claude" || w != "h5" {
		t.Errorf("cutWindow: %q %q", f, w)
	}
	if f, w := cutWindow("week"); f != "" || w != "week" {
		t.Errorf("cutWindow week: %q %q", f, w)
	}
}

// A family paused node-wide (upstream weekly stop line) is refused with the
// agreed message before the gateway is called; other families still work.
func TestFamilyPausedNodeWide(t *testing.T) {
	r := meterRig(t, metering.ModeEnforce)
	r.exec("UPDATE plans SET models='*' WHERE id=1")
	r.p.Meter.Prices.Set("claude-test-1", testPrice)
	r.p.Meter.Prices.Set("gpt-test-1", testPrice)
	until := r.p.Now().Add(3 * time.Hour).Unix()
	path := filepath.Join(t.TempDir(), "limits.json")
	doc := `{"schema_version":1,"plans":{"1":{"claude":{"week":"10"}}},"paused":{"claude":{"until":` + strconv.FormatInt(until, 10) + `,"pct":95}}}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	r.p.Meter.Family = &metering.FileFamilyLimits{DB: r.db, Path: path, Now: r.p.Now}
	hits := r.hits.Load()
	w := r.send("POST", "/v1/messages", testKey, `{"model":"claude-test-1","messages":[]}`)
	if w.Code != 429 || r.hits.Load() != hits || !strings.Contains(w.Body.String(), "节点本周总额度已接近上限，已暂停") ||
		!strings.Contains(w.Body.String(), "paused until") || w.Header().Get("Retry-After") == "" {
		t.Fatalf("paused claude: %d %s", w.Code, w.Body)
	}
	if out := seatUsage(t, r); out.LastError == nil || out.LastError.Class != SeatErrNodePaused {
		t.Fatalf("seat error: %+v", out.LastError)
	}
	r.handle = func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"c1","model":"gpt-test-1","usage":{"prompt_tokens":10,"completion_tokens":1}}`)
	}
	if w := r.send("POST", "/v1/chat/completions", testKey, `{"model":"gpt-test-1","messages":[]}`); w.Code != 200 {
		t.Fatalf("codex refused: %d %s", w.Code, w.Body)
	}
}
