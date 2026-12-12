//go:build crossline

// Cross-line assembly test (centre hub + node agent in one process); builds
// only with -tags crossline on a tree where both lines share one copy of the
// shared packages. See docs/agent-handoff.md (main integration).

package licensing_test

// #26 self-recovery assembly: hand-built HTTP requests over the real
// hubroutes /instance/v1/token handler and the real InstanceService
// (synthetic SQLite, synthetic keys, fake clock). The route's own checks
// (Content-Type, Content-Length, strict JSON, closed field set) and the
// DPoP nonce challenge run exactly as in production.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"openwises/platform/internal/hubroutes"
	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

type srHTTP struct {
	env *licensing.SelfRecoveryEnv
	rt  *hubroutes.Runtime
}

func newSRHTTP(t *testing.T, broken bool) *srHTTP {
	t.Helper()
	env := licensing.NewSelfRecoveryEnv(t, nil, broken)
	rt := &hubroutes.Runtime{
		Fallback: http.NotFoundHandler(), Enabled: true, Service: env.Service,
		Peer:        func(r *http.Request) (string, error) { return "203.0.113.7", nil },
		OwnerHandle: func(r *http.Request) string { return "" },
	}
	return &srHTTP{env: env, rt: rt}
}

// post sends one token request; body is marshalled as given.
func (h *srHTTP) post(t *testing.T, body map[string]any, proof string) (int, map[string]any, http.Header) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, licensing.TokenPath, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", proof)
	w := httptest.NewRecorder()
	h.rt.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Header()
}

func (h *srHTTP) body(seq int64, receipt string) map[string]any {
	return map[string]any{
		"grant_type": identity.SelfRecoveryGrantType, "client_id": identity.InstanceClientID,
		"instance_id": "instance-A", "sequence": seq, "receipt_id": receipt,
	}
}

func (h *srHTTP) statement(seq int64, receipt string) *string {
	s := identity.SelfRecoveryStatement(h.env.Origin, h.env.SiteID, "instance-A", seq, receipt)
	return &s
}

// recover runs the nonce challenge then the signed request, as the agent
// does, with key (nil: device key).
func (h *srHTTP) recover(t *testing.T, key *ecdsa.PrivateKey) (int, map[string]any) {
	t.Helper()
	seq, receipt := h.env.Watermark(t)
	none := ""
	code, out, hdr := h.post(t, h.body(seq, receipt), h.env.Proof(t, key, h.statement(seq, receipt), &none))
	if code != 400 || out["error"] != "use_dpop_nonce" || hdr.Get("DPoP-Nonce") == "" {
		t.Fatalf("want nonce challenge, got %d %v", code, out)
	}
	nonce := hdr.Get("DPoP-Nonce")
	code, out, _ = h.post(t, h.body(seq, receipt), h.env.Proof(t, key, h.statement(seq, receipt), &nonce))
	return code, out
}

func TestSelfRecoveryHTTPSuccess(t *testing.T) {
	h := newSRHTTP(t, true)
	code, out := h.recover(t, nil)
	if code != 200 {
		t.Fatalf("self-recovery %d %v", code, out)
	}
	access, _ := out["access_token"].(string)
	if out["token_type"] != "DPoP" || out["site"] != h.env.Origin || access == "" || access == h.env.Lost.AccessToken {
		t.Fatalf("grant %v", out)
	}
	if err := h.env.Heartbeat(t, access); err != nil {
		t.Fatalf("recovered access refused: %v", err)
	}
	if err := h.env.Heartbeat(t, h.env.Lost.AccessToken); err == nil {
		t.Fatal("the lost generation's access still authorizes")
	}
}

func TestSelfRecoveryHTTPWrongKeyRefused(t *testing.T) {
	h := newSRHTTP(t, true)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	code, out := h.recover(t, other)
	if code != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("wrong key: %d %v", code, out)
	}
	if h.env.Count(t, "SELECT count(*) FROM synthetic_audit WHERE kind IN ('self_recovered','self_recovery_refused')") != 0 ||
		h.env.Count(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL") != 0 {
		t.Fatal("wrong key had side effects")
	}
}

func TestSelfRecoveryHTTPRevokedFallsBackToOwner(t *testing.T) {
	h := newSRHTTP(t, true)
	h.env.RevokeDevice(t)
	code, out := h.recover(t, nil)
	if code != 401 || out["error"] != "device_revoked" {
		t.Fatalf("revoked device: %d %v", code, out)
	}
}

func TestSelfRecoveryHTTPReplayRefused(t *testing.T) {
	h := newSRHTTP(t, true)
	seq, receipt := h.env.Watermark(t)
	proof := h.env.Proof(t, nil, h.statement(seq, receipt), nil)
	if code, out, _ := h.post(t, h.body(seq, receipt), proof); code != 200 {
		t.Fatalf("first: %d %v", code, out)
	}
	code, out, _ := h.post(t, h.body(seq, receipt), proof)
	if code != 400 || out["error"] != "invalid_dpop_proof" {
		t.Fatalf("replayed proof: %d %v", code, out)
	}
	if n := h.env.Count(t, "SELECT count(*) FROM synthetic_audit WHERE kind='self_recovered'"); n != 1 {
		t.Fatalf("self_recovered rows %d", n)
	}
}

func TestSelfRecoveryHTTPShape(t *testing.T) {
	h := newSRHTTP(t, true)
	seq, receipt := h.env.Watermark(t)
	proof := h.env.Proof(t, nil, h.statement(seq, receipt), nil)
	for name, mutate := range map[string]func(map[string]any){
		"extra field":    func(b map[string]any) { b["refresh_token"] = "x" },
		"missing field":  func(b map[string]any) { delete(b, "receipt_id") },
		"string seq":     func(b map[string]any) { b["sequence"] = strconv.FormatInt(seq, 10) },
		"fraction seq":   func(b map[string]any) { b["sequence"] = 1.5 },
		"numeric client": func(b map[string]any) { b["client_id"] = 7 },
	} {
		b := h.body(seq, receipt)
		mutate(b)
		if code, out, _ := h.post(t, b, proof); code != 400 || out["error"] != "invalid_request" {
			t.Fatalf("%s: %d %v", name, code, out)
		}
	}
	// The shape refusals never reached the proof: it is still unused.
	if code, out, _ := h.post(t, h.body(seq, receipt), proof); code != 200 {
		t.Fatalf("valid after shape refusals: %d %v", code, out)
	}
}

// A healthy (not broken) instance holding the key can also self-recover;
// its current pair is retired (no grace) and only the new one works.
func TestSelfRecoveryHTTPRetiresHealthyChain(t *testing.T) {
	h := newSRHTTP(t, false)
	if err := h.env.Heartbeat(t, h.env.Grant.AccessToken); err != nil {
		t.Fatal(err)
	}
	code, out := h.recover(t, nil)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if err := h.env.Heartbeat(t, h.env.Grant.AccessToken); err == nil {
		t.Fatal("old access survived self-recovery")
	}
	if err := h.env.Heartbeat(t, out["access_token"].(string)); err != nil {
		t.Fatal(err)
	}
}
