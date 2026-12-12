//go:build crossline

// Cross-line assembly test (centre hub + node agent in one process); builds
// only with -tags crossline on a tree where both lines share one copy of the
// shared packages. See docs/agent-handoff.md (main integration).

package licensing_test

// #26 self-recovery assembly: the real Go agent (AgentTransport +
// RotationScheduler) over the real hubroutes /instance/v1 handler and
// the real InstanceService (synthetic SQLite, synthetic keys, shared
// fake clock). The wire only re-targets the URL (q47Wire): headers and
// body are exactly what the agent built.
//
// Starting state = the 2026-11-08 pilot node incident: the agent is stuck in
// a legacy rotating record holding the old pair, whose refresh the
// center already consumed (the response never stored). Before #26 the
// only way out was the owner recovery.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"openwises/platform/internal/agent"
	"openwises/platform/internal/hubroutes"
	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

type srAgent struct {
	env   *licensing.SelfRecoveryEnv
	creds *connectivity.AgentCredentials
	tr    *connectivity.AgentTransport
	wire  *q47Wire
	wm    connectivity.WatermarkFunc
}

// newSRAgent builds the center (incident state) and an agent whose
// credentials hold agentKey (nil: the registered device key).
func newSRAgent(t *testing.T, agentKey func(device *ecdsa.PrivateKey) *ecdsa.PrivateKey, mutate func(*http.Request)) *srAgent {
	t.Helper()
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env := licensing.NewSelfRecoveryEnv(t, device, true)
	rt := &hubroutes.Runtime{
		Fallback: http.NotFoundHandler(), Enabled: true, Service: env.Service,
		Peer:        func(r *http.Request) (string, error) { return "203.0.113.7", nil },
		OwnerHandle: func(r *http.Request) string { return "" },
	}
	srv := httptest.NewServer(rt)
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)
	wire := &q47Wire{target: target, inner: &http.Transport{}, mutate: mutate}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b := env.Binding
	creds, err := connectivity.NewAgentCredentials(filepath.Join(dir, "credentials.json"), env.Origin, env.SiteID, &b,
		func() float64 { return float64(env.Now()) })
	if err != nil {
		t.Fatal(err)
	}
	key := device
	if agentKey != nil {
		key = agentKey(device)
	}
	creds.KeyGen = func() (*ecdsa.PrivateKey, error) { return key, nil }
	if _, err := creds.Initialize(); err != nil {
		t.Fatal(err)
	}
	// The persisted incident record: legacy rotating, old pair kept.
	if err := creds.Locked(func() error {
		rec, err := creds.Read()
		if err != nil {
			return err
		}
		rec.Set("phase", "rotating")
		rec.Set("access", env.Grant.AccessToken)
		rec.Set("refresh", env.Grant.RefreshToken)
		rec.Set("access_expires_at", env.Grant.ExpiresAt)
		rec.Pop("verifier")
		rec.Pop("state")
		return creds.Write(rec)
	}); err != nil {
		t.Fatal(err)
	}
	tr, err := connectivity.NewAgentTransport(creds, connectivity.TransportConfig{Enabled: true, RoundTripper: wire})
	if err != nil {
		t.Fatal(err)
	}
	a := &srAgent{env: env, creds: creds, tr: tr, wire: wire}
	// The journal watermark of an instance whose last receipt was
	// stored: equal to the center's.
	a.wm = func() (connectivity.Watermark, error) {
		seq, receipt := env.Watermark(t)
		return connectivity.Watermark{Sequence: seq, ReceiptID: receipt}, nil
	}
	return a
}

func (a *srAgent) scheduler(adopted *int) *agent.RotationScheduler {
	s := agent.NewRotationScheduler(a.tr, nil, func(context.Context) { *adopted++ })
	s.SetSelfRecovery(func(ctx context.Context) (connectivity.SelfRecoveryOutcome, error) {
		return a.tr.SelfRecover(ctx, connectivity.SelfRecoveryOn, a.wm)
	})
	return s
}

func (a *srAgent) phase(t *testing.T) string {
	t.Helper()
	rec, err := a.creds.Read()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := rec.Str("phase")
	return p
}

func (a *srAgent) revoked(t *testing.T) int64 {
	return a.env.Count(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL")
}

// Success: one scheduler step self-recovers (nonce challenge + signed
// request), the record is ready, the immediate heartbeat is accepted.
func TestSelfRecoveryAgentAssemblySuccess(t *testing.T) {
	a := newSRAgent(t, nil, nil)
	adopted := 0
	s := a.scheduler(&adopted)
	out, err := s.Step(context.Background())
	if err != nil || out.State != connectivity.RotationReady || out.Code != "self_recovered" || adopted != 1 {
		t.Fatalf("step %+v %v adopted %d (wire %v)", out, err, adopted, a.wire.log())
	}
	if a.wire.count(licensing.TokenPath+" 400") != 1 || a.wire.count(licensing.TokenPath+" 200") != 1 {
		t.Fatalf("want nonce challenge then grant, wire %v", a.wire.log())
	}
	if a.phase(t) != "ready" || a.revoked(t) != 0 {
		t.Fatalf("phase %s revoked %d", a.phase(t), a.revoked(t))
	}
	if a.env.Count(t, "SELECT count(*) FROM synthetic_audit WHERE kind='self_recovered'") != 1 {
		t.Fatal("audit row missing")
	}
	a.env.Set(a.env.Now() + 1)
	headers, err := a.tr.Headers("POST", a.env.Origin+licensing.HeartbeatPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.tr.Send(context.Background(), licensing.HeartbeatPayload{SchemaVersion: 1, InstanceID: "instance-A",
		ChallengeID: "synthetic_heartbeat_challenge_002", LastSequence: 2}, headers); err != nil {
		t.Fatalf("heartbeat after self-recovery: %v (wire %v)", err, a.wire.log())
	}
	if out, _ := s.Step(context.Background()); out.State != connectivity.RotationNotRotating {
		t.Fatalf("after recovery %+v", out)
	}
}

// Device revoked: refused, self-recovery halts for this key, the record
// stays rotating with its key (nothing deleted), and the owner path
// (prepare recovery + enroll) still works against the center.
func TestSelfRecoveryAgentAssemblyRevokedFallsBackToOwner(t *testing.T) {
	a := newSRAgent(t, nil, nil)
	a.env.RevokeDevice(t)
	adopted := 0
	s := a.scheduler(&adopted)
	out, err := s.Step(context.Background())
	if err != nil || out.State != connectivity.RotationLegacy || adopted != 0 {
		t.Fatalf("step %+v %v", out, err)
	}
	if got := s.SelfRecoveryOutcomes(); len(got) != 1 || got[0] != connectivity.SelfRecoveryOwnerRequired {
		t.Fatalf("self-recovery outcomes %v", got)
	}
	if a.wire.count(licensing.TokenPath+" 401") != 1 || a.phase(t) != "rotating" {
		t.Fatalf("wire %v phase %s", a.wire.log(), a.phase(t))
	}
	a.env.Set(a.env.Now() + 7200)
	if _, err := s.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(a.wire.log()); n != 2 {
		t.Fatalf("halted agent kept posting: %v", a.wire.log())
	}
	// Owner path: unchanged and available.
	if err := a.creds.PrepareRecovery(); err != nil {
		t.Fatal(err)
	}
	pending, err := a.tr.Begin(context.Background())
	rec, _ := a.creds.Read()
	if recov, _ := rec.Bool("recovery"); err != nil || pending.RequestID == "" || !recov {
		t.Fatalf("owner recovery begin %+v %v (wire %v)", pending, err, a.wire.log())
	}
}

// Wrong key: the agent's credentials carry a key the center never
// registered. Refused as invalid_grant; the registered device is not
// revoked and nothing is minted.
func TestSelfRecoveryAgentAssemblyWrongKeyRefused(t *testing.T) {
	a := newSRAgent(t, func(*ecdsa.PrivateKey) *ecdsa.PrivateKey {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return k
	}, nil)
	out, err := a.tr.SelfRecover(context.Background(), connectivity.SelfRecoveryOn, a.wm)
	if err != nil || out.State != connectivity.SelfRecoveryOwnerRequired || out.Code != "invalid_grant" {
		t.Fatalf("outcome %+v %v", out, err)
	}
	if a.revoked(t) != 0 || a.env.Count(t, "SELECT count(*) FROM synthetic_audit WHERE kind IN ('self_recovered','self_recovery_refused')") != 0 {
		t.Fatal("wrong key had center side effects")
	}
}

// Stale state copy: the watermark the agent signs is older than the
// center's (a restored backup). Refused; owner path.
func TestSelfRecoveryAgentAssemblyStaleCopyRefused(t *testing.T) {
	a := newSRAgent(t, nil, nil)
	a.wm = func() (connectivity.Watermark, error) {
		return connectivity.Watermark{Sequence: 1, ReceiptID: "receipt_00000000000000000000000000000001"}, nil
	}
	out, err := a.tr.SelfRecover(context.Background(), connectivity.SelfRecoveryOn, a.wm)
	if err != nil || out.State != connectivity.SelfRecoveryOwnerRequired || out.Code != "recovery_state_mismatch" {
		t.Fatalf("outcome %+v %v", out, err)
	}
	if a.revoked(t) != 0 || a.phase(t) != "rotating" {
		t.Fatal("stale copy must not revoke or change the record")
	}
}

// Replay: (1) the agent's exact signed self-recovery request re-sent is
// refused (reserved proof); (2) after recovery, replaying the old
// chain's refresh is a family replay that revokes the device, and a
// later self-recovery is then refused.
func TestSelfRecoveryAgentAssemblyReplayRefused(t *testing.T) {
	var captured *http.Request
	var body []byte
	capture := func(r *http.Request) {
		if r.URL.Path == licensing.TokenPath && r.Header.Get("DPoP") != "" {
			raw, _ := ioReadAll(r)
			captured, body = r.Clone(context.Background()), raw
		}
	}
	a := newSRAgent(t, nil, capture)
	out, err := a.tr.SelfRecover(context.Background(), connectivity.SelfRecoveryOn, a.wm)
	if err != nil || out.State != connectivity.SelfRecoveryRecovered {
		t.Fatalf("outcome %+v %v", out, err)
	}
	status, code := replay(t, a.wire.target, captured, body)
	if status != 400 || code != "invalid_dpop_proof" {
		t.Fatalf("replayed self-recovery request: %d %s", status, code)
	}
	if a.env.Count(t, "SELECT count(*) FROM synthetic_audit WHERE kind='self_recovered'") != 1 {
		t.Fatal("replay minted")
	}
	// Old chain replay: the lost generation's refresh, retired by the
	// self-recovery, presented through the legacy refresh.
	a.env.Set(a.env.Now() + 1)
	status, code = postToken(t, a.wire.target, map[string]any{
		"grant_type": "refresh_token", "refresh_token": a.env.Lost.RefreshToken, "client_id": legacybrand.Word + "-instance-agent",
	}, a.env.Proof(t, nil, nil, nil))
	if status != 400 || code != "invalid_grant" || a.revoked(t) != 1 {
		t.Fatalf("old refresh replay: %d %s revoked %d", status, code, a.revoked(t))
	}
	// The agent itself is now stuck again (revoked) and is refused.
	if err := a.creds.Locked(func() error {
		rec, err := a.creds.Read()
		if err != nil {
			return err
		}
		rec.Set("phase", "rotating")
		return a.creds.Write(rec)
	}); err != nil {
		t.Fatal(err)
	}
	a.env.Set(a.env.Now() + 3600)
	out, err = a.tr.SelfRecover(context.Background(), connectivity.SelfRecoveryOn, a.wm)
	if err != nil || out.State != connectivity.SelfRecoveryOwnerRequired || out.Code != "device_revoked" {
		t.Fatalf("after family revocation %+v %v", out, err)
	}
}

// ioReadAll reads a request body and puts it back for the real send.
func ioReadAll(r *http.Request) ([]byte, error) {
	raw, err := io.ReadAll(r.Body)
	r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(raw))
	return raw, err
}

// replay re-sends a captured request (same headers, same body).
func replay(t *testing.T, target *url.URL, captured *http.Request, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target.String()+captured.URL.Path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"Content-Type", "DPoP", "Accept", "Accept-Encoding"} {
		req.Header.Set(h, captured.Header.Get(h))
	}
	return doJSON(t, req)
}

// postToken sends one token-endpoint request with the given proof.
func postToken(t *testing.T, target *url.URL, body map[string]any, proof string) (int, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, target.String()+licensing.TokenPath, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", proof)
	return doJSON(t, req)
}

func doJSON(t *testing.T, req *http.Request) (int, string) {
	t.Helper()
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	code, _ := out["error"].(string)
	return resp.StatusCode, code
}
