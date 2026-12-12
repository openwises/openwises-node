//go:build crossline

// Cross-line assembly test (centre hub + node agent in one process); builds
// only with -tags crossline on a tree where both lines share one copy of the
// shared packages. See docs/agent-handoff.md (main integration).

package licensing_test

// Q47 cutover regression (2026-11-09): the real Go agent transport over
// the real hubroutes /instance/v1 handler and the real InstanceService
// (synthetic SQLite, shared fake clock). Unlike the F1 S3 bridge, the
// RoundTripper here only re-targets the URL to the httptest server: the
// headers and body are exactly what the agent built, so the center's
// route checks (Content-Type, Content-Length, strict JSON, closed field
// sets) and its DPoP verifier see the production request.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"testing"

	"openwises/platform/internal/agent"
	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

// q47Wire forwards the agent's request unchanged (URL re-targeted only),
// optionally applying mutate first, and records path/status pairs.
type q47Wire struct {
	target *url.URL
	inner  http.RoundTripper
	mutate func(*http.Request)
	mu     sync.Mutex
	seen   []string
}

func (w *q47Wire) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.URL.Scheme, r2.URL.Host = w.target.Scheme, w.target.Host
	r2.Host = w.target.Host
	if w.mutate != nil {
		w.mutate(r2)
	}
	resp, err := w.inner.RoundTrip(r2)
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil {
		w.seen = append(w.seen, r.URL.Path+" error")
	} else {
		w.seen = append(w.seen, r.URL.Path+" "+resp.Status[:3])
	}
	return resp, err
}

func (w *q47Wire) log() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.seen...)
}

func (w *q47Wire) count(entry string) int {
	n := 0
	for _, s := range w.log() {
		if s == entry {
			n++
		}
	}
	return n
}

func q47Setup(t *testing.T, cfg connectivity.TransportConfig, mutate func(*http.Request)) (*s3Agent, *connectivity.AgentTransport, *q47Wire) {
	t.Helper()
	a := newS3Agent(t, nil)
	w := &q47Wire{target: a.br.target, inner: &http.Transport{}, mutate: mutate}
	cfg.Enabled = true
	cfg.RoundTripper = w
	tr, err := connectivity.NewAgentTransport(a.creds, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a, tr, w
}

// The default (pilot node config: no rotation_reconcile) Go agent is accepted
// by the real center: nonce challenge, heartbeat receipt, then a legacy
// 3-field refresh at expiry and the confirming heartbeat.
func TestQ47AssemblyDefaultHeartbeatAndLegacyRotation(t *testing.T) {
	a, tr, w := q47Setup(t, connectivity.TransportConfig{}, nil)
	ctx := context.Background()
	if err := a.heartbeat(ctx, tr); err != nil {
		t.Fatalf("first heartbeat refused by the center: %v (wire %v)", err, w.log())
	}
	if w.count(licensing.HeartbeatPath+" 401") != 1 || w.count(licensing.HeartbeatPath+" 200") != 1 {
		t.Fatalf("want nonce challenge then receipt, wire %v", w.log())
	}
	before, _ := a.creds.Read()
	oldAccess, _ := before.Str("access")
	a.env.Set(a.env.Now() + 290) // within 15 s of expiry
	if err := a.heartbeat(ctx, tr); err != nil {
		t.Fatalf("legacy rotation + heartbeat refused: %v (wire %v)", err, w.log())
	}
	if w.count(licensing.TokenPath+" 200") != 1 || w.count(licensing.HeartbeatPath+" 200") != 2 {
		t.Fatalf("wire %v", w.log())
	}
	rec, rot := a.record(t)
	newAccess, _ := rec.Str("access")
	if p, _ := rec.Str("phase"); p != "ready" || rot != nil || newAccess == oldAccess {
		t.Fatalf("after legacy rotation: phase %s rot %+v rotated %v", p, rot, newAccess != oldAccess)
	}
	if st, _, _ := a.op(t); st != "NONE" {
		t.Fatalf("legacy refresh must not create a rotation op, got %s", st)
	}
}

// Reproduction of the 2026-11-08 production failure: the c80e420 wire
// (no Content-Type) with the rot-record rotation that build always used.
// The heartbeat gets 415 json_required; at expiry every mint attempt gets
// 415 too, is classed ambiguous, and the budget ends at mint_attempts=3,
// wire_posts=3, failed window_closed: the state left on the pilot node. The center
// never saw a token request (no rotation op, no revocation), which is why
// the owner recovery was safe.
func TestQ47AssemblyMissingContentTypeReproducesCutover(t *testing.T) {
	strip := func(r *http.Request) { r.Header.Del("Content-Type") }
	a, tr, w := q47Setup(t, connectivity.TransportConfig{RotationReconcile: true}, strip)
	ctx := context.Background()
	var se *connectivity.StatusError
	if err := a.heartbeat(ctx, tr); !errors.As(err, &se) || se.Status != 415 || se.Code != "json_required" {
		t.Fatalf("pre-fix heartbeat: %v", err)
	}
	t0 := a.env.Now() + 290
	if err := a.startRotationWith(tr); err == nil {
		t.Fatal("pre-fix rotation succeeded")
	}
	s := agent.NewRotationScheduler(tr, nil, nil)
	for _, at := range []int64{20, 45} {
		a.env.Set(t0 + at)
		if _, err := s.Step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// Exactly the agent-dir-after-go record: budget spent, next_at =
	// deadline, not yet marked failed (the unit was rolled back here).
	if _, rot := a.record(t); rot == nil || rot.MintAttempts != 3 || rot.WirePosts != 3 ||
		rot.NextAt != rot.Deadline || rot.Failed != "" {
		t.Fatalf("want the Hanoi evidence state, got %+v", rot)
	}
	a.env.Set(t0 + 90)
	if _, err := s.Step(ctx); err != nil {
		t.Fatal(err)
	}
	rec, rot := a.record(t)
	if p, _ := rec.Str("phase"); p != "rotating" || rot == nil || rot.MintAttempts != 3 || rot.WirePosts != 3 ||
		rot.Failed != connectivity.RotationFailWindowClosed {
		t.Fatalf("want the Hanoi end state, got phase %s rot %+v", p, rot)
	}
	if w.count(licensing.TokenPath+" 415") != 3 {
		t.Fatalf("wire %v", w.log())
	}
	if st, mint, _ := a.op(t); st != "NONE" || mint != 0 || a.revokedDevices(t) != 0 {
		t.Fatalf("center state %s mint %d revoked %d", st, mint, a.revokedDevices(t))
	}
}

// --no-rotate: heartbeats flow while the access is valid; a due rotation
// fails before any write or request, and the scheduler does nothing.
func TestQ47AssemblyNoRotate(t *testing.T) {
	a, tr, w := q47Setup(t, connectivity.TransportConfig{DisableRotation: true}, nil)
	ctx := context.Background()
	if err := a.heartbeat(ctx, tr); err != nil {
		t.Fatalf("heartbeat: %v (wire %v)", err, w.log())
	}
	a.env.Set(a.env.Now() + 290)
	before, err := legacybrand.ReadFixture(a.path)
	if err != nil {
		t.Fatal(err)
	}
	n := len(w.log())
	if err := a.heartbeat(ctx, tr); !errors.Is(err, connectivity.ErrRotationDisabled) {
		t.Fatalf("want ErrRotationDisabled, got %v", err)
	}
	out, err := tr.ReconcileRotation(ctx)
	if err != nil || out.State != connectivity.RotationDisabled {
		t.Fatalf("reconcile %+v %v", out, err)
	}
	after, _ := legacybrand.ReadFixture(a.path)
	if string(before) != string(after) || len(w.log()) != n {
		t.Fatalf("no-rotate touched state (%v) or sent %v", string(before) != string(after), w.log()[n:])
	}
}

func (a *s3Agent) startRotationWith(tr *connectivity.AgentTransport) error {
	a.env.Set(a.env.Now() + 290)
	return a.heartbeat(context.Background(), tr)
}
