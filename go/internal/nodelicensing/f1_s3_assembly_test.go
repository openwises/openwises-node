//go:build crossline

// Cross-line assembly test (centre hub + node agent in one process); builds
// only with -tags crossline on a tree where both lines share one copy of the
// shared packages. See docs/agent-handoff.md (main integration).

package licensing_test

// #26 F1 S3 assembly: the real agent transport + RotationScheduler over
// the real hubroutes handler and the real S2 InstanceService (synthetic
// SQLite, synthetic keys, shared fake clock). Wire MIME note: until
// 2026-11-09 the agent sent no Content-Type, the real entry answered 415
// and this bridge papered over it (the Q47 production cutover then
// failed exactly there). The agent now sends application/json itself;
// the bridge no longer adds it and fails the request if it is missing.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"openwises/platform/internal/agent"
	"openwises/platform/internal/hubroutes"
	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

type s3eofBody struct{}

func (s3eofBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (s3eofBody) Close() error             { return nil }

// s3Bridge forwards to the httptest center, requires Content-Type, counts
// TokenPath POSTs, and can drop the body of chosen 200 token responses
// after the center committed (lost response).
type s3Bridge struct {
	target   *url.URL
	inner    http.RoundTripper
	mu       sync.Mutex
	tokens   int
	lose     map[int]bool // by count of 200 token responses
	ok200    int
	lostBody []map[string]any
}

func (b *s3Bridge) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.URL.Scheme, r2.URL.Host = b.target.Scheme, b.target.Host
	r2.Host = b.target.Host
	if r.Header.Get("Content-Type") != "application/json" {
		return nil, errors.New("agent sent no Content-Type: application/json")
	}
	isToken := r.URL.Path == licensing.TokenPath
	if isToken {
		b.mu.Lock()
		b.tokens++
		b.mu.Unlock()
	}
	resp, err := b.inner.RoundTrip(r2)
	if err != nil || !isToken || resp.StatusCode != 200 {
		return resp, err
	}
	b.mu.Lock()
	b.ok200++
	lose := b.lose[b.ok200]
	b.mu.Unlock()
	if !lose {
		return resp, nil
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	b.mu.Lock()
	b.lostBody = append(b.lostBody, m)
	b.mu.Unlock()
	resp.Body = s3eofBody{}
	return resp, nil
}

func (b *s3Bridge) tokenPosts() int { b.mu.Lock(); defer b.mu.Unlock(); return b.tokens }

type s3Agent struct {
	env   *licensing.F1S3Env
	creds *connectivity.AgentCredentials
	tr    *connectivity.AgentTransport
	br    *s3Bridge
	path  string
	done  *sync.WaitGroup
}

func newS3Agent(t *testing.T, lose map[int]bool) *s3Agent {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env := licensing.NewF1S3Env(t, key)
	rt := &hubroutes.Runtime{
		Fallback: http.NotFoundHandler(), Enabled: true, Service: env.Service,
		Peer:        func(r *http.Request) (string, error) { return "203.0.113.7", nil },
		OwnerHandle: func(r *http.Request) string { return "" },
	}
	var wg sync.WaitGroup
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wg.Add(1)
		defer wg.Done()
		rt.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)
	br := &s3Bridge{target: target, inner: &http.Transport{}, lose: lose}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "credentials.json")
	a := &s3Agent{env: env, br: br, path: path, done: &wg}
	a.creds = a.openCreds(t, key)
	if _, err := a.creds.Initialize(); err != nil {
		t.Fatal(err)
	}
	g := env.Grant
	grant := connectivity.NewRecord()
	grant.Set("site", g.Site)
	grant.Set("site_id", g.SiteID)
	grant.Set("subject", g.Subject)
	grant.Set("token_type", g.TokenType)
	grant.Set("access_token", g.AccessToken)
	grant.Set("refresh_token", g.RefreshToken)
	grant.Set("expires_at", g.ExpiresAt)
	scope := make([]any, len(g.Scope))
	for i, s := range g.Scope {
		scope[i] = s
	}
	grant.Set("scope", scope)
	if err := a.creds.Locked(func() error {
		rec, err := a.creds.Read()
		if err != nil {
			return err
		}
		return a.creds.Tokens(rec, grant)
	}); err != nil {
		t.Fatal(err)
	}
	a.tr = a.transport(t, a.creds)
	return a
}

func (a *s3Agent) openCreds(t *testing.T, key *ecdsa.PrivateKey) *connectivity.AgentCredentials {
	t.Helper()
	b := a.env.Binding
	c, err := connectivity.NewAgentCredentials(a.path, a.env.Origin, a.env.SiteID, &b,
		func() float64 { return float64(a.env.Now()) })
	if err != nil {
		t.Fatal(err)
	}
	if key != nil {
		c.KeyGen = func() (*ecdsa.PrivateKey, error) { return key, nil }
	}
	return c
}

func (a *s3Agent) transport(t *testing.T, c *connectivity.AgentCredentials) *connectivity.AgentTransport {
	t.Helper()
	tr, err := connectivity.NewAgentTransport(c, connectivity.TransportConfig{Enabled: true, RoundTripper: a.br,
		RotationReconcile: true})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// heartbeat is a real authenticated heartbeat with the current access.
func (a *s3Agent) heartbeat(ctx context.Context, tr *connectivity.AgentTransport) error {
	headers, err := tr.Headers("POST", a.env.Origin+licensing.HeartbeatPath)
	if err != nil {
		return err
	}
	_, err = tr.Send(ctx, licensing.HeartbeatPayload{SchemaVersion: 1, InstanceID: "instance-A",
		ChallengeID: "synthetic_heartbeat_challenge_001", LastSequence: 0}, headers)
	return err
}

func (a *s3Agent) startRotation(t *testing.T) error {
	t.Helper()
	a.env.Set(a.env.Now() + 290) // access expires within 15s
	return a.heartbeat(context.Background(), a.tr)
}

func (a *s3Agent) record(t *testing.T) (*connectivity.Record, *connectivity.Rotation) {
	t.Helper()
	rec, err := a.creds.Read()
	if err != nil {
		t.Fatal(err)
	}
	rot, _, err := connectivity.RotationOf(rec)
	if err != nil {
		t.Fatal(err)
	}
	return rec, rot
}

func (a *s3Agent) revokedDevices(t *testing.T) int64 {
	return a.env.Count(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL")
}

func (a *s3Agent) op(t *testing.T) (string, int64, int64) {
	t.Helper()
	issued := a.env.Count(t, "SELECT count(*) FROM instance_rotation_ops WHERE state='ISSUED'")
	confirmed := a.env.Count(t, "SELECT count(*) FROM instance_rotation_ops WHERE state='CONFIRMED'")
	mint := a.env.Count(t, "SELECT coalesce(max(mint_count),0) FROM instance_rotation_ops")
	gen := a.env.Count(t, "SELECT coalesce(max(confirmed_generation),0) FROM instance_rotation_ops")
	switch {
	case confirmed == 1:
		return "CONFIRMED", mint, gen
	case issued == 1:
		return "ISSUED", mint, gen
	}
	return "NONE", mint, gen
}

// S-a: lost response after COMMIT -> scheduled reconcile with the same
// rotation_id -> sibling g2 200 -> adoption -> immediate heartbeat
// confirms g2 and deletes g1; no device revocation.
func TestF1S3AssemblyLostResponseReconcile(t *testing.T) {
	a := newS3Agent(t, map[int]bool{1: true})
	ctx := context.Background()
	t0 := a.env.Now() + 290
	if err := a.startRotation(t); err == nil {
		t.Fatal("lost response must be ambiguous")
	}
	_, rot := a.record(t)
	if rot == nil || rot.MintAttempts != 1 || rot.WirePosts != int64(a.br.tokenPosts()) || rot.StartedAt != t0 {
		t.Fatalf("rot after lost response %+v (posts %d)", rot, a.br.tokenPosts())
	}
	if st, mint, _ := a.op(t); st != "ISSUED" || mint != 1 || a.revokedDevices(t) != 0 {
		t.Fatalf("center after lost: %s mint %d revoked %d", st, mint, a.revokedDevices(t))
	}
	g1 := a.br.lostBody[0]
	var hbErr error
	hbCount := 0
	s := agent.NewRotationScheduler(a.tr, nil, func(ctx context.Context) {
		hbCount++
		hbErr = a.heartbeat(ctx, a.tr)
	})
	out, err := s.Step(ctx)
	if err != nil || out.State != connectivity.RotationNotDue || out.NextAt != t0+20 {
		t.Fatalf("t0 step %+v %v", out, err)
	}
	if d := s.Delay(out); d != 20 {
		t.Fatalf("delay %v", d)
	}
	a.env.Set(t0 + 20)
	out, err = s.Step(ctx)
	if err != nil || out.State != connectivity.RotationReady || hbCount != 1 || hbErr != nil {
		t.Fatalf("reconcile %+v %v hb %d %v", out, err, hbCount, hbErr)
	}
	rec, rot := a.record(t)
	if p, _ := rec.Str("phase"); p != "ready" || rot != nil {
		t.Fatalf("agent after adoption %s %+v", p, rot)
	}
	st, mint, gen := a.op(t)
	if st != "CONFIRMED" || mint != 2 || gen != 2 || a.revokedDevices(t) != 0 {
		t.Fatalf("center: %s mint %d gen %d revoked %d", st, mint, gen, a.revokedDevices(t))
	}
	g1Rows := a.env.Count(t, "SELECT count(*) FROM instance_identity_tokens WHERE digest IN (?,?)",
		a.env.Digest(t, g1["access_token"].(string)), a.env.Digest(t, g1["refresh_token"].(string)))
	if g1Rows != 0 {
		t.Fatalf("lost g1 rows still present: %d", g1Rows)
	}
	a.env.Set(t0 + 30)
	if err := a.heartbeat(ctx, a.tr); err != nil {
		t.Fatalf("heartbeat on confirmed g2: %v", err)
	}
}

// S-b: late A/B. A is reserved, paused at the writer barrier, the agent
// times out; B at +20 issues G1, adoption + heartbeat confirm G1; A is
// released at t_w=+30 -> preissue_ignored, non-revoking; G1 still
// authorizes.
func TestF1S3AssemblyLateAB(t *testing.T) {
	a := newS3Agent(t, nil)
	ctx := context.Background()
	t0 := a.env.Now() + 290
	arrived := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	// Runs before srv.Close (LIFO): a failing assertion must never leave
	// request A parked in the barrier and hang the server shutdown.
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	var calls int
	var mu sync.Mutex
	licensing.SetF1RotationBarrier(t, func(string) {
		mu.Lock()
		calls++
		first := calls == 1
		mu.Unlock()
		if first {
			close(arrived)
			<-release
		}
	})
	attempt := 0
	a.tr.RotationContext = func(p context.Context, sec int64) (context.Context, context.CancelFunc) {
		attempt++
		ctx, cancel := context.WithCancel(p)
		if attempt == 1 {
			go func() { <-arrived; cancel() }()
		}
		return ctx, cancel
	}
	if err := a.startRotation(t); err == nil {
		t.Fatal("A must time out")
	}
	if st, _, _ := a.op(t); st != "NONE" {
		t.Fatalf("op exists before B: %s", st)
	}
	hb := 0
	s := agent.NewRotationScheduler(a.tr, nil, func(ctx context.Context) {
		hb++
		if err := a.heartbeat(ctx, a.tr); err != nil {
			t.Errorf("confirming heartbeat: %v", err)
		}
	})
	a.env.Set(t0 + 20)
	out, err := s.Step(ctx)
	if err != nil || out.State != connectivity.RotationReady || hb != 1 {
		t.Fatalf("B %+v %v hb %d", out, err, hb)
	}
	if st, mint, gen := a.op(t); st != "CONFIRMED" || mint != 1 || gen != 1 {
		t.Fatalf("after B: %s %d %d", st, mint, gen)
	}
	a.env.Set(t0 + 30)
	releaseOnce.Do(func() { close(release) })
	a.done.Wait()
	if st, mint, gen := a.op(t); st != "CONFIRMED" || mint != 1 || gen != 1 || a.revokedDevices(t) != 0 {
		t.Fatalf("after late A: %s %d %d revoked %d", st, mint, gen, a.revokedDevices(t))
	}
	if err := a.heartbeat(ctx, a.tr); err != nil {
		t.Fatalf("G1 after late A: %v", err)
	}
}

// S-c: restart at t89 -> no new request, fails into recover.
func TestF1S3AssemblyRestartAt89(t *testing.T) {
	a := newS3Agent(t, map[int]bool{1: true})
	t0 := a.env.Now() + 290
	_ = a.startRotation(t)
	posts := a.br.tokenPosts()
	a.env.Set(t0 + 89)
	c2 := a.openCreds(t, nil)
	tr2 := a.transport(t, c2)
	out, err := agent.NewRotationScheduler(tr2, nil, nil).Step(context.Background())
	if err != nil || out.State != connectivity.RotationFailed || out.Code != connectivity.RotationFailWindowClosed {
		t.Fatalf("t89 %+v %v", out, err)
	}
	if a.br.tokenPosts() != posts {
		t.Fatalf("t89 restart POSTed %d", a.br.tokenPosts()-posts)
	}
	st, err := agent.ComputeLocalStatus(c2, filepath.Dir(a.path))
	if err != nil || st.LockReason == nil || *st.LockReason != "token_rotation_failed" || *st.NextAction != "run_recover" {
		t.Fatalf("status %+v %v", st, err)
	}
	if s, mint, _ := a.op(t); s != "ISSUED" || mint != 1 || a.revokedDevices(t) != 0 {
		t.Fatalf("center %s %d", s, mint)
	}
}

// S-d: the device is revoked between attempts -> definite refusal ->
// failed, never ready, key unchanged.
func TestF1S3AssemblyRevokedFails(t *testing.T) {
	a := newS3Agent(t, map[int]bool{1: true})
	t0 := a.env.Now() + 290
	_ = a.startRotation(t)
	keyBefore, _ := func() (string, bool) { r, _ := a.record(t); return r.Str("private_key") }()
	a.env.Exec(t, "UPDATE instance_identity_devices SET revoked_at=?", t0)
	a.env.Set(t0 + 20)
	out, err := agent.NewRotationScheduler(a.tr, nil, nil).Step(context.Background())
	if err != nil || out.State != connectivity.RotationFailed {
		t.Fatalf("revoked %+v %v", out, err)
	}
	var se *connectivity.StatusError
	if !errors.As(out.Err, &se) {
		t.Fatalf("err %v", out.Err)
	}
	rec, rot := a.record(t)
	key, _ := rec.Str("private_key")
	if p, _ := rec.Str("phase"); p != "rotating" || rot == nil || rot.Failed == "" || key != keyBefore {
		t.Fatalf("after revoke %s %+v", p, rot)
	}
}
