//go:build crossline

package licensing_test

// Crash-safe rotation: crash-injection assembly tests. The real Go agent
// (AgentTransport + RotationScheduler with the rotation resolve hook and
// NO self-recovery) over the real hubroutes /instance/v1 handler and the
// real InstanceService (synthetic SQLite, synthetic keys, shared fake
// clock).
//
// A "crash" is a panic injected at one step of the rotation: everything
// after that point never runs, the credential lock is released by the
// closing descriptor, and the disk holds exactly what was durably written
// before it. The "restart" is a fresh credentials/transport/scheduler over
// the same state directory. Every crash point must recover on restart
// with no owner action (no enroll request, no revocation), and the
// connector token must follow automatically.
//
// Starting state = the 2026-11-09 Gia Lam freeze: a ready node whose
// access token is due for rotation when it freezes.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"openwises/platform/internal/agent"
	"openwises/platform/internal/hubroutes"
	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

type crashSignal struct{ point string }

// crashWire forwards to the in-process center and panics at the armed
// point of the first token request whose body has the armed grant.
type crashWire struct {
	target *url.URL
	inner  http.RoundTripper
	mu     sync.Mutex
	seen   []string
	// grant arms the crash on token requests with this grant_type.
	grant string
	// point: "before_send", "after_send" (the center answered without
	// committing: the nonce challenge), "after_commit" (200 received,
	// never returned to the agent), "before_persist" (200 returned; the
	// next credential write panics), "before_heartbeat" (after the
	// rotation persisted, at the confirming heartbeat).
	point   string
	armRand func()
	fired   bool
}

func (w *crashWire) log(entry string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seen = append(w.seen, entry)
}

func (w *crashWire) entries() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.seen...)
}

func (w *crashWire) count(prefix string) int {
	n := 0
	for _, s := range w.entries() {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

func (w *crashWire) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		r.Body.Close()
	}
	isToken := r.URL.Path == licensing.TokenPath
	var armed bool
	if w.point == "before_heartbeat" {
		armed = !w.fired && r.URL.Path == licensing.HeartbeatPath
	} else {
		armed = !w.fired && w.point != "" && isToken && w.grant != "" &&
			bytes.Contains(body, []byte(`"grant_type":"`+w.grant+`"`))
	}
	if armed && w.point == "before_send" {
		w.fired = true
		w.log(r.URL.Path + " crash")
		panic(crashSignal{w.point})
	}
	if armed && w.point == "before_heartbeat" {
		w.fired = true
		w.log(r.URL.Path + " crash")
		panic(crashSignal{w.point})
	}
	r2 := r.Clone(r.Context())
	r2.Body = io.NopCloser(bytes.NewReader(body))
	r2.ContentLength = int64(len(body))
	r2.URL.Scheme, r2.URL.Host = w.target.Scheme, w.target.Host
	r2.Host = w.target.Host
	resp, err := w.inner.RoundTrip(r2)
	if err != nil {
		w.log(r.URL.Path + " error")
		return nil, err
	}
	w.log(r.URL.Path + " " + resp.Status[:3])
	if armed {
		switch {
		case w.point == "after_send" && resp.StatusCode == 400:
			resp.Body.Close()
			w.fired = true
			panic(crashSignal{w.point})
		case w.point == "after_commit" && resp.StatusCode == 200:
			resp.Body.Close()
			w.fired = true
			panic(crashSignal{w.point})
		case w.point == "before_persist" && resp.StatusCode == 200:
			w.fired = true
			w.armRand()
		}
	}
	return resp, nil
}

// crashNode is one node (state dir + center) across restarts.
type crashNode struct {
	env    *licensing.SelfRecoveryEnv
	srv    *httptest.Server
	target *url.URL
	dir    string
	key    *ecdsa.PrivateKey
	cfg    connectivity.TransportConfig
	hbSeq  int

	// per process
	creds *connectivity.AgentCredentials
	tr    *connectivity.AgentTransport
	wire  *crashWire
	sched *agent.RotationScheduler
}

func newCrashNode(t *testing.T, cfg connectivity.TransportConfig) *crashNode {
	t.Helper()
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env := licensing.NewSelfRecoveryEnv(t, device, false)
	rt := &hubroutes.Runtime{
		Fallback: http.NotFoundHandler(), Enabled: true, Service: env.Service,
		Peer:        func(r *http.Request) (string, error) { return "203.0.113.7", nil },
		OwnerHandle: func(r *http.Request) string { return "" },
	}
	srv := httptest.NewServer(rt)
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	n := &crashNode{env: env, srv: srv, target: target, dir: dir, key: device, cfg: cfg}
	n.start(t)
	// The connected node: ready with the pair the center issued.
	if _, err := n.creds.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := n.creds.Locked(func() error {
		rec, err := n.creds.Read()
		if err != nil {
			return err
		}
		rec.Set("phase", "ready")
		rec.Set("access", env.Grant.AccessToken)
		rec.Set("refresh", env.Grant.RefreshToken)
		rec.Set("access_expires_at", env.Grant.ExpiresAt)
		rec.Pop("verifier")
		rec.Pop("state")
		return n.creds.Write(rec)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// start is a (re)start of the agent process over the same state dir.
func (n *crashNode) start(t *testing.T) {
	t.Helper()
	b := n.env.Binding
	creds, err := connectivity.NewAgentCredentials(filepath.Join(n.dir, "credentials.json"), n.env.Origin, n.env.SiteID, &b,
		func() float64 { return float64(n.env.Now()) })
	if err != nil {
		t.Fatal(err)
	}
	key := n.key
	creds.KeyGen = func() (*ecdsa.PrivateKey, error) { return key, nil }
	n.wire = &crashWire{target: n.target, inner: &http.Transport{}}
	random := creds.Random
	armed := false
	creds.Random = func(k int) ([]byte, error) {
		if armed {
			armed = false
			panic(crashSignal{"before_persist"})
		}
		return random(k)
	}
	n.wire.armRand = func() { armed = true }
	cfg := n.cfg
	cfg.Enabled = true
	cfg.RoundTripper = n.wire
	tr, err := connectivity.NewAgentTransport(creds, cfg)
	if err != nil {
		t.Fatal(err)
	}
	n.creds, n.tr = creds, tr
	n.sched = agent.NewRotationScheduler(tr, nil, nil)
	n.sched.SetRotationResolve(tr.ResolveRotation)
}

// crashDuring runs fn and reports the crash point it died at ("" when it
// completed).
func crashDuring(t *testing.T, fn func() error) (point string, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			c, ok := r.(crashSignal)
			if !ok {
				panic(r)
			}
			point = c.point
		}
	}()
	return "", fn()
}

// heartbeat is one agent heartbeat through Send (it rotates first when
// the access token is within 15 s of expiry).
func (n *crashNode) heartbeat(t *testing.T) error {
	t.Helper()
	headers, err := n.tr.Headers("POST", n.env.Origin+licensing.HeartbeatPath)
	if err != nil {
		return err
	}
	seq, _ := n.env.Watermark(t)
	n.hbSeq++
	_, err = n.tr.Send(context.Background(), licensing.HeartbeatPayload{SchemaVersion: 1, InstanceID: "instance-A",
		ChallengeID: fmt.Sprintf("synthetic_heartbeat_challenge_%03d", 100+n.hbSeq), LastSequence: seq}, headers)
	return err
}

func (n *crashNode) phase(t *testing.T) string {
	t.Helper()
	rec, err := n.creds.Read()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := rec.Str("phase")
	return p
}

func (n *crashNode) revoked(t *testing.T) int64 {
	return n.env.Count(t, "SELECT count(*) FROM instance_identity_devices WHERE revoked_at IS NOT NULL")
}

func (n *crashNode) audit(t *testing.T, kind string) int64 {
	return n.env.Count(t, "SELECT count(*) FROM synthetic_audit WHERE kind=?", kind)
}

// dueForRotation moves the clock to 10 s before the access expiry.
func (n *crashNode) dueForRotation(t *testing.T) {
	t.Helper()
	rec, err := n.creds.Read()
	if err != nil {
		t.Fatal(err)
	}
	exp, _ := rec.Int("access_expires_at")
	n.env.Set(exp/1000 - 10)
}

// The five crash points of a (default, legacy) rotation. Each one is
// resolved on restart by the scheduler's first step, with no owner.
func TestCrashSafeRotationEveryPoint(t *testing.T) {
	for _, point := range []string{"before_send", "after_send", "after_commit", "before_persist", "before_heartbeat"} {
		t.Run(point, func(t *testing.T) {
			n := newCrashNode(t, connectivity.TransportConfig{})
			if err := n.heartbeat(t); err != nil {
				t.Fatalf("first heartbeat: %v", err)
			}
			n.dueForRotation(t)
			n.wire.grant, n.wire.point = "refresh_token", point
			got, err := crashDuring(t, func() error { return n.heartbeat(t) })
			if got != point {
				t.Fatalf("crash at %q, want %q (err %v, wire %v)", got, point, err, n.wire.entries())
			}
			wantPhase := "rotating"
			if point == "before_heartbeat" {
				wantPhase = "ready" // the new pair was persisted
			}
			if p := n.phase(t); p != wantPhase {
				t.Fatalf("on-disk phase after crash %q, want %q", p, wantPhase)
			}
			// Restart (the freeze may have lasted any time).
			n.env.Set(n.env.Now() + 600)
			n.start(t)
			out, err := n.sched.Step(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if point == "before_heartbeat" {
				if out.State != connectivity.RotationNotRotating || len(n.sched.ResolveOutcomes()) != 0 {
					t.Fatalf("persisted rotation: %+v %v", out, n.sched.ResolveOutcomes())
				}
			} else if out.State != connectivity.RotationReady || out.Code != "rotation_resolved" {
				t.Fatalf("restart step %+v, resolve %v (wire %v)", out, n.sched.ResolveOutcomes(), n.wire.entries())
			}
			if n.phase(t) != "ready" {
				t.Fatalf("phase %s", n.phase(t))
			}
			if err := n.heartbeat(t); err != nil {
				t.Fatalf("heartbeat after restart: %v (wire %v)", err, n.wire.entries())
			}
			if n.revoked(t) != 0 || n.wire.count(licensing.EnrollPath) != 0 {
				t.Fatal("owner path or revocation used")
			}
			wantAudit := int64(1)
			if point == "before_heartbeat" {
				wantAudit = 0
			}
			if got := n.audit(t, "rotation_resolved"); got != wantAudit {
				t.Fatalf("rotation_resolved audit %d, want %d", got, wantAudit)
			}
			// The chain keeps rotating normally afterwards.
			n.dueForRotation(t)
			if err := n.heartbeat(t); err != nil || n.phase(t) != "ready" {
				t.Fatalf("next rotation: %v", err)
			}
		})
	}
}

// A crash during the resolve itself (its response lost after the center
// committed): the next restart resolves the same chain point again.
func TestCrashSafeRotationCrashDuringResolve(t *testing.T) {
	n := newCrashNode(t, connectivity.TransportConfig{})
	n.dueForRotation(t)
	n.wire.grant, n.wire.point = "refresh_token", "after_commit"
	if got, _ := crashDuring(t, func() error { return n.heartbeat(t) }); got != "after_commit" {
		t.Fatalf("crash %q", got)
	}
	n.start(t)
	n.wire.grant, n.wire.point = "instance_rotation_resolve", "after_commit"
	if got, _ := crashDuring(t, func() error { _, err := n.sched.Step(context.Background()); return err }); got != "after_commit" {
		t.Fatalf("resolve crash %q", got)
	}
	if n.phase(t) != "rotating" {
		t.Fatal("phase")
	}
	// Restart inside the persisted backoff: nothing is sent.
	n.start(t)
	before := len(n.wire.entries())
	if out, _ := n.sched.Step(context.Background()); out.State == connectivity.RotationReady || len(n.wire.entries()) != before {
		t.Fatalf("inside the backoff window: %+v %v", out, n.wire.entries())
	}
	n.env.Set(n.env.Now() + connectivity.RotationResolveBackoff[0] + 1)
	out, err := n.sched.Step(context.Background())
	if err != nil || out.Code != "rotation_resolved" {
		t.Fatalf("second resolve %+v %v (wire %v)", out, err, n.wire.entries())
	}
	if err := n.heartbeat(t); err != nil || n.revoked(t) != 0 {
		t.Fatalf("after resolve: %v", err)
	}
}

// rotation_reconcile mode: a short crash is retried with the SAME
// rotation id (the center re-mints); a freeze past the 90 s window is
// resolved.
func TestCrashSafeRotationReconcileMode(t *testing.T) {
	t.Run("short", func(t *testing.T) {
		n := newCrashNode(t, connectivity.TransportConfig{RotationReconcile: true})
		n.dueForRotation(t)
		n.wire.grant, n.wire.point = "refresh_token", "after_commit"
		if got, _ := crashDuring(t, func() error { return n.heartbeat(t) }); got != "after_commit" {
			t.Fatalf("crash %q", got)
		}
		n.env.Set(n.env.Now() + 21)
		n.start(t)
		out, err := n.sched.Step(context.Background())
		if err != nil || out.State != connectivity.RotationReady || out.Code != "" || len(n.sched.ResolveOutcomes()) != 0 {
			t.Fatalf("same rotation id retry %+v %v resolve %v (wire %v)", out, err, n.sched.ResolveOutcomes(), n.wire.entries())
		}
		if err := n.heartbeat(t); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("long_freeze", func(t *testing.T) {
		n := newCrashNode(t, connectivity.TransportConfig{RotationReconcile: true})
		n.dueForRotation(t)
		n.wire.grant, n.wire.point = "refresh_token", "after_commit"
		if got, _ := crashDuring(t, func() error { return n.heartbeat(t) }); got != "after_commit" {
			t.Fatalf("crash %q", got)
		}
		n.env.Set(n.env.Now() + 3600)
		n.start(t)
		out, err := n.sched.Step(context.Background())
		if err != nil || out.Code != "rotation_resolved" {
			t.Fatalf("long freeze %+v %v (wire %v)", out, err, n.wire.entries())
		}
		if err := n.heartbeat(t); err != nil || n.revoked(t) != 0 {
			t.Fatalf("after resolve: %v", err)
		}
		if n.env.Count(t, "SELECT count(*) FROM instance_rotation_ops WHERE state='CLOSED' AND closed_reason='rotation_resolved'") != 1 {
			t.Fatal("the open rotation op must close as rotation_resolved")
		}
	})
}

// A stale copy of the state directory (older than the chain the node
// already used) is refused: no mint, no revocation, the record is kept,
// and the owner path is what remains. (Test-only synthetic restore.)
func TestCrashSafeRotationStaleCopyRefused(t *testing.T) {
	n := newCrashNode(t, connectivity.TransportConfig{})
	n.dueForRotation(t)
	n.wire.grant, n.wire.point = "refresh_token", "after_commit"
	if got, _ := crashDuring(t, func() error { return n.heartbeat(t) }); got != "after_commit" {
		t.Fatalf("crash %q", got)
	}
	path := filepath.Join(n.dir, "credentials.json")
	stale, err := legacybrand.ReadFixture(path)
	if err != nil {
		t.Fatal(err)
	}
	n.start(t)
	if out, err := n.sched.Step(context.Background()); err != nil || out.Code != "rotation_resolved" {
		t.Fatalf("resolve %+v %v", out, err)
	}
	n.dueForRotation(t)
	if err := n.heartbeat(t); err != nil {
		t.Fatal(err)
	}
	// Synthetic stale copy over the newer record.
	if err := os.WriteFile(path, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	n.env.Set(n.env.Now() + 60)
	n.start(t)
	out, err := n.sched.Step(context.Background())
	if err != nil || out.State == connectivity.RotationReady {
		t.Fatalf("stale copy resolved: %+v %v", out, err)
	}
	if got := n.sched.ResolveOutcomes(); len(got) != 1 || got[0] != connectivity.ResolveHalted {
		t.Fatalf("resolve outcomes %v", got)
	}
	if n.revoked(t) != 0 || n.audit(t, "rotation_resolve_refused") != 1 || n.phase(t) != "rotating" {
		t.Fatal("stale copy: refused, audited, not revoked, record kept")
	}
	// Halted for this chain point: no further posts.
	before := len(n.wire.entries())
	n.env.Set(n.env.Now() + 7200)
	_, _ = n.sched.Step(context.Background())
	if len(n.wire.entries()) != before {
		t.Fatal("halted resolve kept posting")
	}
}

// A key the center never registered (lost / mismatched device key): the
// one case that still needs the owner.
func TestCrashSafeRotationForeignKeyNeedsOwner(t *testing.T) {
	n := newCrashNode(t, connectivity.TransportConfig{})
	n.dueForRotation(t)
	n.wire.grant, n.wire.point = "refresh_token", "after_commit"
	if got, _ := crashDuring(t, func() error { return n.heartbeat(t) }); got != "after_commit" {
		t.Fatalf("crash %q", got)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic key loss: the record now carries a different key.
	n.start(t)
	n.key = other
	if err := n.creds.Locked(func() error {
		rec, err := n.creds.Read()
		if err != nil {
			return err
		}
		pemBytes, err := marshalKeyPEM(other)
		if err != nil {
			return err
		}
		rec.Set("private_key", pemBytes)
		return n.creds.Write(rec)
	}); err != nil {
		t.Fatal(err)
	}
	n.start(t)
	if _, err := n.sched.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := n.sched.ResolveOutcomes(); len(got) != 1 || got[0] != connectivity.ResolveHalted {
		t.Fatalf("resolve outcomes %v", got)
	}
	view, err := n.creds.RotationResolveStatus()
	if err != nil || !view.Halted || view.Last != "invalid_grant" {
		t.Fatalf("status %+v %v", view, err)
	}
	if n.revoked(t) != 0 || n.audit(t, "rotation_resolve_refused") != 0 {
		t.Fatal("a foreign key must have no center side effects")
	}
}

func marshalKeyPEM(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}
