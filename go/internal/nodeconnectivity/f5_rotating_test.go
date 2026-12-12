package connectivity

// #30 F5 Go source (contract §3.1 port 4, §8.1 fetch context, §8.2 poll
// Fetch entry). Synthetic credentials, fake clock, fake RoundTripper and
// fake systemd runner only; no real HTTP, instance, key or provider.

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

const (
	f5Zone     = "example.invalid"
	f5RotID1   = "R1R1R1R1R1R1R1R1R1R1R1R1R1R1R1R1R1R1R1R1R1R"
	f5RotID2   = "R2R2R2R2R2R2R2R2R2R2R2R2R2R2R2R2R2R2R2R2R2R"
	f5Access1  = "wi_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	f5Access2  = "wi_at_cccccccccccccccccccccccccccccccc"
	f5Token    = "dG9rZW4tdGVzdC0xMjM0NTY3ODkwYWJjZA=="
	f5TunnelID = "11111111-2222-3333-4444-555555555555"
)

func f5Hostname() string { return "nxx" + strings.Repeat("a", 32) + "." + f5Zone }

// f5Rot is a strict rotation record started at s3T0 with attempt 1 done
// (next_at = t0+20, deadline = t0+90).
func f5Rot(id string) *Rotation {
	return &Rotation{ID: id, StartedAt: s3T0, Deadline: s3T0 + RotationDeadlineSeconds,
		MintAttempts: 1, WirePosts: 1, NextAt: s3T0 + 20}
}

// f5SetRotating persists a rotating record with the given rotation and
// original access/expiry.
func f5SetRotating(t *testing.T, creds *AgentCredentials, rot *Rotation, access string, expMs int64) {
	t.Helper()
	setRecord(t, creds, func(rec *Record) {
		rec.Set("phase", "rotating")
		rec.Set("access", access)
		rec.Set("refresh", "wi_rt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
		rec.Set("access_expires_at", expMs)
		rec.Set("rot", rot.record())
	})
}

// f5Adopt simulates an adopted rotation: ready, rot cleared, new access.
func f5Adopt(t *testing.T, creds *AgentCredentials, access string, expMs int64) {
	t.Helper()
	setRecord(t, creds, func(rec *Record) {
		rec.Pop("rot")
		rec.Set("phase", "ready")
		rec.Set("access", access)
		rec.Set("access_expires_at", expMs)
	})
}

func f5Thumb(t *testing.T, creds *AgentCredentials) string {
	t.Helper()
	pub, err := PublicJWK(readRecord(t, creds))
	if err != nil {
		t.Fatal(err)
	}
	thumb, err := identity.PublicThumbprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	return thumb
}

// f5Server answers ConnectorPath with a valid 5-field envelope bound to
// jkt and counts every Request with its Authorization header.
type f5Server struct {
	t     *testing.T
	jkt   string
	posts atomic.Int32
	auths []string
}

func (s *f5Server) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != ConnectorPath {
		s.t.Errorf("unexpected path %s", r.URL.Path)
		return jsonResp(500, `{}`), nil
	}
	s.posts.Add(1)
	s.auths = append(s.auths, r.Header.Get("Authorization"))
	return jsonResp(200, `{"instance_id":"instance-A","hostname":"`+f5Hostname()+
		`","tunnel_id":"`+f5TunnelID+`","token":"`+f5Token+`","dpop_jkt":"`+s.jkt+`"}`), nil
}

func f5Transport(t *testing.T, creds *AgentCredentials, rt http.RoundTripper) *AgentTransport {
	t.Helper()
	tr, err := NewAgentTransport(creds, TransportConfig{Enabled: true, ConnectorZone: f5Zone, RoundTripper: wireRecRT(t, rt)})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// f5Base: credentials on a mutable clock at t0+2, rotating under R1
// with the original access expiring at t0+14 (E).
func f5Base(t *testing.T) (*AgentCredentials, *s3Clock, *f5Server, *AgentTransport) {
	t.Helper()
	creds, clk := s3Creds(t)
	clk.set(s3T0 + 2)
	f5SetRotating(t, creds, f5Rot(f5RotID1), f5Access1, (s3T0+14)*1000)
	srv := &f5Server{t: t, jkt: f5Thumb(t, creds)}
	return creds, clk, srv, f5Transport(t, creds, srv)
}

// --- 1. port 4 table ---

func TestF5Port4Table(t *testing.T) {
	creds, _, _, _ := f5Base(t)
	nowMs := (s3T0 + 2) * 1000
	want := f5Thumb(t, creds)
	base := func() *Record { return cloneRecord(readRecord(t, creds)) }
	if jkt, err := RotatingDeliveryValid(base(), testBinding(), nowMs); err != nil || jkt != want {
		t.Fatalf("valid rotating = %q, %v (want %q)", jkt, err, want)
	}
	other := testBinding()
	other.InstanceID = "instance-B"
	failedRot := f5Rot(f5RotID1)
	failedRot.Failed = RotationFailWindowClosed
	cases := []struct {
		name    string
		mutate  func(*Record)
		binding interface{}
		now     int64
	}{
		{"pending", func(r *Record) { r.Set("phase", "pending") }, nil, nowMs},
		{"exchanging", func(r *Record) { r.Set("phase", "exchanging") }, nil, nowMs},
		{"new", func(r *Record) { r.Set("phase", "new") }, nil, nowMs},
		{"ready_via_port4", func(r *Record) { r.Set("phase", "ready") }, nil, nowMs},
		{"legacy_no_rot", func(r *Record) { r.Pop("rot") }, nil, nowMs},
		{"rot_failed", func(r *Record) { r.Set("rot", failedRot.record()) }, nil, nowMs},
		{"rot_malformed", func(r *Record) { r.Set("rot", "x") }, nil, nowMs},
		{"now_eq_deadline", func(*Record) {}, nil, (s3T0 + 90) * 1000},
		{"now_after_deadline", func(*Record) {}, nil, (s3T0 + 91) * 1000},
		{"expired_eq", func(*Record) {}, nil, (s3T0 + 14) * 1000},
		{"expired_lt", func(*Record) {}, nil, (s3T0+14)*1000 + 1},
		{"access_missing", func(r *Record) { r.Pop("access") }, nil, nowMs},
		{"access_empty", func(r *Record) { r.Set("access", "") }, nil, nowMs},
		{"expiry_missing", func(r *Record) { r.Pop("access_expires_at") }, nil, nowMs},
		{"instance_mismatch", func(*Record) {}, other, nowMs},
		{"bad_key", func(r *Record) { r.Set("private_key", "not a key") }, nil, nowMs},
		{"no_context", func(r *Record) { r.Pop("context") }, nil, nowMs},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := base()
			tc.mutate(rec)
			b := testBinding()
			if tc.binding != nil {
				b = tc.binding.(*licensing.Binding)
			}
			if jkt, err := RotatingDeliveryValid(rec, b, tc.now); err == nil || jkt != "" {
				t.Fatalf("port 4 accepted %s: %q, %v", tc.name, jkt, err)
			}
		})
	}
	if _, err := RotatingDeliveryValid(nil, testBinding(), nowMs); err == nil {
		t.Fatal("nil record accepted")
	}
	if _, err := RotatingDeliveryValid(base(), nil, nowMs); err == nil {
		t.Fatal("nil binding accepted")
	}
}

// --- 2'. poll Fetch entry: in-lock re-check before any Request ---

func TestF5FetchRotatingValid(t *testing.T) {
	creds, _, srv, tr := f5Base(t)
	bundle, err := tr.FetchConnectorRotating(context.Background(), f5RotID1, 7)
	if err != nil || bundle == nil {
		t.Fatalf("fetch = %v, %v", bundle, err)
	}
	if n := srv.posts.Load(); n != 1 || srv.auths[0] != "DPoP "+f5Access1 {
		t.Fatalf("requests = %d auths %v, want 1 with the original access", n, srv.auths)
	}
	fc := bundle.fetch
	if fc == nil || fc.rotID != f5RotID1 || fc.jkt != srv.jkt || fc.instanceID != "instance-A" ||
		fc.accessExpiresAt != (s3T0+14)*1000 || fc.accessDigest != newFetchContext("", "", "", 0, f5Access1).accessDigest {
		t.Fatalf("fetch context = %+v", fc)
	}
	rec := readRecord(t, creds)
	if h, _ := rec.Str("connector_hostname"); h != f5Hostname() {
		t.Fatalf("connector_hostname = %q", h)
	}
	rot, present, err := RotationOf(rec)
	if err != nil || !present || rot.ID != f5RotID1 || rot.MintAttempts != 1 || rot.WirePosts != 1 {
		t.Fatalf("rot after fetch = %+v %v %v", rot, present, err)
	}
	if p, _ := rec.Str("phase"); p != "rotating" {
		t.Fatalf("phase = %s", p)
	}
}

func TestF5FetchRotatingRefusalsZeroRequests(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(t *testing.T, creds *AgentCredentials, clk *s3Clock)
		expect string
		want   error
	}{
		{"hint_r1_but_ready", func(t *testing.T, c *AgentCredentials, _ *s3Clock) {
			f5Adopt(t, c, f5Access2, (s3T0+300)*1000)
		}, f5RotID1, ErrRotatingStale},
		{"in_lock_r2_not_expected_r1", func(t *testing.T, c *AgentCredentials, _ *s3Clock) {
			f5SetRotating(t, c, f5Rot(f5RotID2), f5Access1, (s3T0+14)*1000)
		}, f5RotID1, ErrRotatingStale},
		{"rot_failed", func(t *testing.T, c *AgentCredentials, _ *s3Clock) {
			r := f5Rot(f5RotID1)
			r.Failed = RotationFailInvalidGrant
			f5SetRotating(t, c, r, f5Access1, (s3T0+14)*1000)
		}, f5RotID1, ErrRotatingStale},
		{"legacy_rotating_no_rot", func(t *testing.T, c *AgentCredentials, _ *s3Clock) {
			setRecord(t, c, func(r *Record) { r.Pop("rot") })
		}, f5RotID1, ErrRotatingStale},
		{"expired_at_lock", func(t *testing.T, _ *AgentCredentials, clk *s3Clock) {
			clk.set(s3T0 + 14)
		}, f5RotID1, ErrRotatingStale},
		{"yield_expiry_is_min_boundary", func(t *testing.T, _ *AgentCredentials, clk *s3Clock) {
			clk.set(s3T0 + 7) // now+7 == E
		}, f5RotID1, ErrRotatingYield},
		{"yield_next_at_is_min", func(t *testing.T, c *AgentCredentials, clk *s3Clock) {
			f5SetRotating(t, c, f5Rot(f5RotID1), f5Access1, (s3T0+60)*1000)
			clk.set(s3T0 + 13) // now+7 == next_at (t0+20)
		}, f5RotID1, ErrRotatingYield},
		{"yield_deadline_is_min", func(t *testing.T, c *AgentCredentials, clk *s3Clock) {
			r := f5Rot(f5RotID1)
			r.MintAttempts, r.NextAt = 3, r.Deadline
			f5SetRotating(t, c, r, f5Access1, (s3T0+200)*1000)
			clk.set(s3T0 + 83) // now+7 == deadline
		}, f5RotID1, ErrRotatingYield},
		{"empty_expected", func(*testing.T, *AgentCredentials, *s3Clock) {}, "", ErrRotatingStale},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			creds, clk, srv, tr := f5Base(t)
			tc.setup(t, creds, clk)
			before, _ := os.ReadFile(creds.Path)
			bundle, err := tr.FetchConnectorRotating(context.Background(), tc.expect, 7)
			if !errors.Is(err, tc.want) || bundle != nil {
				t.Fatalf("fetch = %v, %v; want %v", bundle, err, tc.want)
			}
			if n := srv.posts.Load(); n != 0 {
				t.Fatalf("requests = %d, want 0", n)
			}
			after, _ := os.ReadFile(creds.Path)
			if string(before) != string(after) {
				t.Fatal("refused poll Fetch wrote the credential record")
			}
		})
	}
	t.Run("yield_just_inside_sends", func(t *testing.T) {
		_, clk, srv, tr := f5Base(t)
		clk.set(s3T0 + 6) // now+7 = t0+13 < E
		if _, err := tr.FetchConnectorRotating(context.Background(), f5RotID1, 7); err != nil || srv.posts.Load() != 1 {
			t.Fatalf("fetch = %v, posts %d", err, srv.posts.Load())
		}
	})
	t.Run("bad_yield_argument", func(t *testing.T) {
		_, _, srv, tr := f5Base(t)
		if _, err := tr.FetchConnectorRotating(context.Background(), f5RotID1, -1); !errors.Is(err, ErrRotatingStale) || srv.posts.Load() != 0 {
			t.Fatalf("negative yield = %v, posts %d", err, srv.posts.Load())
		}
	})
}

func TestF5GenericFetchUnchangedOnRotating(t *testing.T) {
	_, _, srv, tr := f5Base(t)
	if b, err := tr.FetchConnector(context.Background()); err == nil || b != nil ||
		!strings.Contains(err.Error(), "ready record required") {
		t.Fatalf("generic fetch on rotating = %v, %v", b, err)
	}
	if n := srv.posts.Load(); n != 0 {
		t.Fatalf("requests = %d", n)
	}
}

func TestF5GenericFetchReadyCarriesNoContext(t *testing.T) {
	creds, _, srv, tr := f5Base(t)
	f5Adopt(t, creds, f5Access2, (s3T0+300)*1000)
	b, err := tr.FetchConnector(context.Background())
	if err != nil || b == nil || b.fetch != nil || srv.posts.Load() != 1 || srv.auths[0] != "DPoP "+f5Access2 {
		t.Fatalf("generic ready fetch = %+v, %v, posts %d", b, err, srv.posts.Load())
	}
}

// --- 3'. Apply under the lock binds the Fetch snapshot ---

type f5Apply struct {
	creds    *AgentCredentials
	clk      *s3Clock
	srv      *f5Server
	tr       *AgentTransport
	delivery *ConnectorDelivery
	runner   *fakeRunner
	token    string
}

func f5ApplyRig(t *testing.T) *f5Apply {
	t.Helper()
	_, unitDir, binary, runner, creds := connectorTestSetup(t)
	clk := &s3Clock{}
	clk.set(s3T0 + 2)
	creds.Clock = clk.now
	f5SetRotating(t, creds, f5Rot(f5RotID1), f5Access1, (s3T0+14)*1000)
	binRaw, _ := os.ReadFile(binary)
	svc := NewConnectorService(unitDir, "2026.1.1", runner, true)
	delivery := &ConnectorDelivery{Credentials: creds, Manager: svc,
		Binary: binary, SHA256: sha256HexStr(string(binRaw)), Enabled: true}
	srv := &f5Server{t: t, jkt: f5Thumb(t, creds)}
	return &f5Apply{creds: creds, clk: clk, srv: srv, tr: f5Transport(t, creds, srv),
		delivery: delivery, runner: runner, token: creds.Path + ".connector-token"}
}

func (r *f5Apply) fetch(t *testing.T) *ConnectorBundle {
	t.Helper()
	b, err := r.tr.FetchConnectorRotating(context.Background(), f5RotID1, 7)
	if err != nil || b == nil || b.fetch == nil {
		t.Fatalf("fetch = %v, %v", b, err)
	}
	return b
}

func (r *f5Apply) assertNoDelivery(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(r.token); !os.IsNotExist(err) {
		t.Fatalf("token file written: %v", err)
	}
	if len(r.runner.verbs) != 0 {
		t.Fatalf("EnsureStarted ran: %v", r.runner.verbs)
	}
}

func TestF5ApplySameR1Applies(t *testing.T) {
	r := f5ApplyRig(t)
	b := r.fetch(t)
	r.clk.set(s3T0 + 5)
	got, err := r.delivery.Apply(b)
	if err != nil || got != "running" {
		t.Fatalf("apply = %q, %v", got, err)
	}
	raw, err := os.ReadFile(r.token)
	if err != nil || string(raw) != f5Token {
		t.Fatalf("token file = %q, %v", raw, err)
	}
	if p := readPhase(t, r.creds); p != "rotating" {
		t.Fatalf("apply changed phase: %s", p)
	}
}

func TestF5ApplyAdoptedDiscardsThenA1Applies(t *testing.T) {
	r := f5ApplyRig(t)
	b := r.fetch(t)
	f5Adopt(t, r.creds, f5Access2, (s3T0+300)*1000)
	before, _ := os.ReadFile(r.creds.Path)
	got, err := r.delivery.Apply(b)
	if !errors.Is(err, ErrConnectorSuperseded) || got != "" {
		t.Fatalf("apply after adoption = %q, %v; want superseded", got, err)
	}
	r.assertNoDelivery(t)
	after, _ := os.ReadFile(r.creds.Path)
	if string(before) != string(after) {
		t.Fatal("superseded apply wrote the credential record")
	}
	// OnAdopted -> A1: generic ready Fetch + Apply delivers.
	fresh, err := r.tr.FetchConnector(context.Background())
	if err != nil || fresh.fetch != nil {
		t.Fatalf("A1 fetch = %+v, %v", fresh, err)
	}
	if got, err := r.delivery.Apply(fresh); err != nil || got != "running" {
		t.Fatalf("A1 apply = %q, %v", got, err)
	}
}

func TestF5ApplyStaleB1AfterR2Refused(t *testing.T) {
	r := f5ApplyRig(t)
	b := r.fetch(t)
	f5Adopt(t, r.creds, f5Access2, (s3T0+30)*1000)
	r.clk.set(s3T0 + 20)
	r2 := &Rotation{ID: f5RotID2, StartedAt: s3T0 + 20, Deadline: s3T0 + 110,
		MintAttempts: 1, WirePosts: 1, NextAt: s3T0 + 40}
	f5SetRotating(t, r.creds, r2, f5Access2, (s3T0+30)*1000)
	if got, err := r.delivery.Apply(b); err == nil || errors.Is(err, ErrConnectorSuperseded) || got != "" {
		t.Fatalf("stale B1 under R2 = %q, %v; want refusal", got, err)
	}
	r.assertNoDelivery(t)
}

// f5Flip changes the first character of a thumbprint (never a no-op).
func f5Flip(s string) string {
	if s[0] == 'x' {
		return "y" + s[1:]
	}
	return "x" + s[1:]
}

func TestF5ApplyContextTamperRefused(t *testing.T) {
	cases := map[string]func(b *ConnectorBundle){
		"rot_id":        func(b *ConnectorBundle) { b.fetch.rotID = f5RotID2 },
		"jkt":           func(b *ConnectorBundle) { b.fetch.jkt = f5Flip(b.fetch.jkt) },
		"instance":      func(b *ConnectorBundle) { b.fetch.instanceID = "instance-B" },
		"expiry":        func(b *ConnectorBundle) { b.fetch.accessExpiresAt++ },
		"access_digest": func(b *ConnectorBundle) { b.fetch.accessDigest[0] ^= 1 },
		"bundle_jkt":    func(b *ConnectorBundle) { b.DPoPJKT = f5Flip(b.DPoPJKT) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := f5ApplyRig(t)
			b := r.fetch(t)
			fc := *b.fetch
			b.fetch = &fc
			mutate(b)
			if got, err := r.delivery.Apply(b); err == nil || got != "" {
				t.Fatalf("tampered %s applied: %q", name, got)
			}
			r.assertNoDelivery(t)
		})
	}
	t.Run("same_access_new_expiry_in_record", func(t *testing.T) {
		r := f5ApplyRig(t)
		b := r.fetch(t)
		setRecord(t, r.creds, func(rec *Record) { rec.Set("access_expires_at", (s3T0+13)*1000) })
		if _, err := r.delivery.Apply(b); err == nil {
			t.Fatal("record expiry change applied")
		}
		r.assertNoDelivery(t)
	})
	t.Run("same_expiry_new_access_in_record", func(t *testing.T) {
		r := f5ApplyRig(t)
		b := r.fetch(t)
		setRecord(t, r.creds, func(rec *Record) { rec.Set("access", f5Access2) })
		if _, err := r.delivery.Apply(b); err == nil {
			t.Fatal("record access change applied")
		}
		r.assertNoDelivery(t)
	})
}

func TestF5ApplyStateChangesRefused(t *testing.T) {
	cases := map[string]func(t *testing.T, r *f5Apply){
		"rot_failed": func(t *testing.T, r *f5Apply) {
			rot := f5Rot(f5RotID1)
			rot.Failed = RotationFailRevoked
			f5SetRotating(t, r.creds, rot, f5Access1, (s3T0+14)*1000)
		},
		"prepare_recovery": func(t *testing.T, r *f5Apply) {
			if err := r.creds.PrepareRecovery(); err != nil {
				t.Fatal(err)
			}
		},
		"expired": func(t *testing.T, r *f5Apply) { r.clk.set(s3T0 + 14) },
		"key_change": func(t *testing.T, r *f5Apply) {
			key, err := r.creds.KeyGen()
			if err != nil {
				t.Fatal(err)
			}
			pemBytes, err := marshalPKCS8PEM(key)
			if err != nil {
				t.Fatal(err)
			}
			setRecord(t, r.creds, func(rec *Record) { rec.Set("private_key", string(pemBytes)) })
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			r := f5ApplyRig(t)
			b := r.fetch(t)
			change(t, r)
			if got, err := r.delivery.Apply(b); err == nil || errors.Is(err, ErrConnectorSuperseded) || got != "" {
				t.Fatalf("%s applied: %q, %v", name, got, err)
			}
			r.assertNoDelivery(t)
		})
	}
}

func TestF5GenericBundleOnRotatingRefusedAsToday(t *testing.T) {
	r := f5ApplyRig(t)
	b := &ConnectorBundle{InstanceID: "instance-A", Hostname: f5Hostname(),
		TunnelID: f5TunnelID, Token: f5Token, DPoPJKT: r.srv.jkt}
	if _, err := r.delivery.Apply(b); err == nil || !strings.Contains(err.Error(), "ready credentials required") {
		t.Fatalf("generic bundle on rotating = %v", err)
	}
	r.assertNoDelivery(t)
}
