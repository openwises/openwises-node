package connectivity

// #26 F1 S3 agent rotation record + attempt executor (contract §3.1,
// §3.4, R1.2, R2.2). Synthetic credentials, fake clock, fake
// RoundTripper only.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"openwises/platform/internal/nodelicensing"
)

const s3T0 = int64(2000000000)

type s3Clock struct{ v atomic.Int64 }

func (c *s3Clock) now() float64 { return float64(c.v.Load()) }
func (c *s3Clock) set(v int64)  { c.v.Store(v) }

// s3Creds: initialized credentials on a mutable clock, ready with an
// access token expiring within the rotation trigger.
func s3Creds(t *testing.T) (*AgentCredentials, *s3Clock) {
	t.Helper()
	creds := newTestCreds(t)
	clk := &s3Clock{}
	clk.set(s3T0)
	creds.Clock = clk.now
	setReadyExpiring(t, creds)
	return creds, clk
}

type s3Post struct {
	at         int64
	rotationID string
	refresh    string
	keys       string
}

func s3Body(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("body %q: %v", raw, err)
	}
	return m
}

func s3Keys(m map[string]any) string {
	var ks []string
	for _, k := range []string{"grant_type", "refresh_token", "client_id", "rotation_id"} {
		if _, ok := m[k]; ok {
			ks = append(ks, k)
		}
	}
	if len(ks) != len(m) {
		ks = append(ks, "EXTRA")
	}
	return strings.Join(ks, ",")
}

// s3Server records every TokenPath POST and answers via respond.
type s3Server struct {
	t       *testing.T
	clk     *s3Clock
	posts   []s3Post
	hb      int
	respond func(n int, r *http.Request) (*http.Response, error)
}

func (s *s3Server) RoundTrip(r *http.Request) (*http.Response, error) {
	switch r.URL.Path {
	case licensing.TokenPath:
		m := s3Body(s.t, r)
		id, _ := m["rotation_id"].(string)
		rt, _ := m["refresh_token"].(string)
		s.posts = append(s.posts, s3Post{at: s.clk.v.Load(), rotationID: id, refresh: rt, keys: s3Keys(m)})
		return s.respond(len(s.posts), r)
	case licensing.HeartbeatPath:
		s.hb++
		return jsonResp(200, `{"schema_version":1,"receipt":"receipt-x"}`), nil
	}
	s.t.Errorf("unexpected path %s", r.URL.Path)
	return jsonResp(500, `{}`), nil
}

func s3Rot(t *testing.T, creds *AgentCredentials) (*Rotation, *Record) {
	t.Helper()
	rec := readRecord(t, creds)
	rot, present, err := RotationOf(rec)
	if err != nil || !present {
		t.Fatalf("rot present=%v err=%v", present, err)
	}
	return rot, rec
}

func s3Start(t *testing.T, creds *AgentCredentials, tr *AgentTransport) error {
	t.Helper()
	headers, payload := heartbeatPayload(t, creds, tr)
	_, err := tr.Send(context.Background(), payload, headers)
	return err
}

func validTokensJSONAt(expMs int64, access, refresh string) string {
	return `{"site":"https://license.example.invalid",` +
		`"site_id":"6d7b5f68-69d2-4d27-bb39-2d105a2143ca",` +
		`"subject":"00000000000000000000000000000001","token_type":"DPoP",` +
		`"access_token":"` + access + `","refresh_token":"` + refresh + `",` +
		`"expires_at":` + jsonInt(expMs) + `,"scope":["license:heartbeat"]}`
}

func jsonInt(v int64) string { b, _ := json.Marshal(v); return string(b) }

// A1: the rotation id and phase=rotating are persisted by ONE write: no
// durable state ever shows rotating without rot. Write draws its temp
// suffix from Random, so a snapshot at every Random call sees every
// state the previous write left on disk.
func TestF1S3BeginRotationSingleWrite(t *testing.T) {
	creds, clk := s3Creds(t)
	type snap struct {
		phase string
		rot   bool
	}
	var snaps []snap
	orig := creds.Random
	creds.Random = func(n int) ([]byte, error) {
		if raw, err := os.ReadFile(creds.Path); err == nil {
			if v, err := ParseOrderedJSON(raw); err == nil {
				rec := v.(*Record)
				p, _ := rec.Str("phase")
				snaps = append(snaps, snap{p, rec.Has("rot")})
			}
		}
		return orig(n)
	}
	srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) { return eofResp(), nil }}
	tr := newReconcileTransport(t, creds, srv)
	if err := s3Start(t, creds, tr); err == nil {
		t.Fatal("lost response must be an error")
	}
	if raw, err := os.ReadFile(creds.Path); err == nil {
		rec, _ := ParseOrderedJSON(raw)
		p, _ := rec.(*Record).Str("phase")
		snaps = append(snaps, snap{p, rec.(*Record).Has("rot")})
	}
	sawRot := false
	for i, s := range snaps {
		if s.phase == "rotating" && !s.rot {
			t.Fatalf("durable state %d is rotating without rot: %v", i, snaps)
		}
		if s.rot {
			sawRot = true
		}
	}
	if !sawRot {
		t.Fatalf("rot never persisted: %v", snaps)
	}
	rot, rec := s3Rot(t, creds)
	if p, _ := rec.Str("phase"); p != "rotating" {
		t.Fatalf("phase %s", p)
	}
	if !rotationIDPattern.MatchString(rot.ID) || len(rot.ID) != 43 {
		t.Fatalf("rotation id %q", rot.ID)
	}
	if rot.StartedAt != s3T0 || rot.Deadline != s3T0+90 || rot.MintAttempts != 1 ||
		rot.WirePosts != 1 || rot.NextAt != s3T0+20 || rot.Failed != "" {
		t.Fatalf("rot after attempt 1: %+v", rot)
	}
	if len(srv.posts) != 1 || srv.posts[0].rotationID != rot.ID ||
		srv.posts[0].keys != "grant_type,refresh_token,client_id,rotation_id" ||
		srv.posts[0].refresh != "wi_rt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("posts %+v", srv.posts)
	}
	// Two rotations get different random ids.
	creds2, clk2 := s3Creds(t)
	srv2 := &s3Server{t: t, clk: clk2, respond: srv.respond}
	_ = s3Start(t, creds2, newReconcileTransport(t, creds2, srv2))
	rot2, _ := s3Rot(t, creds2)
	if rot2.ID == rot.ID {
		t.Fatal("rotation id not random")
	}
}

// A2/A6: attempts only at started_at+0/20/45, each with the same
// rotation_id and refresh after an ambiguous result; deadline 90 fails
// without a request; never ready on timeout.
func TestF1S3ScheduleOffsetsAndDeadline(t *testing.T) {
	creds, clk := s3Creds(t)
	srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) { return eofResp(), nil }}
	tr := newReconcileTransport(t, creds, srv)
	if err := s3Start(t, creds, tr); err == nil {
		t.Fatal("want ambiguous")
	}
	ctx := context.Background()
	step := func(at int64, want string) RotationOutcome {
		t.Helper()
		clk.set(at)
		out, err := tr.ReconcileRotation(ctx)
		if err != nil || out.State != want {
			t.Fatalf("t+%d: %+v %v, want %s", at-s3T0, out, err, want)
		}
		return out
	}
	if out := step(s3T0+19, RotationNotDue); out.NextAt != s3T0+20 {
		t.Fatalf("next_at %d", out.NextAt)
	}
	if len(srv.posts) != 1 {
		t.Fatalf("not-due POSTed: %d", len(srv.posts))
	}
	step(s3T0+20, RotationAmbiguous)
	step(s3T0+44, RotationNotDue)
	step(s3T0+45, RotationAmbiguous)
	for _, at := range []int64{46, 60, 89} {
		step(s3T0+at, RotationNotDue)
	}
	out := step(s3T0+90, RotationFailed)
	if out.Code != RotationFailWindowClosed {
		t.Fatalf("code %s", out.Code)
	}
	if len(srv.posts) != 3 {
		t.Fatalf("posts %d, want 3", len(srv.posts))
	}
	for i, p := range srv.posts {
		if p.at != s3T0+RotationOffsets[i] || p.rotationID != srv.posts[0].rotationID ||
			p.refresh != srv.posts[0].refresh {
			t.Fatalf("post %d %+v", i, p)
		}
	}
	rot, rec := s3Rot(t, creds)
	if p, _ := rec.Str("phase"); p != "rotating" || rot.Failed != RotationFailWindowClosed || rot.MintAttempts != 3 {
		t.Fatalf("final %s %+v", p, rot)
	}
	step(s3T0+200, RotationFailed)
	if len(srv.posts) != 3 {
		t.Fatal("failed rotation POSTed")
	}
}

// A3: per-attempt total timeout min(15, deadline-now-1); < 2s not started.
func TestF1S3AttemptTimeoutCap(t *testing.T) {
	cases := []struct {
		at      int64
		posted  bool
		seconds int64
	}{
		{0, true, 15}, {20, true, 15}, {74, true, 15}, {80, true, 9}, {87, true, 2},
		{88, false, 0}, {89, false, 0},
	}
	for _, tc := range cases {
		t.Run(jsonInt(tc.at), func(t *testing.T) {
			creds, clk := s3Creds(t)
			srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) { return eofResp(), nil }}
			tr := newReconcileTransport(t, creds, srv)
			var got []int64
			tr.RotationContext = func(p context.Context, s int64) (context.Context, context.CancelFunc) {
				got = append(got, s)
				return context.WithCancel(p)
			}
			s3SetRot(t, creds, &Rotation{ID: strings.Repeat("A", 43), StartedAt: s3T0, Deadline: s3T0 + 90,
				MintAttempts: 1, WirePosts: 1, NextAt: s3T0 + 20})
			if tc.at == 0 {
				s3SetRot(t, creds, &Rotation{ID: strings.Repeat("A", 43), StartedAt: s3T0, Deadline: s3T0 + 90, NextAt: s3T0})
			}
			clk.set(s3T0 + tc.at)
			out, err := tr.ReconcileRotation(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if tc.posted {
				if len(srv.posts) != 1 || len(got) != 1 || got[0] != tc.seconds || out.State != RotationAmbiguous {
					t.Fatalf("posts %d timeouts %v out %+v", len(srv.posts), got, out)
				}
				return
			}
			if len(srv.posts) != 0 || len(got) != 0 || out.State != RotationFailed || out.Code != RotationFailWindowClosed {
				t.Fatalf("posts %d timeouts %v out %+v", len(srv.posts), got, out)
			}
			if p := readPhase(t, creds); p != "rotating" {
				t.Fatalf("phase %s", p)
			}
		})
	}
}

func s3SetRot(t *testing.T, creds *AgentCredentials, rot *Rotation) {
	t.Helper()
	setRecord(t, creds, func(rec *Record) {
		rec.Set("phase", "rotating")
		rec.Set("rot", rot.record())
	})
}

// A4: a restart (new credential/transport objects over the same file)
// never resets id, counters or deadline; restart at t89 starts nothing.
func TestF1S3RestartNeverResets(t *testing.T) {
	creds, clk := s3Creds(t)
	srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) { return eofResp(), nil }}
	_ = s3Start(t, creds, newReconcileTransport(t, creds, srv))
	before, _ := s3Rot(t, creds)
	restart := func() (*AgentCredentials, *AgentTransport) {
		c2, err := NewAgentCredentials(creds.Path, testOrigin, testSiteID, testBinding(), clk.now)
		if err != nil {
			t.Fatal(err)
		}
		if phase, err := c2.Initialize(); err != nil || phase != "rotating" {
			t.Fatalf("initialize on restart: %s %v", phase, err)
		}
		return c2, newReconcileTransport(t, c2, srv)
	}
	clk.set(s3T0 + 30)
	c2, tr2 := restart()
	after, _ := s3Rot(t, c2)
	if *after != *before {
		t.Fatalf("restart changed rot: %+v -> %+v", before, after)
	}
	if out, _ := tr2.ReconcileRotation(context.Background()); out.State != RotationAmbiguous {
		t.Fatalf("overdue attempt 2 after restart: %+v", out)
	}
	mid, _ := s3Rot(t, c2)
	if mid.ID != before.ID || mid.StartedAt != before.StartedAt || mid.Deadline != before.Deadline ||
		mid.MintAttempts != 2 || mid.NextAt != s3T0+45 {
		t.Fatalf("after restart attempt: %+v", mid)
	}
	clk.set(s3T0 + 89)
	c3, tr3 := restart()
	out, err := tr3.ReconcileRotation(context.Background())
	if err != nil || out.State != RotationFailed || out.Code != RotationFailWindowClosed {
		t.Fatalf("t89 restart: %+v %v", out, err)
	}
	if len(srv.posts) != 2 {
		t.Fatalf("t89 restart POSTed: %d", len(srv.posts))
	}
	final, _ := s3Rot(t, c3)
	if final.ID != before.ID || final.Deadline != before.Deadline || final.MintAttempts != 2 {
		t.Fatalf("final %+v", final)
	}
	// Clock rollback below max_seen_at is refused before any POST.
	clk.set(s3T0 + 10)
	if _, err := tr3.ReconcileRotation(context.Background()); err == nil {
		t.Fatal("clock rollback accepted")
	}
	if len(srv.posts) != 2 {
		t.Fatal("rollback POSTed")
	}
}

// A5: N_mint=3 logical attempts vs N_wire=6 POSTs; a nonce challenge
// spends wire budget, not mint budget.
func TestF1S3MintAndWireBudgets(t *testing.T) {
	nonce := strings.Repeat("n", 40)
	challenge := func() *http.Response {
		r := jsonResp(401, `{"error":"use_dpop_nonce"}`)
		r.Header.Set("DPoP-Nonce", nonce)
		return r
	}
	creds, clk := s3Creds(t)
	srv := &s3Server{t: t, clk: clk, respond: func(n int, _ *http.Request) (*http.Response, error) {
		if n%2 == 1 {
			return challenge(), nil
		}
		return eofResp(), nil
	}}
	tr := newReconcileTransport(t, creds, srv)
	_ = s3Start(t, creds, tr)
	rot, _ := s3Rot(t, creds)
	if rot.MintAttempts != 1 || rot.WirePosts != 2 || len(srv.posts) != 2 {
		t.Fatalf("attempt 1 with nonce: %+v posts %d", rot, len(srv.posts))
	}
	for _, at := range []int64{20, 45} {
		clk.set(s3T0 + at)
		if out, _ := tr.ReconcileRotation(context.Background()); out.State != RotationAmbiguous {
			t.Fatalf("t+%d %+v", at, out)
		}
	}
	rot, _ = s3Rot(t, creds)
	if rot.MintAttempts != 3 || rot.WirePosts != 6 || len(srv.posts) != 6 {
		t.Fatalf("after 3 attempts: %+v posts %d", rot, len(srv.posts))
	}
	// A 4th logical attempt never starts, even with time left.
	setRecord(t, creds, func(rec *Record) {
		r, _, _ := RotationOf(rec)
		r.NextAt = s3T0 + 50
		rec.Set("rot", r.record())
	})
	clk.set(s3T0 + 50)
	if out, _ := tr.ReconcileRotation(context.Background()); out.State != RotationFailed {
		t.Fatalf("4th attempt: %+v", out)
	}
	if len(srv.posts) != 6 {
		t.Fatalf("4th attempt POSTed: %d", len(srv.posts))
	}
	// Wire budget exhausted with mint budget left: no POST.
	creds2, clk2 := s3Creds(t)
	srv2 := &s3Server{t: t, clk: clk2, respond: srv.respond}
	tr2 := newReconcileTransport(t, creds2, srv2)
	s3SetRot(t, creds2, &Rotation{ID: strings.Repeat("B", 43), StartedAt: s3T0, Deadline: s3T0 + 90,
		MintAttempts: 2, WirePosts: 6, NextAt: s3T0 + 45})
	clk2.set(s3T0 + 45)
	if out, _ := tr2.ReconcileRotation(context.Background()); out.State != RotationFailed || len(srv2.posts) != 0 {
		t.Fatalf("wire budget: %+v posts %d", out, len(srv2.posts))
	}
	// Wire 5 + nonce challenge: the 2nd POST of the attempt is refused.
	creds3, clk3 := s3Creds(t)
	srv3 := &s3Server{t: t, clk: clk3, respond: func(int, *http.Request) (*http.Response, error) { return challenge(), nil }}
	tr3 := newReconcileTransport(t, creds3, srv3)
	s3SetRot(t, creds3, &Rotation{ID: strings.Repeat("C", 43), StartedAt: s3T0, Deadline: s3T0 + 90,
		MintAttempts: 2, WirePosts: 5, NextAt: s3T0 + 45})
	clk3.set(s3T0 + 45)
	if out, _ := tr3.ReconcileRotation(context.Background()); out.State != RotationAmbiguous || len(srv3.posts) != 1 {
		t.Fatalf("wire 5 + challenge: %+v posts %d", out, len(srv3.posts))
	}
	if r, _ := s3Rot(t, creds3); r.WirePosts != 6 || r.MintAttempts != 3 {
		t.Fatalf("wire 5 + challenge rot %+v", r)
	}
}

// A7: definite rejections fail the rotation (token_rotation_failed ->
// run_recover) without ready and without a new key; other statuses and
// a timeout stay ambiguous.
func TestF1S3DefiniteVersusAmbiguous(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
		code   string
	}{
		{"invalid_grant", 400, `{"error":"invalid_grant"}`, RotationFailed, RotationFailInvalidGrant},
		{"node_removed", 403, `{"error":"node_removed"}`, "removed", NodeRemovedCode},
		{"node_removed_401", 401, `{"error":"node_removed"}`, "removed", NodeRemovedCode},
		{"device_revoked", 403, `{"error":"device_revoked"}`, RotationAmbiguous, DeviceRevokedCode},
		{"device_revoked_401", 401, `{"error":"device_revoked"}`, RotationAmbiguous, DeviceRevokedCode},
		{"device_expired", 401, `{"error":"device_expired"}`, RotationAmbiguous, DeviceExpiredCode},
		{"license_inactive", 403, `{"error":"license_inactive"}`, RotationAmbiguous, LicenseInactiveCode},
		{"binding_changed", 403, `{"error":"binding_changed"}`, RotationFailed, RotationFailBinding},
		{"server_error", 500, `{"error":"server_error"}`, RotationAmbiguous, ""},
		{"invalid_dpop_proof", 400, `{"error":"invalid_dpop_proof"}`, RotationAmbiguous, ""},
		{"invalid_grant_with_extra", 400, `{"error":"invalid_grant","x":1}`, RotationAmbiguous, ""},
		{"timeout", 0, "", RotationAmbiguous, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			creds, clk := s3Creds(t)
			keyBefore, _ := readRecord(t, creds).Str("private_key")
			accessBefore, _ := readRecord(t, creds).Str("access")
			srv := &s3Server{t: t, clk: clk, respond: func(_ int, r *http.Request) (*http.Response, error) {
				if tc.status == 0 {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				return jsonResp(tc.status, tc.body), nil
			}}
			tr := newReconcileTransport(t, creds, srv)
			tr.RotationContext = func(p context.Context, s int64) (context.Context, context.CancelFunc) {
				if tc.status == 0 {
					ctx, cancel := context.WithCancel(p)
					cancel()
					return ctx, cancel
				}
				return context.WithCancel(p)
			}
			if err := s3Start(t, creds, tr); err == nil {
				t.Fatal("rotation must not succeed")
			}
			if tc.want == "removed" {
				// node_removed is terminal (noderemoved.go).
				if _, err := os.Lstat(creds.Path); !os.IsNotExist(err) || !creds.NodeRemoved() {
					t.Fatalf("record not moved aside: %v marker %v", err, creds.NodeRemoved())
				}
				old, err := NewAgentCredentials(RemovedCredentialsPath(creds.Path), testOrigin, testSiteID, testBinding(), clk.now)
				if err != nil {
					t.Fatal(err)
				}
				rot, rec := s3Rot(t, old)
				if key, _ := rec.Str("private_key"); key != keyBefore || rot.Failed != RotationFailRevoked {
					t.Fatalf("kept record: key changed %v rot %+v", key != keyBefore, rot)
				}
				if _, err := tr.ReconcileRotation(context.Background()); err == nil {
					t.Fatal("no record: reconcile must report the missing file")
				}
				if out, err := tr.ResolveRotation(context.Background()); err != nil || out.State != ResolveNotEligible {
					t.Fatalf("resolve after removal: %+v %v", out, err)
				}
				if len(srv.posts) != 1 {
					t.Fatalf("posts after removal %d", len(srv.posts))
				}
				return
			}
			rot, rec := s3Rot(t, creds)
			key, _ := rec.Str("private_key")
			access, _ := rec.Str("access")
			if p, _ := rec.Str("phase"); p != "rotating" || key != keyBefore || access != accessBefore {
				t.Fatalf("phase %s key changed %v access changed %v", p, key != keyBefore, access != accessBefore)
			}
			out, err := tr.ReconcileRotation(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == RotationFailed {
				if rot.Failed != tc.code || out.State != RotationFailed || out.Code != tc.code {
					t.Fatalf("rot %+v out %+v", rot, out)
				}
			} else if rot.Failed != "" || out.State != RotationNotDue {
				t.Fatalf("ambiguous became %+v / %+v", rot, out)
			}
			if IsInactiveCode(tc.code) && (rot.NextAt != rot.Deadline || len(srv.posts) != 1 || creds.NodeRemoved()) {
				// no further mint in this window; the resolve takes over
				t.Fatalf("%s: rot %+v posts %d", tc.code, rot, len(srv.posts))
			}
		})
	}
}

// A8: a 200 is adopted only after the in-lock re-read: same rot.id,
// rotating, not failed, now < deadline. Success is ready with rot gone.
func TestF1S3AdoptionRecheck(t *testing.T) {
	newGrant := validTokensJSONAt(s3T0*1000+345000, "wi_at_"+strings.Repeat("n", 32), "wi_rt_"+strings.Repeat("m", 32))
	cases := []struct {
		name   string
		mutate func(t *testing.T, creds *AgentCredentials, clk *s3Clock)
		want   string
	}{
		{"ok", nil, RotationReady},
		{"rot_id_changed", func(t *testing.T, c *AgentCredentials, _ *s3Clock) {
			s3Overwrite(t, c, func(rec *Record) {
				r, _, _ := RotationOf(rec)
				r.ID = strings.Repeat("Z", 43)
				rec.Set("rot", r.record())
			})
		}, RotationDiscarded},
		{"failed_meanwhile", func(t *testing.T, c *AgentCredentials, _ *s3Clock) {
			s3Overwrite(t, c, func(rec *Record) {
				r, _, _ := RotationOf(rec)
				r.Failed = RotationFailWindowClosed
				rec.Set("rot", r.record())
			})
		}, RotationDiscarded},
		{"phase_not_rotating", func(t *testing.T, c *AgentCredentials, _ *s3Clock) {
			s3Overwrite(t, c, func(rec *Record) {
				rec.Pop("rot")
				rec.Set("phase", "new")
			})
		}, RotationDiscarded},
		{"deadline_passed_in_flight", func(t *testing.T, _ *AgentCredentials, clk *s3Clock) {
			clk.set(s3T0 + 45 + 46)
		}, RotationFailed},
		{"deadline_exactly", func(t *testing.T, _ *AgentCredentials, clk *s3Clock) {
			clk.set(s3T0 + 90)
		}, RotationFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			creds, clk := s3Creds(t)
			s3SetRot(t, creds, &Rotation{ID: strings.Repeat("A", 43), StartedAt: s3T0, Deadline: s3T0 + 90,
				MintAttempts: 2, WirePosts: 2, NextAt: s3T0 + 45})
			clk.set(s3T0 + 45)
			srv := &s3Server{t: t, clk: clk}
			srv.respond = func(int, *http.Request) (*http.Response, error) {
				if tc.mutate != nil {
					tc.mutate(t, creds, clk)
				}
				return jsonResp(200, newGrant), nil
			}
			tr := newReconcileTransport(t, creds, srv)
			out, err := tr.ReconcileRotation(context.Background())
			if err != nil || out.State != tc.want {
				t.Fatalf("out %+v %v, want %s", out, err, tc.want)
			}
			rec := readRecord(t, creds)
			access, _ := rec.Str("access")
			phase, _ := rec.Str("phase")
			switch tc.want {
			case RotationReady:
				if phase != "ready" || rec.Has("rot") || access != "wi_at_"+strings.Repeat("n", 32) {
					t.Fatalf("adopted: %s rot=%v %s", phase, rec.Has("rot"), access)
				}
			default:
				if phase == "ready" || access == "wi_at_"+strings.Repeat("n", 32) {
					t.Fatalf("discarded response was adopted: %s %s", phase, access)
				}
				if tc.want == RotationFailed {
					r, _, _ := RotationOf(rec)
					if r == nil || r.Failed != RotationFailWindowClosed {
						t.Fatalf("rot %+v", r)
					}
				}
			}
		})
	}
}

// s3Overwrite rewrites the record out of band (another writer while the
// request is in flight; Write itself takes no lock).
func s3Overwrite(t *testing.T, creds *AgentCredentials, mutate func(*Record)) {
	t.Helper()
	rec, err := creds.Read()
	if err != nil {
		t.Fatal(err)
	}
	mutate(rec)
	if err := creds.Write(rec); err != nil {
		t.Fatal(err)
	}
}

// A9: a legacy rotating record without rot is never retried.
func TestF1S3LegacyRotatingUncovered(t *testing.T) {
	creds, clk := s3Creds(t)
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "rotating") })
	before, _ := os.ReadFile(creds.Path)
	srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) {
		return jsonResp(200, validTokensJSON()), nil
	}}
	tr := newReconcileTransport(t, creds, srv)
	for _, at := range []int64{0, 20, 45, 100} {
		clk.set(s3T0 + at)
		out, err := tr.ReconcileRotation(context.Background())
		if err != nil || out.State != RotationLegacy {
			t.Fatalf("legacy: %+v %v", out, err)
		}
	}
	after, _ := os.ReadFile(creds.Path)
	if len(srv.posts) != 0 || string(before) != string(after) {
		t.Fatalf("legacy touched: posts %d changed %v", len(srv.posts), string(before) != string(after))
	}
	// rot outside rotating is rejected by Read.
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "rotating") })
	creds2, _ := s3Creds(t)
	s3SetRot(t, creds2, &Rotation{ID: strings.Repeat("A", 43), StartedAt: s3T0, Deadline: s3T0 + 90, NextAt: s3T0})
	rec := readRecord(t, creds2)
	rec.Set("phase", "ready")
	if err := creds2.Locked(func() error { return creds2.Write(rec) }); err != nil {
		t.Fatal(err)
	}
	if _, err := creds2.Read(); err == nil {
		t.Fatal("rot on a ready record accepted")
	}
}

// Successful rotation via Send: 4-field request, ready, rot cleared,
// heartbeat sent right after with the new access.
func TestF1S3SendRotationSuccess(t *testing.T) {
	creds, clk := s3Creds(t)
	srv := &s3Server{t: t, clk: clk, respond: func(int, *http.Request) (*http.Response, error) {
		return jsonResp(200, validTokensJSON()), nil
	}}
	tr := newReconcileTransport(t, creds, srv)
	if err := s3Start(t, creds, tr); err != nil {
		t.Fatal(err)
	}
	rec := readRecord(t, creds)
	if p, _ := rec.Str("phase"); p != "ready" || rec.Has("rot") || srv.hb != 1 || len(srv.posts) != 1 ||
		srv.posts[0].keys != "grant_type,refresh_token,client_id,rotation_id" {
		t.Fatalf("phase %s rot %v hb %d posts %+v", p, rec.Has("rot"), srv.hb, srv.posts)
	}
	view, err := creds.View()
	if err != nil || view.Phase != "ready" || view.RotPresent || view.JKT == "" {
		t.Fatalf("view %+v %v", view, err)
	}
}

// R8 fractional-boundary adjacency: the remaining cap min(15,
// deadline-now-1) is judged at float64 precision and converted to whole
// seconds by floor, never rounded up.
func TestF1S3FractionalBudgetBoundary(t *testing.T) {
	cases := []struct {
		name    string
		offset  float64 // now - t0, deadline = t0+90
		allowed bool
		budget  int64
	}{
		{"remaining_2.000_allowed", 87, true, 2},
		{"remaining_2.001_allowed_floor2", 86.999, true, 2},
		{"remaining_2.5_floor2_not3", 86.5, true, 2},
		{"remaining_1.999_refused", 87.001, false, 0},
		{"remaining_1.5_refused", 87.5, false, 0},
		{"remaining_1.0_refused", 88, false, 0},
		{"remaining_15.5_capped15", 73.5, true, 15},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			creds, _ := s3Creds(t)
			s3SetRot(t, creds, &Rotation{ID: strings.Repeat("G", 43), StartedAt: s3T0, Deadline: s3T0 + 90, MintAttempts: 1, WirePosts: 1, NextAt: s3T0 + 20})
			now := float64(s3T0) + tc.offset
			creds.Clock = func() float64 { return now }
			posts, contexts := 0, 0
			var selected int64 = -1
			tr := newReconcileTransport(t, creds, roundTripFunc(func(*http.Request) (*http.Response, error) { posts++; return eofResp(), nil }))
			tr.RotationContext = func(p context.Context, s int64) (context.Context, context.CancelFunc) {
				contexts++
				selected = s
				return context.WithCancel(p)
			}
			out, err := tr.ReconcileRotation(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			after, _ := s3Rot(t, creds)
			if tc.allowed {
				if posts < 1 || contexts != 1 || selected != tc.budget || after.MintAttempts != 2 || after.WirePosts != int64(1+posts) || after.Failed != "" || out.State == RotationFailed {
					t.Fatalf("allowed: posts=%d contexts=%d budget=%d want %d state=%s mint=%d wire=%d failed=%q", posts, contexts, selected, tc.budget, out.State, after.MintAttempts, after.WirePosts, after.Failed)
				}
				return
			}
			if posts != 0 || contexts != 0 || out.State != RotationFailed || out.Code != RotationFailWindowClosed || after.MintAttempts != 1 || after.WirePosts != 1 || after.Failed != RotationFailWindowClosed {
				t.Fatalf("refused: posts=%d contexts=%d budget=%d state=%s code=%s mint=%d wire=%d failed=%q", posts, contexts, selected, out.State, out.Code, after.MintAttempts, after.WirePosts, after.Failed)
			}
		})
	}
}

// N2: normal recovery from a valid failed rotation drops rot in the same
// single durable write as phase=new and grant cleanup; a fault at that
// write leaves the old rotating record intact; Read and a fresh Initialize
// both accept the result; the strict Read gate still refuses rot outside
// rotating.
func TestF1S3RecoveryClearsFailedRotationAtomically(t *testing.T) {
	creds, clk := s3Creds(t)
	clk.set(s3T0 + 90)
	s3SetRot(t, creds, &Rotation{ID: strings.Repeat("R", 43), StartedAt: s3T0, Deadline: s3T0 + 90, MintAttempts: 3, WirePosts: 6, NextAt: s3T0 + 90, Failed: RotationFailWindowClosed})
	before, err := creds.Read()
	if err != nil {
		t.Fatalf("failed-rotation fixture refused: %v", err)
	}
	oldKey, _ := before.Str("private_key")
	oldRot, _ := before.Get("rot")
	base := creds.Random
	writes := 0
	failWrite := true
	creds.Random = func(n int) ([]byte, error) {
		if n == 12 { // temp-file suffix in Write: one per durable write
			writes++
			if failWrite {
				return nil, os.ErrDeadlineExceeded
			}
		}
		return base(n)
	}
	if err := creds.PrepareRecovery(); err == nil {
		t.Fatal("injected write fault not surfaced")
	}
	mid, err := creds.Read()
	if err != nil {
		t.Fatalf("record unreadable after faulted recovery: %v", err)
	}
	if p, _ := mid.Str("phase"); p != "rotating" || !mid.Has("rot") || !mid.Has("access") {
		t.Fatalf("faulted recovery partially applied: phase=%q rot=%v access=%v", p, mid.Has("rot"), mid.Has("access"))
	}
	failWrite, writes = false, 0
	if err := creds.PrepareRecovery(); err != nil {
		t.Fatalf("PrepareRecovery: %v", err)
	}
	if writes != 1 {
		t.Fatalf("recovery used %d durable writes, want exactly 1", writes)
	}
	after, err := creds.Read()
	if err != nil {
		t.Fatalf("recovered record refused by Read: %v", err)
	}
	phase, _ := after.Str("phase")
	recovery, _ := after.Bool("recovery")
	key, _ := after.Str("private_key")
	if phase != "new" || after.Has("rot") || after.Has("access") || after.Has("refresh") || after.Has("access_expires_at") || after.Has("request_id") || !recovery || key == oldKey {
		t.Fatalf("recovery record not clean: phase=%q rot=%v recovery=%v", phase, after.Has("rot"), recovery)
	}
	restarted, err := NewAgentCredentials(creds.Path, testOrigin, testSiteID, testBinding(), clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := restarted.Initialize(); err != nil || p != "new" {
		t.Fatalf("fresh Initialize after recovery: phase=%q err=%v", p, err)
	}
	// Synthetic file only: rot on a phase=new record is still refused.
	after.Set("rot", oldRot)
	raw, err := after.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(creds.Path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := creds.Read(); err == nil || !strings.Contains(err.Error(), "rotation record outside rotating") {
		t.Fatalf("strict Read gate relaxed: %v", err)
	}
}

// newReconcileTransport is newTestTransport with the #26 F1 opt-in
// (config rotation_reconcile=true): these S3 tests pin the rot-record
// path, which is no longer the default (Python's default is legacy).
func newReconcileTransport(t *testing.T, creds *AgentCredentials, rt http.RoundTripper) *AgentTransport {
	t.Helper()
	tr := newTestTransport(t, creds, rt)
	tr.RotationReconcile = true
	return tr
}
