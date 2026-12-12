package connectivity

// #26 agent self-recovery with fakes: synthetic credentials, fake clock,
// fake RoundTripper. The real-center assembly lives in
// internal/licensing/selfrecovery_agent_assembly_test.go.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

var srWM = Watermark{Sequence: 7, ReceiptID: "receipt_00000000000000000000000000000007"}

func srWatermark() (Watermark, error) { return srWM, nil }

// srStuck: a legacy rotating record (the pilot node incident shape after the
// legacy refresh failed): phase rotating, no rot, old tokens kept.
func srStuck(t *testing.T) (*AgentCredentials, *s3Clock) {
	t.Helper()
	creds, clk := s3Creds(t)
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "rotating") })
	return creds, clk
}

type srServer struct {
	t       *testing.T
	posts   []map[string]any
	proofs  []string
	auth    []string
	onPost  func(n int)
	respond func(n int) *http.Response
}

func (s *srServer) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != licensing.TokenPath {
		s.t.Errorf("unexpected path %s", r.URL.Path)
		return jsonResp(500, `{}`), nil
	}
	s.posts = append(s.posts, s3Body(s.t, r))
	s.proofs = append(s.proofs, r.Header.Get("DPoP"))
	s.auth = append(s.auth, r.Header.Get("Authorization"))
	if s.onPost != nil {
		s.onPost(len(s.posts))
	}
	return s.respond(len(s.posts)), nil
}

func srGrant() *http.Response {
	return jsonResp(200, validTokensJSONAt(s3T0*1000+300000,
		"wi_at_"+strings.Repeat("n", 40), "wi_rt_"+strings.Repeat("m", 40)))
}

func srState(t *testing.T, creds *AgentCredentials) *selfRecoveryState {
	t.Helper()
	st, err := creds.readSelfRecoveryState()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func srClaims(t *testing.T, proof string) map[string]any {
	t.Helper()
	parts := strings.Split(proof, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSelfRecoverySuccessAdoptsAndBindsStatement(t *testing.T) {
	creds, _ := srStuck(t)
	srv := &srServer{t: t, respond: func(int) *http.Response { return srGrant() }}
	// The attempt is counted durably BEFORE any byte leaves.
	srv.onPost = func(int) {
		if st := srState(t, creds); st.Attempts != 1 || st.NextAt != s3T0+SelfRecoveryBackoff[0] || st.Last != "sent" {
			t.Errorf("state at POST time %+v", st)
		}
	}
	tr := newTestTransport(t, creds, srv)
	out, err := tr.SelfRecover(context.Background(), SelfRecoveryOn, srWatermark)
	if err != nil || out.State != SelfRecoveryRecovered {
		t.Fatalf("outcome %+v %v", out, err)
	}
	if len(srv.posts) != 1 {
		t.Fatalf("posts %d", len(srv.posts))
	}
	body := srv.posts[0]
	if len(body) != 5 || body["grant_type"] != identity.SelfRecoveryGrantType ||
		body["client_id"] != identity.RenamedInstanceClientID || body["instance_id"] != "instance-A" ||
		body["sequence"] != float64(7) || body["receipt_id"] != srWM.ReceiptID {
		t.Fatalf("body %v", body)
	}
	if srv.auth[0] != "" {
		t.Fatal("self-recovery must not send an Authorization header")
	}
	sum := sha256.Sum256([]byte(identity.SelfRecoveryStatement(testOrigin, testSiteID, "instance-A", 7, srWM.ReceiptID)))
	if srClaims(t, srv.proofs[0])["ath"] != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatal("proof ath does not bind the statement")
	}
	rec := readRecord(t, creds)
	if p, _ := rec.Str("phase"); p != "ready" || rec.Has("rot") {
		t.Fatalf("phase %s rot %v", p, rec.Has("rot"))
	}
	if a, _ := rec.Str("access"); a != "wi_at_"+strings.Repeat("n", 40) {
		t.Fatal("new access not adopted")
	}
	if st := srState(t, creds); st.Attempts != 0 || st.Last != SelfRecoveryRecovered || st.Halted {
		t.Fatalf("state after success %+v", st)
	}
}

func TestSelfRecoveryDryRunTouchesNothing(t *testing.T) {
	creds, _ := srStuck(t)
	before, _ := os.ReadFile(creds.Path)
	srv := &srServer{t: t, respond: func(int) *http.Response { return srGrant() }}
	tr := newTestTransport(t, creds, srv)
	out, err := tr.SelfRecover(context.Background(), SelfRecoveryDryRun, srWatermark)
	if err != nil || out.State != SelfRecoveryWould || out.Code != "legacy_rotating" {
		t.Fatalf("outcome %+v %v", out, err)
	}
	after, _ := os.ReadFile(creds.Path)
	if len(srv.posts) != 0 || string(before) != string(after) {
		t.Fatal("dry run sent or wrote")
	}
	if _, err := os.Lstat(SelfRecoveryStatePath(creds.Path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dry run created the state file")
	}
}

func TestSelfRecoveryDisabledAndNotEligible(t *testing.T) {
	srv := &srServer{t: t, respond: func(int) *http.Response { return srGrant() }}
	creds, _ := srStuck(t)
	tr := newTestTransport(t, creds, srv)
	if out, _ := tr.SelfRecover(context.Background(), SelfRecoveryOff, srWatermark); out.State != SelfRecoveryDisabled {
		t.Fatalf("off: %+v", out)
	}
	tr.DisableRotation = true
	if out, _ := tr.SelfRecover(context.Background(), SelfRecoveryOn, srWatermark); out.State != SelfRecoveryDisabled {
		t.Fatalf("no-rotate: %+v", out)
	}
	// Ready record: nothing to recover.
	ready, _ := s3Creds(t)
	trReady := newTestTransport(t, ready, srv)
	if out, _ := trReady.SelfRecover(context.Background(), SelfRecoveryOn, srWatermark); out.State != SelfRecoveryNotEligible {
		t.Fatalf("ready: %+v", out)
	}
	// A rot record inside its window belongs to the RotationScheduler.
	open, clk := s3Creds(t)
	setRecord(t, open, func(rec *Record) {
		if _, err := open.BeginRotation(rec); err != nil {
			t.Fatal(err)
		}
	})
	trOpen := newTestTransport(t, open, srv)
	if out, _ := trOpen.SelfRecover(context.Background(), SelfRecoveryOn, srWatermark); out.State != SelfRecoveryNotEligible || out.Code != "rotation_window_open" {
		t.Fatalf("open window: %+v", out)
	}
	// Past its deadline (never marked failed) it is eligible.
	clk.set(s3T0 + RotationDeadlineSeconds)
	if out, _ := trOpen.SelfRecover(context.Background(), SelfRecoveryDryRun, srWatermark); out.State != SelfRecoveryWould || out.Code != "rotation_window_closed" {
		t.Fatalf("closed window: %+v", out)
	}
	if len(srv.posts) != 0 {
		t.Fatal("posted")
	}
}

func TestSelfRecoveryTerminalRefusalHaltsForThisKey(t *testing.T) {
	creds, clk := srStuck(t)
	srv := &srServer{t: t, respond: func(int) *http.Response { return jsonResp(401, `{"error":"device_revoked"}`) }}
	tr := newTestTransport(t, creds, srv)
	out, _ := tr.SelfRecover(context.Background(), SelfRecoveryOn, srWatermark)
	if out.State != SelfRecoveryOwnerRequired || out.Code != "device_revoked" {
		t.Fatalf("outcome %+v", out)
	}
	clk.set(s3T0 + 10*3600)
	out, _ = tr.SelfRecover(context.Background(), SelfRecoveryOn, srWatermark)
	if out.State != SelfRecoveryOwnerRequired || len(srv.posts) != 1 {
		t.Fatalf("halted key retried: %+v posts %d", out, len(srv.posts))
	}
	if p := readPhase(t, creds); p != "rotating" {
		t.Fatalf("phase %s: a refusal must leave credentials as they were", p)
	}
	// The owner path (recover) replaces the key: a fresh history.
	if err := creds.PrepareRecovery(); err != nil {
		t.Fatal(err)
	}
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "rotating") })
	if out, err := tr.SelfRecover(context.Background(), SelfRecoveryDryRun, srWatermark); err != nil || out.State != SelfRecoveryWould {
		t.Fatalf("new key still halted: %+v %v", out, err)
	}
}

func TestSelfRecoveryRetryBackoffAndAmbiguous(t *testing.T) {
	creds, clk := srStuck(t)
	n := 0
	srv := &srServer{t: t}
	srv.respond = func(int) *http.Response {
		n++
		if n == 1 {
			return jsonResp(429, `{"error":"slow_down"}`)
		}
		return srGrant()
	}
	tr := newTestTransport(t, creds, srv)
	ctx := context.Background()
	out, _ := tr.SelfRecover(ctx, SelfRecoveryOn, srWatermark)
	if out.State != SelfRecoveryRetry || out.Code != "slow_down" || out.NextAt != s3T0+SelfRecoveryBackoff[0] {
		t.Fatalf("first %+v", out)
	}
	clk.set(s3T0 + SelfRecoveryBackoff[0] - 1)
	if out, _ := tr.SelfRecover(ctx, SelfRecoveryOn, srWatermark); out.State != SelfRecoveryNotDue || len(srv.posts) != 1 {
		t.Fatalf("inside window %+v", out)
	}
	clk.set(s3T0 + SelfRecoveryBackoff[0])
	if out, err := tr.SelfRecover(ctx, SelfRecoveryOn, srWatermark); out.State != SelfRecoveryRecovered {
		t.Fatalf("second %+v %v", out, err)
	}
}

// A lost response (connection dropped after the request was written) is
// ambiguous: never ready, never a new key, retried next window.
func TestSelfRecoveryLostResponseStaysRotating(t *testing.T) {
	creds, _ := srStuck(t)
	tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: s3ErrBody{}}, nil
	}))
	out, _ := tr.SelfRecover(context.Background(), SelfRecoveryOn, srWatermark)
	if out.State != SelfRecoveryRetry || out.Code != "ambiguous" {
		t.Fatalf("outcome %+v", out)
	}
	rec := readRecord(t, creds)
	if p, _ := rec.Str("phase"); p != "rotating" {
		t.Fatalf("phase %s", p)
	}
	if k, _ := rec.Str("private_key"); k == "" {
		t.Fatal("key lost")
	}
}

func TestSelfRecoveryOldCenterInvalidRequestWaitsLongest(t *testing.T) {
	creds, _ := srStuck(t)
	srv := &srServer{t: t, respond: func(int) *http.Response { return jsonResp(400, `{"error":"invalid_request"}`) }}
	tr := newTestTransport(t, creds, srv)
	out, _ := tr.SelfRecover(context.Background(), SelfRecoveryOn, srWatermark)
	last := SelfRecoveryBackoff[len(SelfRecoveryBackoff)-1]
	if out.State != SelfRecoveryRetry || out.NextAt != s3T0+last {
		t.Fatalf("outcome %+v", out)
	}
	if srState(t, creds).Halted {
		t.Fatal("an old center must not halt self-recovery")
	}
}

func TestSelfRecoveryStateFileStrict(t *testing.T) {
	creds, _ := srStuck(t)
	path := SelfRecoveryStatePath(creds.Path)
	if err := os.WriteFile(path, []byte(`{"version":1,"jkt":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tr := newTestTransport(t, creds, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("must not send with a corrupt state file")
		return nil, nil
	}))
	if _, err := tr.SelfRecover(context.Background(), SelfRecoveryOn, srWatermark); !errors.Is(err, ErrCredentials) {
		t.Fatalf("corrupt state accepted: %v", err)
	}
}

// s3ErrBody fails the body read like a connection lost mid-response.
type s3ErrBody struct{}

func (s3ErrBody) Read([]byte) (int, error) { return 0, errors.New("connection reset mid-body") }
func (s3ErrBody) Close() error             { return nil }
