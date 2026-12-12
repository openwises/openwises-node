package agent_test

// Dual-run differential bench (migration slice 5, M2 preparation).
//
// The Python generator go/fixtures/generate_agent_dualrun.py drove the
// REAL Python agent modules through stateful, multi-step scenarios and
// recorded go/fixtures/agent/dualrun_transcript.json. These tests
// replay the identical inputs through the Go ports - the recorded
// center byte stream for the handoff chain, symmetric mint-echo
// handlers for heartbeats, the same seeded credential files - and
// compare outcomes field by field: status objects, request sequences,
// poll outcomes, final credential records AND file bytes, journal
// watermarks, rotation outcomes, backoff delay sequences and
// telemetry summaries.
//
// Zero tolerance: every compared field is outcome-class (an
// accept/reject flip, a phase change, a different byte). Any mismatch
// is collected by the differ and fails the test with the full list;
// the known-difference list is empty by design - if a real divergence
// ever appears it must be registered in docs/agent-handoff.md first,
// not silently absorbed here.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/agent"
	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

// ------------------------------------------------------------------
// transcript types
// ------------------------------------------------------------------

type dualTranscript struct {
	Now     int64  `json:"now"`
	Origin  string `json:"origin"`
	SiteID  string `json:"site_id"`
	OwnerID string `json:"owner_id"`
	Binding struct {
		OwnerID    string `json:"owner_id"`
		OrderID    string `json:"order_id"`
		LicenseID  string `json:"license_id"`
		InstanceID string `json:"instance_id"`
	} `json:"binding"`
	BenchKid string `json:"bench_kid"`
	BenchJWK struct {
		X string `json:"x"`
		Y string `json:"y"`
	} `json:"bench_jwk"`
	StatusMatrix []struct {
		Case        string         `json:"case"`
		Status      map[string]any `json:"status"`
		Credentials string         `json:"credentials"`
	} `json:"status_matrix"`
	Chain struct {
		InitialCredentials string `json:"initial_credentials"`
		Begin              struct {
			RequestID string `json:"request_id"`
			State     string `json:"state"`
		} `json:"begin"`
		PollBefore string `json:"poll_before_confirm"`
		PollAfter  string `json:"poll_after_save"`
		Requests   []struct {
			Method    string  `json:"method"`
			Path      string  `json:"path"`
			GrantType *string `json:"grant_type"`
			Status    int     `json:"status"`
			Nonce     *string `json:"nonce"`
			Body      string  `json:"body"`
		} `json:"requests"`
		RecordAfter       map[string]any `json:"record_after"`
		CredentialsSHA256 string         `json:"credentials_sha256"`
	} `json:"chain"`
	Heartbeat struct {
		InitialCredentials string `json:"initial_credentials"`
		Accept             struct {
			First              hbOutcome      `json:"first"`
			JournalAfterFirst  map[string]any `json:"journal_after_first"`
			Second             hbOutcome      `json:"second"`
			JournalAfterSecond map[string]any `json:"journal_after_second"`
			Requests           []hbRequest    `json:"requests"`
		} `json:"accept"`
		WrongChallenge struct {
			Result       hbOutcome      `json:"result"`
			JournalAfter map[string]any `json:"journal_after"`
			Requests     []hbRequest    `json:"requests"`
		} `json:"wrong_challenge"`
	} `json:"heartbeat"`
	Rotation struct {
		OKInitial string `json:"ok_initial_credentials"`
		OK        struct {
			Receipt      string   `json:"receipt"`
			PhaseAfter   string   `json:"phase_after"`
			AccessAfter  string   `json:"access_after"`
			RefreshAfter string   `json:"refresh_after"`
			Calls        []string `json:"calls"`
			Responses    []struct {
				Path   string `json:"path"`
				Status int    `json:"status"`
				Body   string `json:"body"`
			} `json:"responses"`
			CredentialsSHA256 string `json:"credentials_sha256"`
		} `json:"ok"`
		AmbInitial string `json:"amb_initial_credentials"`
		Ambiguous  struct {
			First            string `json:"first"`
			PhaseAfterFirst  string `json:"phase_after_first"`
			Second           string `json:"second"`
			PhaseAfterSecond string `json:"phase_after_second"`
			TokenCalls       int    `json:"token_calls"`
		} `json:"ambiguous"`
	} `json:"rotation"`
	AgentLoop struct {
		SeqA loopOutcome `json:"seq_a"`
		SeqB loopOutcome `json:"seq_b"`
	} `json:"agent_loop"`
	Telemetry struct {
		Summary  map[string]any `json:"summary"`
		Reopened map[string]any `json:"reopened_summary"`
	} `json:"telemetry"`
}

type hbOutcome struct {
	State string         `json:"state"`
	Lease map[string]any `json:"lease"`
}

type hbRequest struct {
	Path         string `json:"path"`
	LastSequence int64  `json:"last_sequence"`
	ChallengeLen int    `json:"challenge_len"`
}

type loopOutcome struct {
	Delays     []float64 `json:"delays"`
	Accepted   int       `json:"accepted"`
	Failed     int       `json:"failed"`
	FinalState string    `json:"final_state"`
}

func loadTranscript(t *testing.T) *dualTranscript {
	t.Helper()
	raw, err := legacybrand.ReadFixture(filepath.Join("..", "..", "fixtures", "agent", "dualrun_transcript.json"))
	if err != nil {
		t.Fatalf("read transcript: %v", err)
	}
	var tr dualTranscript
	if err := json.Unmarshal(raw, &tr); err != nil {
		t.Fatalf("parse transcript: %v", err)
	}
	return &tr
}

// ------------------------------------------------------------------
// differ: zero tolerance, every field is outcome-class
// ------------------------------------------------------------------

type differ struct {
	count int
	diffs []string
}

func normJSON(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(err)
	}
	return out
}

func (d *differ) eq(path string, python, golang any) {
	d.count++
	p, g := normJSON(python), normJSON(golang)
	if !reflect.DeepEqual(p, g) {
		pj, _ := json.Marshal(p)
		gj, _ := json.Marshal(g)
		d.diffs = append(d.diffs,
			fmt.Sprintf("%s: python=%s go=%s [FLIP]", path, pj, gj))
	}
}

func (d *differ) done(t *testing.T, group string) {
	t.Helper()
	t.Logf("dual-run %s: %d comparisons, %d differences", group, d.count, len(d.diffs))
	if len(d.diffs) > 0 {
		t.Fatalf("dual-run %s differences (zero tolerance):\n%s",
			group, strings.Join(d.diffs, "\n"))
	}
}

// ------------------------------------------------------------------
// shared helpers
// ------------------------------------------------------------------

func (tr *dualTranscript) binding() *licensing.Binding {
	return &licensing.Binding{
		OwnerID: tr.Binding.OwnerID, OrderID: tr.Binding.OrderID,
		LicenseID: tr.Binding.LicenseID, InstanceID: tr.Binding.InstanceID,
	}
}

func (tr *dualTranscript) clock() func() float64 {
	return func() float64 { return float64(tr.Now) }
}

func (tr *dualTranscript) benchPublic(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	xb, err := base64.RawURLEncoding.DecodeString(tr.BenchJWK.X)
	if err != nil {
		t.Fatalf("bench jwk x: %v", err)
	}
	yb, err := base64.RawURLEncoding.DecodeString(tr.BenchJWK.Y)
	if err != nil {
		t.Fatalf("bench jwk y: %v", err)
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(),
		X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
}

func (tr *dualTranscript) benchTrust(t *testing.T) *licensing.ReceiptTrust {
	t.Helper()
	trust, err := licensing.NewReceiptTrust(tr.Origin,
		map[string]*ecdsa.PublicKey{tr.BenchKid: tr.benchPublic(t)})
	if err != nil {
		t.Fatalf("bench trust: %v", err)
	}
	return trust
}

// benchSigner derives the same fixed bench key the Python generator
// used (EC seed 0xBEEF01; synthetic, fixtures only).
func benchSigner() *ecdsa.PrivateKey {
	d := big.NewInt(0xBEEF01)
	x, y := elliptic.P256().ScalarBaseMult(d.Bytes())
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, D: d}
}

func seedCredentials(t *testing.T, dir, content string) (*connectivity.AgentCredentials, string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "credentials.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	tr := loadTranscript(t)
	creds, err := connectivity.NewAgentCredentials(
		path, tr.Origin, tr.SiteID, tr.binding(), tr.clock())
	if err != nil {
		t.Fatalf("open seeded credentials: %v", err)
	}
	return creds, path
}

func recordOf(t *testing.T, creds *connectivity.AgentCredentials) map[string]any {
	t.Helper()
	var rec *connectivity.Record
	err := creds.Locked(func() error {
		var err error
		rec, err = creds.Read()
		return err
	})
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal record: %v", err)
	}
	return out
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	raw, err := legacybrand.ReadFixture(path)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sha256sum(raw))
}

func sha256sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func leaseView(lease *licensing.Lease) map[string]any {
	if lease == nil {
		return nil
	}
	return map[string]any{
		"sequence": lease.Sequence, "revision": lease.Revision,
		"issued_at": lease.IssuedAt, "expires_at": lease.ExpiresAt,
		"entitlement_end":    lease.EntitlementEnd,
		"receipt_id":         lease.ReceiptID,
		"signature_verified": lease.SignatureVerified,
	}
}

func journalView(t *testing.T, journal *licensing.StateJournal, binding *licensing.Binding) map[string]any {
	t.Helper()
	state, err := journal.Load(binding)
	if err != nil {
		t.Fatalf("journal load: %v", err)
	}
	if state == nil {
		return nil
	}
	return map[string]any{
		"sequence": state.Sequence, "last_success_at": state.LastSuccessAt,
		"revision": state.Revision,
	}
}

// ------------------------------------------------------------------
// status matrix
// ------------------------------------------------------------------

func TestDualRunStatusMatrix(t *testing.T) {
	tr := loadTranscript(t)
	d := &differ{}
	for _, tc := range tr.StatusMatrix {
		dir := filepath.Join(t.TempDir(), "state")
		creds, _ := seedCredentials(t, dir, tc.Credentials)
		if tc.Case == "ready_with_journal" {
			journal, err := licensing.NewStateJournal(filepath.Join(dir, "heartbeat.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			token, err := licensing.IssueReceipt(
				benchSigner(), tr.BenchKid, tr.Origin, tr.binding(),
				tr.Now, 3, tr.Now+3600, 7,
				"bench-challenge-00000000000001", "receipt_bench_status")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := journal.RecordVerified(token, tr.benchTrust(t),
				tr.binding(), tr.Now, "bench-challenge-00000000000001"); err != nil {
				t.Fatalf("seed journal: %v", err)
			}
		}
		status, err := agent.ComputeLocalStatus(creds, dir)
		if err != nil {
			t.Fatalf("case %s: %v", tc.Case, err)
		}
		var got map[string]any
		if err := json.Unmarshal([]byte(status.StatusJSON()), &got); err != nil {
			t.Fatal(err)
		}
		d.eq("status_matrix."+tc.Case, tc.Status, got)
	}
	d.done(t, "status_matrix")
}

// ------------------------------------------------------------------
// handoff chain (recorded center byte stream replay)
// ------------------------------------------------------------------

type recordedRequest struct {
	method, path string
	grantType    *string
}

type replayRT struct {
	tr     *dualTranscript
	idx    int
	actual []recordedRequest
}

func (rt *replayRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.idx >= len(rt.tr.Chain.Requests) {
		return nil, fmt.Errorf("unexpected extra request %s %s", req.Method, req.URL.Path)
	}
	entry := rt.tr.Chain.Requests[rt.idx]
	rt.idx++
	var grant *string
	if req.Body != nil {
		raw, _ := io.ReadAll(req.Body)
		var parsed map[string]any
		if len(raw) > 0 && json.Unmarshal(raw, &parsed) == nil {
			if gv, ok := parsed["grant_type"].(string); ok {
				g := gv
				grant = &g
			}
		}
	}
	rt.actual = append(rt.actual, recordedRequest{req.Method, req.URL.Path, grant})
	header := make(http.Header)
	header.Set("Content-Type", "application/json")
	if entry.Nonce != nil {
		header.Set("dpop-nonce", *entry.Nonce)
	}
	return &http.Response{
		StatusCode:    entry.Status,
		Status:        fmt.Sprintf("%d", entry.Status),
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(entry.Body)),
		ContentLength: int64(len(entry.Body)),
		Request:       req,
	}, nil
}

func TestDualRunHandoffChain(t *testing.T) {
	tr := loadTranscript(t)
	d := &differ{}
	dir := filepath.Join(t.TempDir(), "state")
	creds, path := seedCredentials(t, dir, tr.Chain.InitialCredentials)
	rt := &replayRT{tr: tr}
	transport, err := connectivity.NewAgentTransport(creds, connectivity.TransportConfig{
		Enabled: true, RoundTripper: agent.WireRecRT(t, rt)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	begin, err := transport.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	d.eq("chain.begin", map[string]any{
		"request_id": tr.Chain.Begin.RequestID, "state": tr.Chain.Begin.State},
		map[string]any{"request_id": begin.RequestID, "state": begin.State})
	delivery := &connectivity.AuthorizationDelivery{Transport: transport}
	poll1, err := delivery.PollOnce(ctx)
	if err != nil {
		t.Fatalf("poll before confirm: %v", err)
	}
	d.eq("chain.poll_before_confirm", tr.Chain.PollBefore, poll1)
	poll2, err := delivery.PollOnce(ctx)
	if err != nil {
		t.Fatalf("poll after save: %v", err)
	}
	d.eq("chain.poll_after_save", tr.Chain.PollAfter, poll2)
	if len(rt.actual) != len(tr.Chain.Requests) {
		t.Fatalf("request count: python %d go %d", len(tr.Chain.Requests), len(rt.actual))
	}
	for i, want := range tr.Chain.Requests {
		got := rt.actual[i]
		d.eq(fmt.Sprintf("chain.requests[%d]", i),
			map[string]any{"method": want.Method, "path": want.Path, "grant_type": want.GrantType},
			map[string]any{"method": got.method, "path": got.path, "grant_type": got.grantType})
	}
	d.eq("chain.record_after", tr.Chain.RecordAfter, recordOf(t, creds))
	d.eq("chain.credentials_sha256", tr.Chain.CredentialsSHA256, fileSHA256(t, path))
	d.done(t, "handoff_chain")
}

// ------------------------------------------------------------------
// heartbeat (symmetric mint-echo handlers)
// ------------------------------------------------------------------

type mintRT struct {
	tr       *dualTranscript
	wrong    bool
	requests []hbRequest
}

func (rt *mintRT) RoundTrip(req *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(req.Body)
	var payload struct {
		ChallengeID  string `json:"challenge_id"`
		LastSequence int64  `json:"last_sequence"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	rt.requests = append(rt.requests, hbRequest{
		Path: req.URL.Path, LastSequence: payload.LastSequence,
		ChallengeLen: len(payload.ChallengeID)})
	seq := payload.LastSequence + 1
	challenge := payload.ChallengeID
	if rt.wrong {
		challenge = "wrong-challenge-0000000000000x"
	}
	token, err := licensing.IssueReceipt(
		benchSigner(), rt.tr.BenchKid, rt.tr.Origin, rt.tr.binding(),
		rt.tr.Now, 3, rt.tr.Now+3600, seq, challenge,
		fmt.Sprintf("receipt_%08d", seq))
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]any{"schema_version": 1, "receipt": token})
	header := make(http.Header)
	header.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: 200, Status: "200", Header: header,
		Body: io.NopCloser(strings.NewReader(string(body))), Request: req,
	}, nil
}

func heartbeatRun(t *testing.T, tr *dualTranscript, wrong bool) (
	*licensing.HeartbeatClient, *licensing.StateJournal, *mintRT) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	creds, _ := seedCredentials(t, dir, tr.Heartbeat.InitialCredentials)
	rt := &mintRT{tr: tr, wrong: wrong}
	transport, err := connectivity.NewAgentTransport(creds, connectivity.TransportConfig{
		Enabled: true, RoundTripper: agent.WireRecRT(t, rt)})
	if err != nil {
		t.Fatal(err)
	}
	journal, err := licensing.NewStateJournal(filepath.Join(dir, "heartbeat.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := transport.HeartbeatClient(tr.benchTrust(t), journal)
	if err != nil {
		t.Fatal(err)
	}
	return client, journal, rt
}

func TestDualRunHeartbeat(t *testing.T) {
	tr := loadTranscript(t)
	d := &differ{}
	ctx := context.Background()

	client, journal, rt := heartbeatRun(t, tr, false)
	r1 := client.Refresh(ctx)
	d.eq("heartbeat.accept.first", tr.Heartbeat.Accept.First,
		hbOutcome{r1.State, leaseView(r1.Lease)})
	d.eq("heartbeat.accept.journal_after_first",
		tr.Heartbeat.Accept.JournalAfterFirst, journalView(t, journal, tr.binding()))
	r2 := client.Refresh(ctx)
	d.eq("heartbeat.accept.second", tr.Heartbeat.Accept.Second,
		hbOutcome{r2.State, leaseView(r2.Lease)})
	d.eq("heartbeat.accept.journal_after_second",
		tr.Heartbeat.Accept.JournalAfterSecond, journalView(t, journal, tr.binding()))
	d.eq("heartbeat.accept.requests", tr.Heartbeat.Accept.Requests, rt.requests)

	client2, journal2, rt2 := heartbeatRun(t, tr, true)
	r := client2.Refresh(ctx)
	d.eq("heartbeat.wrong_challenge.result", tr.Heartbeat.WrongChallenge.Result,
		hbOutcome{r.State, leaseView(r.Lease)})
	d.eq("heartbeat.wrong_challenge.journal_after",
		tr.Heartbeat.WrongChallenge.JournalAfter, journalView(t, journal2, tr.binding()))
	d.eq("heartbeat.wrong_challenge.requests",
		tr.Heartbeat.WrongChallenge.Requests, rt2.requests)
	d.done(t, "heartbeat")
}

// ------------------------------------------------------------------
// rotation
// ------------------------------------------------------------------

type scriptedRT struct {
	responses map[string][]struct {
		status int
		body   string
	}
	calls []string
}

func (rt *scriptedRT) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.calls = append(rt.calls, req.URL.Path)
	queue := rt.responses[req.URL.Path]
	if len(queue) == 0 {
		return nil, fmt.Errorf("no scripted response for %s", req.URL.Path)
	}
	next := queue[0]
	rt.responses[req.URL.Path] = queue[1:]
	header := make(http.Header)
	header.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: next.status, Status: fmt.Sprintf("%d", next.status),
		Header: header,
		Body:   io.NopCloser(strings.NewReader(next.body)), Request: req,
	}, nil
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "bench simulated timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

type timeoutRT struct{ tokenCalls int }

func (rt *timeoutRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == licensing.TokenPath {
		rt.tokenCalls++
		return nil, timeoutError{}
	}
	header := make(http.Header)
	header.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: 404, Status: "404", Header: header,
		Body:    io.NopCloser(strings.NewReader(`{"error":"not_found"}`)),
		Request: req,
	}, nil
}

func sendOutcome(transport *connectivity.AgentTransport) string {
	headers, err := transport.Headers("POST", transport.Origin+licensing.HeartbeatPath)
	if err != nil {
		return "error"
	}
	payload := licensing.HeartbeatPayload{
		SchemaVersion: 1, InstanceID: "instance-A",
		ChallengeID: strings.Repeat("a", 32), LastSequence: 0}
	if _, err := transport.Send(context.Background(), payload, headers); err != nil {
		return "error"
	}
	return "ok"
}

func TestDualRunRotation(t *testing.T) {
	tr := loadTranscript(t)
	d := &differ{}

	dir := filepath.Join(t.TempDir(), "state")
	creds, path := seedCredentials(t, dir, tr.Rotation.OKInitial)
	rt := &scriptedRT{responses: map[string][]struct {
		status int
		body   string
	}{}}
	for _, resp := range tr.Rotation.OK.Responses {
		rt.responses[resp.Path] = append(rt.responses[resp.Path],
			struct {
				status int
				body   string
			}{resp.Status, resp.Body})
	}
	transport, err := connectivity.NewAgentTransport(creds, connectivity.TransportConfig{
		Enabled: true, RoundTripper: agent.WireRecRT(t, rt)})
	if err != nil {
		t.Fatal(err)
	}
	headers, err := transport.Headers("POST", tr.Origin+licensing.HeartbeatPath)
	if err != nil {
		t.Fatal(err)
	}
	payload := licensing.HeartbeatPayload{
		SchemaVersion: 1, InstanceID: "instance-A",
		ChallengeID: strings.Repeat("a", 32), LastSequence: 0}
	receipt, err := transport.Send(context.Background(), payload, headers)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	d.eq("rotation.ok.receipt", tr.Rotation.OK.Receipt, receipt)
	record := recordOf(t, creds)
	d.eq("rotation.ok.phase_after", tr.Rotation.OK.PhaseAfter, record["phase"])
	d.eq("rotation.ok.access_after", tr.Rotation.OK.AccessAfter, record["access"])
	d.eq("rotation.ok.refresh_after", tr.Rotation.OK.RefreshAfter, record["refresh"])
	d.eq("rotation.ok.calls", tr.Rotation.OK.Calls, rt.calls)
	d.eq("rotation.ok.credentials_sha256",
		tr.Rotation.OK.CredentialsSHA256, fileSHA256(t, path))

	dir2 := filepath.Join(t.TempDir(), "state")
	creds2, _ := seedCredentials(t, dir2, tr.Rotation.AmbInitial)
	rt2 := &timeoutRT{}
	transport2, err := connectivity.NewAgentTransport(creds2, connectivity.TransportConfig{
		Enabled: true, RoundTripper: agent.WireRecRT(t, rt2)})
	if err != nil {
		t.Fatal(err)
	}
	first := sendOutcome(transport2)
	d.eq("rotation.ambiguous.first", tr.Rotation.Ambiguous.First, first)
	d.eq("rotation.ambiguous.phase_after_first",
		tr.Rotation.Ambiguous.PhaseAfterFirst, recordOf(t, creds2)["phase"])
	second := sendOutcome(transport2)
	d.eq("rotation.ambiguous.second", tr.Rotation.Ambiguous.Second, second)
	d.eq("rotation.ambiguous.phase_after_second",
		tr.Rotation.Ambiguous.PhaseAfterSecond, recordOf(t, creds2)["phase"])
	d.eq("rotation.ambiguous.token_calls",
		tr.Rotation.Ambiguous.TokenCalls, rt2.tokenCalls)
	d.done(t, "rotation")
}

// ------------------------------------------------------------------
// agent loop
// ------------------------------------------------------------------

type seqRefresher struct {
	states []string
	idx    int
}

func (s *seqRefresher) Refresh(context.Context) licensing.RefreshResult {
	state := s.states[s.idx]
	s.idx++
	return licensing.RefreshResult{State: state}
}

func runLoopBench(states []string, interval float64, randValues []float64, stopAfter int) loopOutcome {
	refresher := &seqRefresher{states: states}
	var delays []float64
	stop := make(chan struct{})
	wait := func(_ <-chan struct{}, seconds float64) bool {
		delays = append(delays, seconds)
		if len(delays) >= stopAfter {
			select {
			case <-stop:
			default:
				close(stop)
			}
			return true
		}
		return false
	}
	randIdx := 0
	randFunc := func() float64 {
		v := randValues[randIdx]
		randIdx++
		return v
	}
	ag, err := agent.NewLicenseHeartbeatAgent(
		func() (agent.HeartbeatRefresher, error) { return refresher, nil },
		true, interval, nil, wait, randFunc, nil)
	if err != nil {
		panic(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	final, err := ag.Run(ctx, stop)
	if err != nil {
		panic(err)
	}
	return loopOutcome{Delays: delays, Accepted: final.Accepted,
		Failed: final.Failed, FinalState: final.State}
}

func TestDualRunAgentLoop(t *testing.T) {
	tr := loadTranscript(t)
	d := &differ{}
	gotA := runLoopBench(
		[]string{"failed", "failed", "failed", "failed", "accepted", "failed"},
		90, []float64{0.5, 0.5, 0.5, 0.5, 0.5, 0.5}, 6)
	d.eq("agent_loop.seq_a", tr.AgentLoop.SeqA, gotA)
	gotB := runLoopBench(
		[]string{"failed", "failed", "accepted", "failed"},
		240, []float64{0.0, 1.0, 0.25, 0.5, 0.75}, 4)
	d.eq("agent_loop.seq_b", tr.AgentLoop.SeqB, gotB)
	d.done(t, "agent_loop")
}

// ------------------------------------------------------------------
// telemetry
// ------------------------------------------------------------------

func summaryView(s agent.TelemetrySummary) map[string]any {
	ptr := func(p *string) any {
		if p == nil {
			return nil
		}
		return *p
	}
	steps := map[string]any{}
	for k, v := range s.StepsMs {
		steps[k] = v
	}
	return map[string]any{
		"heartbeat_accepted":  s.HeartbeatAccepted,
		"heartbeat_failed":    s.HeartbeatFailed,
		"heartbeat_state":     ptr(s.HeartbeatState),
		"reporter_state":      ptr(s.ReporterState),
		"last_error_category": ptr(s.LastErrorCategory),
		"steps_ms":            steps,
	}
}

func TestDualRunTelemetry(t *testing.T) {
	tr := loadTranscript(t)
	d := &differ{}
	path := filepath.Join(t.TempDir(), "agent-telemetry.sqlite")
	tele, err := agent.NewTelemetry(path, tr.clock())
	if err != nil {
		t.Fatal(err)
	}
	tele.RecordHeartbeat("accepted")
	tele.RecordHeartbeat("accepted")
	tele.RecordHeartbeat("failed")
	tele.RecordReporter("reported", "ConnectionError")
	tele.RecordStep("report", 0.25)
	tele.RecordStep("connector", 1.5)
	d.eq("telemetry.summary", tr.Telemetry.Summary, summaryView(tele.Summary()))
	if err := tele.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := agent.NewTelemetry(path, tr.clock())
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	d.eq("telemetry.reopened", tr.Telemetry.Reopened, summaryView(reopened.Summary()))
	d.done(t, "telemetry")
}
