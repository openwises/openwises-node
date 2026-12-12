package licensing

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func cannedResponse(status int, contentType, body string) *http.Response {
	header := http.Header{}
	if contentType != "" {
		header.Set("Content-Type", contentType)
	}
	return &http.Response{
		StatusCode:    status,
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

const hbOrigin = "https://license.example.invalid"

func hbHeaders() map[string]string {
	return map[string]string{"Authorization": "DPoP test-access", "DPoP": "test-proof"}
}

func hbPayload() HeartbeatPayload {
	return HeartbeatPayload{SchemaVersion: 1, InstanceID: "instance-1",
		ChallengeID: "challenge_00000001", LastSequence: 0}
}

func TestTransportConstructorValidation(t *testing.T) {
	if _, err := NewHttpsHeartbeatTransport("http://license.example.invalid", 3, nil); err == nil {
		t.Fatal("http origin accepted")
	}
	for _, timeout := range []float64{0, -1, 3.5} {
		if _, err := NewHttpsHeartbeatTransport(hbOrigin, timeout, nil); err == nil {
			t.Fatalf("timeout %v accepted", timeout)
		}
	}
	if _, err := NewHttpsHeartbeatTransport(hbOrigin, 3, nil); err != nil {
		t.Fatalf("timeout 3 rejected: %v", err)
	}
}

func TestTransportSendValidation(t *testing.T) {
	neverCalled := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("transport called with invalid input")
		return cannedResponse(200, "application/json", `{}`), nil
	})
	transport, err := NewHttpsHeartbeatTransport(hbOrigin, 3, neverCalled)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := transport.Send(ctx, hbPayload(), map[string]string{"Authorization": "DPoP x"}); err != ErrHeartbeat {
		t.Fatalf("missing DPoP header: %v", err)
	}
	bad := hbHeaders()
	bad["Authorization"] = "Bearer x"
	if _, err := transport.Send(ctx, hbPayload(), bad); err != ErrHeartbeat {
		t.Fatalf("bearer authorization: %v", err)
	}
	bad = hbHeaders()
	bad["DPoP"] = "line1\r\nline2"
	if _, err := transport.Send(ctx, hbPayload(), bad); err != ErrHeartbeat {
		t.Fatalf("CRLF header: %v", err)
	}
	payload := hbPayload()
	payload.SchemaVersion = 2
	if _, err := transport.Send(ctx, payload, hbHeaders()); err != ErrHeartbeat {
		t.Fatalf("schema 2 payload: %v", err)
	}
	payload = hbPayload()
	payload.ChallengeID = "short"
	if _, err := transport.Send(ctx, payload, hbHeaders()); err != ErrHeartbeat {
		t.Fatalf("bad challenge payload: %v", err)
	}
	payload = hbPayload()
	payload.LastSequence = -1
	if _, err := transport.Send(ctx, payload, hbHeaders()); err != ErrHeartbeat {
		t.Fatalf("negative sequence payload: %v", err)
	}
}

func TestTransportResponseContract(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name     string
		response *http.Response
		want     string
		wantErr  bool
	}{
		{"ok", cannedResponse(200, "application/json", `{"schema_version":1,"receipt":"tok"}`), "tok", false},
		{"ok_with_charset", cannedResponse(200, "application/json; charset=utf-8", `{"schema_version":1,"receipt":"tok"}`), "tok", false},
		{"status_500", cannedResponse(500, "application/json", `{}`), "", true},
		{"redirect", cannedResponse(302, "application/json", `{}`), "", true},
		{"wrong_content_type", cannedResponse(200, "text/plain", `{}`), "", true},
		{"extra_key", cannedResponse(200, "application/json", `{"schema_version":1,"receipt":"tok","x":1}`), "", true},
		{"schema_2", cannedResponse(200, "application/json", `{"schema_version":2,"receipt":"tok"}`), "", true},
		{"float_schema", cannedResponse(200, "application/json", `{"schema_version":1.0,"receipt":"tok"}`), "", true},
		{"receipt_too_long", cannedResponse(200, "application/json", `{"schema_version":1,"receipt":"`+strings.Repeat("r", 8193)+`"}`), "", true},
		{"body_too_large", cannedResponse(200, "application/json", strings.Repeat(" ", MaxResponseBytes+1)), "", true},
		{"dup_keys", cannedResponse(200, "application/json", `{"schema_version":1,"schema_version":1,"receipt":"tok"}`), "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodPost || req.URL.String() != hbOrigin+HeartbeatPath {
					t.Errorf("request = %s %s", req.Method, req.URL)
				}
				if req.Header.Get("Accept") != "application/json" {
					t.Errorf("accept = %q", req.Header.Get("Accept"))
				}
				return c.response, nil
			})
			transport, err := NewHttpsHeartbeatTransport(hbOrigin, 3, rt)
			if err != nil {
				t.Fatal(err)
			}
			got, err := transport.Send(ctx, hbPayload(), hbHeaders())
			if c.wantErr {
				if err != ErrHeartbeat {
					t.Fatalf("got %q err %v", got, err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %q err %v want %q", got, err, c.want)
			}
		})
	}
	gzipResp := cannedResponse(200, "application/json", `{"schema_version":1,"receipt":"tok"}`)
	gzipResp.Header.Set("Content-Encoding", "gzip")
	transport, err := NewHttpsHeartbeatTransport(hbOrigin, 3, roundTripFunc(
		func(*http.Request) (*http.Response, error) { return gzipResp, nil }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.Send(ctx, hbPayload(), hbHeaders()); err != ErrHeartbeat {
		t.Fatalf("gzip content-encoding: %v", err)
	}
}

// Client fixture: a mock authority behind the transport that mints real
// receipts, the Go analog of the httpx MockTransport handler in
// test_instance_enrollment.py::test_mock_http_heartbeat_auth_to_signed_client_cache_gate.
type hbClientFixture struct {
	journalFixture
	clock     *int64
	client    *HeartbeatClient
	transport *HttpsHeartbeatTransport
	auth      Authenticator
	mu        sync.Mutex
	issued    int
}

func newHBClientFixture(t *testing.T) *hbClientFixture {
	t.Helper()
	f := &hbClientFixture{journalFixture: newJournalFixture(t)}
	now := testNow
	f.clock = &now
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") == "" || req.Header.Get("DPoP") == "" {
			return cannedResponse(403, "application/json", `{}`), nil
		}
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		var payload struct {
			ChallengeID  string `json:"challenge_id"`
			LastSequence int64  `json:"last_sequence"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return cannedResponse(400, "application/json", `{}`), nil
		}
		f.mu.Lock()
		f.issued++
		seq := payload.LastSequence + 1
		token, err := IssueReceipt(f.key, "kid-1", hbOrigin, f.binding, *f.clock, 3,
			testNow+3600, seq, payload.ChallengeID, fmt.Sprintf("receipt_%08d", seq))
		f.mu.Unlock()
		if err != nil {
			return cannedResponse(500, "application/json", `{}`), nil
		}
		body, _ := json.Marshal(map[string]any{"schema_version": 1, "receipt": token})
		return cannedResponse(200, "application/json", string(body)), nil
	})
	transport, err := NewHttpsHeartbeatTransport(hbOrigin, 3, rt)
	if err != nil {
		t.Fatal(err)
	}
	f.transport = transport
	f.auth = func(method, target string) (map[string]string, error) {
		if method != "POST" || target != hbOrigin+HeartbeatPath {
			t.Errorf("authenticator called with %s %s", method, target)
		}
		return hbHeaders(), nil
	}
	counter := 0
	client, err := NewHeartbeatClient(f.binding, f.trust, f.journal, transport, f.auth, true,
		func() float64 { return float64(*f.clock) },
		func() string { counter++; return fmt.Sprintf("challenge_%08d", counter) })
	if err != nil {
		t.Fatal(err)
	}
	f.client = client
	return f
}

func (f *hbClientFixture) variant(t *testing.T, transport *HttpsHeartbeatTransport, auth Authenticator, enabled bool, factory func() string) *HeartbeatClient {
	t.Helper()
	c, err := NewHeartbeatClient(f.binding, f.trust, f.journal, transport, auth, enabled,
		func() float64 { return float64(*f.clock) }, factory)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestHeartbeatClientAcceptedFlow(t *testing.T) {
	f := newHBClientFixture(t)
	ctx := context.Background()
	result := f.client.Refresh(ctx)
	if result.State != "accepted" || result.Lease == nil || result.Lease.Sequence != 1 {
		t.Fatalf("first refresh = %+v", result)
	}
	// The signed client cache gate: the journal now allows ide.session.
	decision := f.journal.CheckVerified("ide.session", f.trust, f.binding, testNow, 3, testNow+3600, "active")
	if !decision.Allowed {
		t.Fatalf("cache gate = %+v", decision)
	}
	*f.clock++
	result = f.client.Refresh(ctx)
	if result.State != "accepted" || result.Lease == nil || result.Lease.Sequence != 2 {
		t.Fatalf("second refresh = %+v", result)
	}
}

func TestHeartbeatClientStates(t *testing.T) {
	f := newHBClientFixture(t)
	ctx := context.Background()

	if got := f.variant(t, f.transport, f.auth, false, nil).Refresh(ctx); got.State != "disabled" {
		t.Fatalf("disabled = %v", got)
	}
	if got := f.variant(t, nil, f.auth, true, nil).Refresh(ctx); got.State != "not_configured" {
		t.Fatalf("no transport = %v", got)
	}
	if got := f.variant(t, f.transport, nil, true, nil).Refresh(ctx); got.State != "not_configured" {
		t.Fatalf("no authenticator = %v", got)
	}
	badChallenge := f.variant(t, f.transport, f.auth, true, func() string { return "short" })
	if got := badChallenge.Refresh(ctx); got.State != "failed" {
		t.Fatalf("bad challenge = %v", got)
	}
	badAuth := f.variant(t, f.transport, func(string, string) (map[string]string, error) {
		return nil, fmt.Errorf("no credentials")
	}, true, nil)
	if got := badAuth.Refresh(ctx); got.State != "failed" {
		t.Fatalf("bad auth = %v", got)
	}
	// Busy: hold the client lock (same-package test access).
	f.client.mu.Lock()
	if got := f.client.Refresh(ctx); got.State != "busy" {
		t.Fatalf("busy = %v", got)
	}
	f.client.mu.Unlock()
	if got := f.client.Refresh(ctx); got.State != "accepted" {
		t.Fatalf("after unlock = %v", got)
	}
}

func TestHeartbeatClientConstructorGuards(t *testing.T) {
	f := newHBClientFixture(t)
	other, err := NewHttpsHeartbeatTransport("https://other.example.invalid", 3, roundTripFunc(
		func(*http.Request) (*http.Response, error) { return cannedResponse(200, "application/json", `{}`), nil }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewHeartbeatClient(f.binding, f.trust, f.journal, other, nil, false, nil, nil); err == nil {
		t.Fatal("origin mismatch accepted")
	}
	broken := &Binding{OwnerID: "", OrderID: "o", LicenseID: "l", InstanceID: "i"}
	if _, err := NewHeartbeatClient(broken, f.trust, f.journal, nil, nil, false, nil, nil); err == nil {
		t.Fatal("broken binding accepted")
	}
	if _, err := NewHeartbeatClient(f.binding, nil, f.journal, nil, nil, false, nil, nil); err == nil {
		t.Fatal("nil trust accepted")
	}
}
