// connectivity_test.go replays the Python golden fixtures in
// go/fixtures/connectivity/ against the Go port, and translates the
// pinned Python tests for credentials, handoff, transport and rotation.
// Fixture files are behavioral oracles (case names + outcomes); each
// test rebuilds the scenario with Go fakes and asserts the same outcome.
package connectivity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

const testOrigin = "https://license.example.invalid"
const testSiteID = "6d7b5f68-69d2-4d27-bb39-2d105a2143ca"
const testOwnerID = "00000000000000000000000000000001"
const testRequestID = "00000000-0000-0000-0000-000000000001"

func testBinding() *licensing.Binding {
	return &licensing.Binding{OwnerID: testOwnerID, OrderID: "order-A",
		LicenseID: "license-A", InstanceID: "instance-A"}
}

func testClock() func() float64 { return func() float64 { return 2000000000 } }

// newTestCreds builds initialized credentials in a 0700 state dir.
func newTestCreds(t *testing.T) *AgentCredentials {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	creds, err := NewAgentCredentials(filepath.Join(dir, "credentials.json"),
		testOrigin, testSiteID, testBinding(), testClock())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := creds.Initialize(); err != nil {
		t.Fatal(err)
	}
	return creds
}

func setRecord(t *testing.T, creds *AgentCredentials, mutate func(*Record)) {
	t.Helper()
	err := creds.Locked(func() error {
		rec, err := creds.Read()
		if err != nil {
			return err
		}
		mutate(rec)
		return creds.Write(rec)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func readRecord(t *testing.T, creds *AgentCredentials) *Record {
	t.Helper()
	var out *Record
	err := creds.Locked(func() error {
		rec, err := creds.Read()
		if err != nil {
			return err
		}
		out = rec
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func readPhase(t *testing.T, creds *AgentCredentials) string {
	t.Helper()
	phase, _ := readRecord(t, creds).Str("phase")
	return phase
}

func setPending(t *testing.T, creds *AgentCredentials) {
	t.Helper()
	setRecord(t, creds, func(rec *Record) {
		rec.Set("phase", "pending")
		rec.Set("request_id", testRequestID)
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(status int, body string) *http.Response {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	return &http.Response{StatusCode: status, Header: h,
		Body: io.NopCloser(strings.NewReader(body))}
}

func newTestTransport(t *testing.T, creds *AgentCredentials, rt http.RoundTripper) *AgentTransport {
	t.Helper()
	tr, err := NewAgentTransport(creds, TransportConfig{Enabled: true, RoundTripper: wireRecRT(t, rt)})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func mustParseRecord(t *testing.T, s string) *Record {
	t.Helper()
	parsed, err := ParseOrderedJSON([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := parsed.(*Record)
	if !ok {
		t.Fatalf("not a record: %s", s)
	}
	return rec
}

// validTokensJSON is a token grant valid at the fixed clock
// (now_ms 2000000000000, expiry now_ms+300000 at the boundary).
func validTokensJSON() string {
	return `{"site":"https://license.example.invalid",` +
		`"site_id":"6d7b5f68-69d2-4d27-bb39-2d105a2143ca",` +
		`"subject":"00000000000000000000000000000001","token_type":"DPoP",` +
		`"access_token":"wi_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
		`"refresh_token":"wi_rt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",` +
		`"expires_at":2000000300000,"scope":["license:heartbeat"]}`
}

func decodeJWT(t *testing.T, token string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %s", token)
	}
	decode := func(s string) map[string]any {
		raw, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	return decode(parts[0]), decode(parts[1])
}

// --- credentials golden: byte-identical record, proof shape, whitelist ---

const fixturePrivateKeyPEM = "-----BEGIN PRIVATE KEY-----\n" +
	"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAAAAAAAAAAAAAAAA\n" +
	"AAAAAAAAAAAAAAAADA/+4SNFZ4mhRANCAATRF9qxVFBWaOe5Jl7YWdIzuEsjo55m\n" +
	"CxxCS4yyuw6S9jiZqsoLo9YkyQMoO558hCv8+ptafQALaJCFalQGzecx\n" +
	"-----END PRIVATE KEY-----\n"
const fixtureVerifier = "tylYc5qQPObwKiDin51evZtp2fIWWeocqLmvocRnBhfV71BFOBgiHIc2xSDJfBGo"
const fixtureState = "RWiHzFQ3DUtuF0_u4QF5yv4sDjMOOGy3SYRJwB4BGL8"
const fixtureJTI = "JiA7F6ypRK8gckbiMhUFdgbNUrzdazQ0"
const fixtureThumbprint = "EuJdkpvmT9HbSNedjUr9ouPUHdHiTg9mrmuop8p1GJo"
const fixtureFileText = `{"version":1,"context":{"origin":"https://license.example.invalid","site_id":"6d7b5f68-69d2-4d27-bb39-2d105a2143ca","binding":{"owner_id":"00000000000000000000000000000001","order_id":"order-A","license_id":"license-A","instance_id":"instance-A"}},"phase":"new","private_key":"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAAAAAAAAAAAAAAAA\nAAAAAAAAAAAAAAAADA/+4SNFZ4mhRANCAATRF9qxVFBWaOe5Jl7YWdIzuEsjo55m\nCxxCS4yyuw6S9jiZqsoLo9YkyQMoO558hCv8+ptafQALaJCFalQGzecx\n-----END PRIVATE KEY-----\n","verifier":"tylYc5qQPObwKiDin51evZtp2fIWWeocqLmvocRnBhfV71BFOBgiHIc2xSDJfBGo","state":"RWiHzFQ3DUtuF0_u4QF5yv4sDjMOOGy3SYRJwB4BGL8","nonce":null,"max_seen_at":2000000000}`

func fixtureKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	block, _ := pem.Decode([]byte(fixturePrivateKeyPEM))
	if block == nil {
		t.Fatal("bad fixture PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("not an EC key")
	}
	return ec
}

func mustB64Decode(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCredentialsFileByteIdentical(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	creds, err := NewAgentCredentials(filepath.Join(dir, "credentials.json"),
		testOrigin, testSiteID, testBinding(), testClock())
	if err != nil {
		t.Fatal(err)
	}
	key := fixtureKey(t)
	creds.KeyGen = func() (*ecdsa.PrivateKey, error) { return key, nil }
	creds.Random = func(n int) ([]byte, error) {
		switch n {
		case 48:
			return mustB64Decode(t, fixtureVerifier), nil
		case 32:
			return mustB64Decode(t, fixtureState), nil
		case 12:
			// Write's temp-file suffix (token_hex(12)); the name
			// never lands in the file bytes, so fixed bytes do.
			return bytes.Repeat([]byte{0xAB}, 12), nil
		default:
			t.Fatalf("unexpected Random(%d)", n)
			return nil, nil
		}
	}
	if phase, err := creds.Initialize(); err != nil || phase != "new" {
		t.Fatalf("initialize = %q, %v", phase, err)
	}
	raw, err := os.ReadFile(creds.Path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != fixtureFileText {
		t.Fatalf("file bytes differ:\n got %s\nwant %s", raw, fixtureFileText)
	}
	if st, err := os.Stat(creds.Path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("credential file mode = %v, %v", st.Mode(), err)
	}
}

func TestCredentialsProofShape(t *testing.T) {
	creds := newTestCreds(t)
	setRecord(t, creds, func(rec *Record) {
		rec.Set("private_key", fixturePrivateKeyPEM)
	})
	creds.Random = func(n int) ([]byte, error) {
		return mustB64Decode(t, fixtureJTI), nil
	}
	rec := readRecord(t, creds)
	proof, err := creds.Proof(rec, licensing.HeartbeatPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	header, claims := decodeJWT(t, proof)
	if header["typ"] != "dpop+jwt" || header["alg"] != "ES256" {
		t.Fatalf("header = %v", header)
	}
	if claims["htm"] != "POST" ||
		claims["htu"] != testOrigin+licensing.HeartbeatPath ||
		claims["iat"] != float64(2000000000) || claims["jti"] != fixtureJTI {
		t.Fatalf("claims = %v", claims)
	}
	pub, err := PublicJWK(rec)
	if err != nil {
		t.Fatal(err)
	}
	thumb, err := identity.PublicThumbprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	if thumb != fixtureThumbprint {
		t.Fatalf("thumbprint = %s", thumb)
	}
}

func TestProofWhitelist(t *testing.T) {
	want := []string{
		"/instance/v1/enroll", "/instance/v1/token", "/instance/v1/heartbeat",
		"/instance/v1/network-report", "/instance/v1/connector",
		"/instance/v1/authorization-result",
		"/instance/v1/operator-grants/poll", "/instance/v1/operator-grants/ack",
		"/instance/v1/offers", "/instance/v1/orders", "/instance/v1/node-config",
	}
	if len(ProofPaths) != len(want) {
		t.Fatalf("allowlist = %v", ProofPaths)
	}
	for i, p := range want {
		if ProofPaths[i] != p {
			t.Fatalf("allowlist[%d] = %s, want %s", i, ProofPaths[i], p)
		}
	}
	creds := newTestCreds(t)
	setRecord(t, creds, func(rec *Record) {
		rec.Set("private_key", fixturePrivateKeyPEM)
	})
	rec := readRecord(t, creds)
	for _, path := range want {
		proof, err := creds.Proof(rec, path, nil)
		if err != nil {
			t.Fatalf("proof(%s): %v", path, err)
		}
		header, claims := decodeJWT(t, proof)
		if header["typ"] != "dpop+jwt" || claims["htm"] != "POST" ||
			claims["htu"] != testOrigin+path {
			t.Fatalf("proof(%s) header/claims = %v %v", path, header, claims)
		}
		jwk, _ := header["jwk"].(map[string]any)
		thumb, err := identity.PublicThumbprint(jwk)
		if err != nil || thumb != fixtureThumbprint {
			t.Fatalf("proof(%s) thumbprint = %s, %v", path, thumb, err)
		}
	}
	rejected := []string{
		"/instance/v1/operator-grants", "/instance/v1/operator-grants/poll/",
		"/instance/v1/operator-grants/pollx", "/instance/v1/operator-grant/poll",
		"/instance/v1/operator-grants/ackk", "/instance/v1/heartbeat/", "",
		"/instance/v1/authorization-result/extra", "/instance/v1/HEARTBEAT",
		"/instance/v1/enroll/extra",
		"https://license.example.invalid/instance/v1/heartbeat",
		"/instance/v1/operator-grants/poll?x=1",
	}
	for _, path := range rejected {
		if _, err := creds.Proof(rec, path, nil); !errors.Is(err, ErrCredentials) {
			t.Fatalf("proof(%q) error = %v, want CredentialError", path, err)
		}
	}
}

// --- handoff contract ---

func TestHandoffEnvelopeAndWindow(t *testing.T) {
	envelope := mustParseRecord(t, `{"request_id":"00000000-0000-0000-0000-000000000001",`+
		`"device_id":"00000000-0000-0000-0000-000000000002",`+
		`"owner_id":"00000000000000000000000000000001","instance_id":"instance-A",`+
		`"jkt":"EuJdkpvmT9HbSNedjUr9ouPUHdHiTg9mrmuop8p1GJo",`+
		`"code":"AdxgVPFq3NZVf9kmEBbWebKzrStLHabRlEno6-Aml78",`+
		`"state":"26AILsaOctR_qSbcyR-5sAlhzrQ0JVSgwqpWcUSlptM",`+
		`"challenge":"wmCBRFZIYzhrp6zoGUpYEL4fHYmHUpC-pCjrmE4P2rg",`+
		`"expires_at":2000000180}`)
	parsed, err := ParseHandoffEnvelope(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ExpiresAt != 2000000180 || parsed.RequestID != testRequestID {
		t.Fatalf("envelope = %+v", parsed)
	}
	dropped := mustParseRecord(t, `{"request_id":"x"}`)
	if _, err := ParseHandoffEnvelope(dropped); err == nil {
		t.Fatal("short envelope accepted")
	}
	// Pure window helper. The save_window fixture's combined outcomes
	// (180/181 fail) are the server layer's code-expiry check, not this
	// window: at +180 the window itself still passes.
	usedAt := int64(2000000000)
	for offset, want := range map[int64]bool{-1: false, 0: true, 180: true, 181: false} {
		if got := SaveWindowOK(usedAt, usedAt+offset); got != want {
			t.Fatalf("SaveWindowOK offset %d = %v, want %v", offset, got, want)
		}
	}
}

func TestValidateAuthorizationResult(t *testing.T) {
	approved := mustParseRecord(t, `{"status":"approved",`+
		`"code":"AdxgVPFq3NZVf9kmEBbWebKzrStLHabRlEno6-Aml78",`+
		`"state":"26AILsaOctR_qSbcyR-5sAlhzrQ0JVSgwqpWcUSlptM"}`)
	result, err := ValidateAuthorizationResult(approved)
	if err != nil || result.Status != "approved" {
		t.Fatalf("approved = %+v, %v", result, err)
	}
	pending := mustParseRecord(t, `{"status":"pending"}`)
	result, err = ValidateAuthorizationResult(pending)
	if err != nil || result.Status != "pending" {
		t.Fatalf("pending = %+v, %v", result, err)
	}
	for name, body := range map[string]string{
		"completed":  `{"status":"completed"}`,
		"extra_key":  `{"status":"approved","code":"AdxgVPFq3NZVf9kmEBbWebKzrStLHabRlEno6-Aml78","state":"s","extra":1}`,
		"bad_code":   `{"status":"approved","code":"short","state":"s"}`,
		"bad_status": `{"status":"denied","code":"AdxgVPFq3NZVf9kmEBbWebKzrStLHabRlEno6-Aml78","state":"s"}`,
	} {
		if _, err := ValidateAuthorizationResult(mustParseRecord(t, body)); !errors.Is(err, ErrCredentials) {
			t.Fatalf("%s: error = %v, want CredentialError", name, err)
		}
	}
}

func TestValidateAuthorizationRouteRequest(t *testing.T) {
	base := AuthorizationRouteRequest{
		Method: "POST", ContentType: "application/json",
		Body:       []byte(`{"request_id":"00000000-0000-0000-0000-000000000001"}`),
		DPoPHeader: "proof",
	}
	base.ContentLength = fmt.Sprint(len(base.Body))
	if id, err := ValidateAuthorizationRouteRequest(base); err != nil || id != testRequestID {
		t.Fatalf("valid route = %q, %v", id, err)
	}
	for name, mutate := range map[string]func(*AuthorizationRouteRequest){
		"method":        func(r *AuthorizationRouteRequest) { r.Method = "GET" },
		"query":         func(r *AuthorizationRouteRequest) { r.QueryString = "x=1" },
		"cookie":        func(r *AuthorizationRouteRequest) { r.Cookie = "a=b" },
		"origin":        func(r *AuthorizationRouteRequest) { r.Origin = "https://evil.invalid" },
		"content_type":  func(r *AuthorizationRouteRequest) { r.ContentType = "text/plain" },
		"length_alpha":  func(r *AuthorizationRouteRequest) { r.ContentLength = "ab" },
		"length_big":    func(r *AuthorizationRouteRequest) { r.ContentLength = "99999" },
		"body_mismatch": func(r *AuthorizationRouteRequest) { r.Body = []byte(`{}`) },
		"dpop_empty":    func(r *AuthorizationRouteRequest) { r.DPoPHeader = "" },
	} {
		req := base
		mutate(&req)
		if name == "method" {
			if _, err := ValidateAuthorizationRouteRequest(req); !errors.Is(err, ErrHandoffMethod) {
				t.Fatalf("%s: error = %v, want method error", name, err)
			}
			continue
		}
		if _, err := ValidateAuthorizationRouteRequest(req); !errors.Is(err, ErrHandoffRequest) {
			t.Fatalf("%s: error = %v, want request error", name, err)
		}
	}
}

// --- poll matrix ---

func TestPollOnceMatrix(t *testing.T) {
	ctx := context.Background()
	newPending := func(t *testing.T) (*AgentCredentials, *int) {
		t.Helper()
		creds := newTestCreds(t)
		setPending(t, creds)
		return creds, new(int)
	}
	approvedBody := func(state string) string {
		return `{"status":"approved",` +
			`"code":"AdxgVPFq3NZVf9kmEBbWebKzrStLHabRlEno6-Aml78",` +
			`"state":"` + state + `"}`
	}
	t.Run("ready_phase", func(t *testing.T) {
		creds := newTestCreds(t)
		setRecord(t, creds, func(rec *Record) { rec.Set("phase", "ready") })
		calls := 0
		tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return jsonResp(200, `{"status":"pending"}`), nil
		}))
		got, err := (&AuthorizationDelivery{Transport: tr}).PollOnce(ctx)
		if err != nil || got != "connected" || calls != 0 {
			t.Fatalf("ready = %q, %v, calls %d", got, err, calls)
		}
	})
	t.Run("pending_response", func(t *testing.T) {
		creds, _ := newPending(t)
		calls := 0
		tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return jsonResp(200, `{"status":"pending"}`), nil
		}))
		got, err := (&AuthorizationDelivery{Transport: tr}).PollOnce(ctx)
		if err != nil || got != "pending" || calls != 1 || readPhase(t, creds) != "pending" {
			t.Fatalf("pending = %q, %v, calls %d, phase %s", got, err, calls, readPhase(t, creds))
		}
	})
	t.Run("approved_ok", func(t *testing.T) {
		creds, _ := newPending(t)
		state, _ := readRecord(t, creds).Str("state")
		calls := 0
		tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			switch r.URL.Path {
			case AuthorizationResultPath:
				return jsonResp(200, approvedBody(state)), nil
			case licensing.TokenPath:
				return jsonResp(200, validTokensJSON()), nil
			default:
				t.Fatalf("unexpected path %s", r.URL.Path)
				return nil, nil
			}
		}))
		got, err := (&AuthorizationDelivery{Transport: tr}).PollOnce(ctx)
		if err != nil || got != "connected" || calls != 2 || readPhase(t, creds) != "ready" {
			t.Fatalf("approved = %q, %v, calls %d, phase %s", got, err, calls, readPhase(t, creds))
		}
	})
	errorCases := []struct {
		name string
		want any
	}{
		{"approved_wrong_state", ErrCredentials},
		{"approved_bad_code", ErrCredentials},
		{"approved_extra_key", ErrCredentials},
		{"completed_status", ErrCredentials},
		{"non_dict_response", "proof"},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			creds, _ := newPending(t)
			state, _ := readRecord(t, creds).Str("state")
			var body string
			switch tc.name {
			case "approved_wrong_state":
				// Valid shape; the state compare rejects it.
				body = approvedBody("different-state-0123456789abcdef")
			case "approved_bad_code":
				// Record state matches, but the code fails the regex.
				body = `{"status":"approved","code":"short","state":"` + state + `"}`
			case "approved_extra_key":
				body = `{"status":"approved","code":"AdxgVPFq3NZVf9kmEBbWebKzrStLHabRlEno6-Aml78","state":"` + state + `","extra":1}`
			case "completed_status":
				body = `{"status":"completed"}`
			case "non_dict_response":
				body = `[1,2]`
			}
			calls := 0
			tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				return jsonResp(200, body), nil
			}))
			got, err := (&AuthorizationDelivery{Transport: tr}).PollOnce(ctx)
			if err == nil || got != "" || calls != 1 || readPhase(t, creds) != "pending" {
				t.Fatalf("%s = %q, %v, calls %d, phase %s", tc.name, got, err, calls, readPhase(t, creds))
			}
			if tc.want == "proof" {
				var proofErr *identity.ProofError
				if !errors.As(err, &proofErr) {
					t.Fatalf("%s error = %v (%T), want ProofError", tc.name, err, err)
				}
			} else if !errors.Is(err, ErrCredentials) {
				t.Fatalf("%s error = %v, want CredentialError", tc.name, err)
			}
		})
	}
}

// --- begin matrix ---

func TestBeginMatrix(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		body string
		ok   bool
	}{
		{"valid_boundary_180", `{"request_id":"00000000-0000-0000-0000-000000000001","expires_at":2000000180}`, true},
		{"expires_now", `{"request_id":"00000000-0000-0000-0000-000000000001","expires_at":2000000000}`, false},
		{"expires_181", `{"request_id":"00000000-0000-0000-0000-000000000001","expires_at":2000000181}`, false},
		{"extra_key", `{"request_id":"00000000-0000-0000-0000-000000000001","expires_at":2000000180,"extra":1}`, false},
		{"bad_request_id", `{"request_id":"not-a-uuid","expires_at":2000000180}`, false},
		{"expires_float", `{"request_id":"00000000-0000-0000-0000-000000000001","expires_at":2000000180.5}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			creds := newTestCreds(t)
			calls := 0
			tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				return jsonResp(200, tc.body), nil
			}))
			out, err := tr.Begin(ctx)
			if tc.ok {
				if err != nil || out.RequestID != testRequestID || out.State == "" ||
					calls != 1 || readPhase(t, creds) != "pending" {
					t.Fatalf("%s = %+v, %v, calls %d, phase %s", tc.name, out, err, calls, readPhase(t, creds))
				}
				if _, ok := readRecord(t, creds).Str("request_id"); !ok {
					t.Fatalf("%s: request_id not stored", tc.name)
				}
			} else {
				if err == nil || calls != 1 || readPhase(t, creds) != "pending" {
					t.Fatalf("%s = %+v, %v, calls %d, phase %s", tc.name, out, err, calls, readPhase(t, creds))
				}
				if _, ok := readRecord(t, creds).Str("request_id"); ok {
					t.Fatalf("%s: request_id stored on failure", tc.name)
				}
				// Divergence note: Python raises ValueError for a
				// malformed request_id; Go reports CredentialError.
				// The failure outcome (no stored request) is identical.
				if !errors.Is(err, ErrCredentials) {
					t.Fatalf("%s error = %v, want CredentialError", tc.name, err)
				}
			}
		})
	}
	t.Run("pending_returns_stored", func(t *testing.T) {
		creds := newTestCreds(t)
		setPending(t, creds)
		calls := 0
		tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return jsonResp(200, `{}`), nil
		}))
		out, err := tr.Begin(ctx)
		if err != nil || out.RequestID != testRequestID || calls != 0 {
			t.Fatalf("pending begin = %+v, %v, calls %d", out, err, calls)
		}
	})
}

// --- tokens matrix ---

func TestTokensMatrix(t *testing.T) {
	base := validTokensJSON()
	mutate := func(name string) string {
		switch name {
		case "valid":
			return base
		case "extra_key":
			return strings.Replace(base, `"scope"`, `"extra":1,"scope"`, 1)
		case "missing_scope":
			return `{"site":"https://license.example.invalid","site_id":"6d7b5f68-69d2-4d27-bb39-2d105a2143ca","subject":"00000000000000000000000000000001","token_type":"DPoP","access_token":"wi_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","refresh_token":"wi_rt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","expires_at":2000000300000}`
		case "wrong_site":
			return strings.Replace(base, "https://license.example.invalid", "https://other.invalid", 1)
		case "wrong_subject":
			return strings.Replace(base, "00000000000000000000000000000001", "00000000000000000000000000000002", 1)
		case "wrong_site_id":
			return strings.Replace(base, "6d7b5f68-69d2-4d27-bb39-2d105a2143ca", "6d7b5f68-69d2-4d27-bb39-2d105a2143cb", 1)
		case "bearer_type":
			return strings.Replace(base, `"DPoP"`, `"Bearer"`, 1)
		case "scope_string":
			return strings.Replace(base, `["license:heartbeat"]`, `"license:heartbeat"`, 1)
		case "scope_empty":
			return strings.Replace(base, `["license:heartbeat"]`, `[]`, 1)
		case "expires_equal_now":
			return strings.Replace(base, `2000000300000`, `2000000000000`, 1)
		case "expires_plus_300001":
			return strings.Replace(base, `2000000300000`, `2000000300001`, 1)
		case "expires_float":
			return strings.Replace(base, `2000000300000`, `2000000300000.5`, 1)
		case "access_short":
			return strings.Replace(base, `wi_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, `wi_at_short`, 1)
		case "access_bad_prefix":
			return strings.Replace(base, `wi_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, `xx_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, 1)
		case "refresh_short":
			return strings.Replace(base, `wi_rt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`, `wi_rt_short`, 1)
		}
		return base
	}
	for _, name := range []string{"valid", "extra_key", "missing_scope", "wrong_site",
		"wrong_subject", "wrong_site_id", "bearer_type", "scope_string", "scope_empty",
		"expires_equal_now", "expires_plus_300001", "expires_float",
		"access_short", "access_bad_prefix", "refresh_short"} {
		t.Run(name, func(t *testing.T) {
			creds := newTestCreds(t)
			value := mustParseRecord(t, mutate(name))
			err := creds.Locked(func() error {
				rec, err := creds.Read()
				if err != nil {
					return err
				}
				return creds.Tokens(rec, value)
			})
			if name == "valid" {
				if err != nil {
					t.Fatal(err)
				}
				rec := readRecord(t, creds)
				if phase, _ := rec.Str("phase"); phase != "ready" {
					t.Fatalf("phase = %s", phase)
				}
				if _, ok := rec.Str("access"); !ok {
					t.Fatal("access not installed")
				}
			} else {
				if !errors.Is(err, ErrCredentials) {
					t.Fatalf("%s error = %v, want CredentialError", name, err)
				}
				if readPhase(t, creds) != "new" {
					t.Fatalf("%s phase = %s", name, readPhase(t, creds))
				}
			}
		})
	}
}

// --- rotation ---

type errReadTimeout struct{}

func (errReadTimeout) Error() string { return "read timeout" }

func setReadyExpiring(t *testing.T, creds *AgentCredentials) {
	t.Helper()
	setRecord(t, creds, func(rec *Record) {
		rec.Set("phase", "ready")
		rec.Set("access", "wi_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
		rec.Set("refresh", "wi_rt_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
		rec.Set("access_expires_at", int64(2000000000000+10000))
	})
}

func heartbeatPayload(t *testing.T, creds *AgentCredentials, tr *AgentTransport) (map[string]string, licensing.HeartbeatPayload) {
	t.Helper()
	headers, err := tr.Headers("POST", testOrigin+licensing.HeartbeatPath)
	if err != nil {
		t.Fatal(err)
	}
	return headers, licensing.HeartbeatPayload{SchemaVersion: 1,
		InstanceID: "instance-A", ChallengeID: "challenge-12345678", LastSequence: 0}
}

func TestRotationMatrix(t *testing.T) {
	ctx := context.Background()
	t.Run("rotation_ok", func(t *testing.T) {
		creds := newTestCreds(t)
		setReadyExpiring(t, creds)
		tokenCalls, heartbeatCalls := 0, 0
		tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case licensing.TokenPath:
				tokenCalls++
				return jsonResp(200, validTokensJSON()), nil
			case licensing.HeartbeatPath:
				heartbeatCalls++
				return jsonResp(200, `{"schema_version":1,"receipt":"receipt-x"}`), nil
			default:
				t.Fatalf("unexpected path %s", r.URL.Path)
				return nil, nil
			}
		}))
		headers, payload := heartbeatPayload(t, creds, tr)
		receipt, err := tr.Send(ctx, payload, headers)
		if err != nil || receipt != "receipt-x" || tokenCalls != 1 || heartbeatCalls != 1 {
			t.Fatalf("rotation_ok = %q, %v, token %d, heartbeat %d", receipt, err, tokenCalls, heartbeatCalls)
		}
		rec := readRecord(t, creds)
		if phase, _ := rec.Str("phase"); phase != "ready" {
			t.Fatalf("phase = %s", phase)
		}
		// The fixture tokens reuse the same access string, so the
		// rotation landing is proven by the new expiry, not by a
		// changed access value: 2000000300000 vs the old +10000.
		if exp, _ := rec.Int("access_expires_at"); exp != 2000000300000 {
			t.Fatalf("access_expires_at = %d, want 2000000300000", exp)
		}
	})
	t.Run("rotation_ambiguous", func(t *testing.T) {
		creds := newTestCreds(t)
		setReadyExpiring(t, creds)
		tokenCalls := 0
		tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			tokenCalls++
			return nil, errReadTimeout{}
		}))
		headers, payload := heartbeatPayload(t, creds, tr)
		if _, err := tr.Send(ctx, payload, headers); err == nil {
			t.Fatal("expected rotation error")
		}
		if readPhase(t, creds) != "rotating" || tokenCalls != 1 {
			t.Fatalf("phase = %s, token calls = %d", readPhase(t, creds), tokenCalls)
		}
		if _, err := tr.Send(ctx, payload, headers); !errors.Is(err, ErrCredentials) {
			t.Fatalf("second send = %v, want CredentialError", err)
		}
		if tokenCalls != 1 {
			t.Fatalf("token calls = %d, want 1", tokenCalls)
		}
	})
	t.Run("exchange_ambiguous", func(t *testing.T) {
		creds := newTestCreds(t)
		setPending(t, creds)
		tokenCalls := 0
		tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			tokenCalls++
			return nil, errReadTimeout{}
		}))
		state, _ := readRecord(t, creds).Str("state")
		if err := tr.Complete(ctx, "AdxgVPFq3NZVf9kmEBbWebKzrStLHabRlEno6-Aml78", state); err == nil {
			t.Fatal("expected exchange error")
		}
		phase, err := creds.Initialize()
		if err != nil || phase != "exchanging" {
			t.Fatalf("initialize after = %q, %v", phase, err)
		}
		if _, err := tr.Begin(ctx); !errors.Is(err, ErrCredentials) {
			t.Fatalf("begin after = %v, want CredentialError", err)
		}
		if err := tr.Complete(ctx, "AdxgVPFq3NZVf9kmEBbWebKzrStLHabRlEno6-Aml78", state); !errors.Is(err, ErrCredentials) {
			t.Fatalf("complete after = %v, want CredentialError", err)
		}
		if tokenCalls != 1 {
			t.Fatalf("token calls = %d, want 1", tokenCalls)
		}
	})
}
