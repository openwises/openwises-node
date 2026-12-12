package hubroutes

// Round-7 route-layer tests: the disabled posture, the enabled
// metadata surface, and the native/onboarding request discipline
// (length, content type, strict JSON, closed field sets, DPoP and
// authorization header shapes) against a synthetic instance
// service. Peer and owner-handle adapters are test doubles for the
// trusted composition seams.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openwises/platform/internal/hub"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"

	_ "modernc.org/sqlite"
)

const (
	testOrigin = "https://openwises.com"
	testSite   = "123e4567-e89b-42d3-a456-426614174001"
	testNow    = int64(2_000_000_000)
)

func testService(t *testing.T) *licensing.InstanceService {
	t.Helper()
	path := t.TempDir() + "/synthetic.db"
	factory := func() (*sql.DB, error) {
		return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)")
	}
	consent := true
	store, err := identity.NewStore(identity.StoreConfig{
		DB:          factory,
		Now:         func() int64 { return testNow },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) { return nil, nil },
		Audit:       func(c *identity.Conn, kind, device string, userID any) error { return nil },
		Origin:      testOrigin, SiteID: testSite, RateKey: []byte("synthetic-rate-key-only-32-bytes!!"),
		RequireSiteConsent: &consent, Profile: identity.InstanceProfile,
	})
	if err != nil {
		t.Fatal(err)
	}
	nonces, err := identity.NewNonces([]byte("synthetic-nonce-key-only-32-bytes!"),
		licensing.NonceContext(testOrigin, testSite, identity.InstanceClientID))
	if err != nil {
		t.Fatal(err)
	}
	signKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := licensing.NewReceiptTrust(testOrigin, map[string]*ecdsa.PublicKey{"k1": &signKey.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	signer := func(b licensing.Binding, now, revision, entitlementEnd, sequence int64, challengeID string) (string, error) {
		return licensing.IssueReceipt(signKey, "k1", testOrigin, &b, now, revision, entitlementEnd, sequence, challengeID, "receipt-fixture")
	}
	service, err := licensing.NewInstanceService(licensing.InstanceServiceConfig{
		Store:  store,
		Nonces: nonces,
		LoadSession: func(handle string) (map[string]any, error) {
			return nil, nil
		},
		LoadBinding: func(c *identity.Conn, instanceID string) (*licensing.AuthoritySnapshot, error) {
			return nil, nil
		},
		Signer: signer, Trust: trust, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSiteAllowed(true, "synthetic-admin"); err != nil {
		t.Fatal(err)
	}
	return service
}

func fallbackMarker() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("fallback"))
	})
}

func doReq(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestDisabledPosture(t *testing.T) {
	// InstanceRuntime with enabled=False passes everything to the
	// wrapped app (build_instance_runtime's factory gate).
	rt := &Runtime{Fallback: fallbackMarker(), Enabled: false}
	rec := doReq(t, rt, http.MethodGet, "/instance/v1/metadata", "", nil)
	if rec.Code != http.StatusTeapot {
		t.Fatalf("disabled runtime should fall back: %d", rec.Code)
	}
	// Mounted-but-disabled route objects answer metadata with
	// {"enabled":false} and everything else with not_found.
	rec = httptest.NewRecorder()
	rt.native(rec, httptest.NewRequest(http.MethodGet, "/instance/v1/metadata", nil))
	if rec.Code != 200 || rec.Body.String() != `{"enabled":false}` {
		t.Fatalf("disabled native metadata: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	rt.native(rec, httptest.NewRequest(http.MethodPost, "/instance/v1/enroll", nil))
	if rec.Code != 404 || rec.Body.String() != `{"error":"not_found"}` {
		t.Fatalf("disabled enroll: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	rt.onboarding(rec, httptest.NewRequest(http.MethodGet, "/instances/v1/onboarding/metadata", nil))
	if rec.Code != 200 || rec.Body.String() != `{"enabled":false}` {
		t.Fatalf("disabled onboarding metadata: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, rt, http.MethodGet, "/account", "", nil)
	if rec.Code != http.StatusTeapot {
		t.Fatalf("fallback not reached: %d", rec.Code)
	}
}

func TestEnabledMetadataAndDiscipline(t *testing.T) {
	service := testService(t)
	rt := &Runtime{
		Fallback: fallbackMarker(), Enabled: true, Service: service,
		Peer:        func(r *http.Request) (string, error) { return "203.0.113.7", nil },
		OwnerHandle: func(r *http.Request) string { return "" },
	}
	rec := doReq(t, rt, http.MethodGet, "/instance/v1/metadata", "", nil)
	want := `{"enabled":true,"site":"https://openwises.com","site_id":"123e4567-e89b-42d3-a456-426614174001","requires_owner_confirmation":true}`
	if rec.Code != 200 || rec.Body.String() != want {
		t.Fatalf("metadata: %d %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("metadata content type: %q", ct)
	}
	// Round 9 adjudication: /instance/v1/metadata is the public
	// discovery endpoint — InstanceNativeRoutes returns it BEFORE
	// the POST-only discipline (query/cookie/origin rejection), so
	// a query string is tolerated here and only here.
	rec = doReq(t, rt, http.MethodGet, "/instance/v1/metadata?x=1", "", nil)
	if rec.Code != 200 || rec.Body.String() != want {
		t.Fatalf("metadata with query: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, rt, http.MethodPost, "/instance/v1/metadata", "{}", map[string]string{"Content-Type": "application/json"})
	if rec.Code != 405 || rec.Body.String() != `{"error":"method_not_allowed"}` {
		t.Fatalf("metadata POST: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, rt, http.MethodGet, "/instance/v1/unknown", "", nil)
	if rec.Code != 404 || rec.Body.String() != `{"error":"not_found"}` {
		t.Fatalf("unknown native path: %d %s", rec.Code, rec.Body.String())
	}

	jsonCT := map[string]string{"Content-Type": "application/json", "DPoP": "proof-fixture"}
	// Query strings are rejected on native POSTs.
	rec = doReq(t, rt, http.MethodPost, "/instance/v1/enroll?x=1", `{"instance_id":"i1","parameters":{}}`, jsonCT)
	if rec.Code != 400 || rec.Body.String() != `{"error":"invalid_request"}` {
		t.Fatalf("query rejection: %d %s", rec.Code, rec.Body.String())
	}
	// Wrong content type is a 415.
	rec = doReq(t, rt, http.MethodPost, "/instance/v1/enroll", `{}`, map[string]string{"Content-Type": "text/plain", "DPoP": "p"})
	if rec.Code != 415 || rec.Body.String() != `{"error":"json_required"}` {
		t.Fatalf("content type: %d %s", rec.Code, rec.Body.String())
	}
	// Duplicate JSON keys are rejected by the strict parser.
	rec = doReq(t, rt, http.MethodPost, "/instance/v1/enroll", `{"instance_id":"i1","instance_id":"i2","parameters":{}}`, jsonCT)
	if rec.Code != 400 {
		t.Fatalf("duplicate keys: %d %s", rec.Code, rec.Body.String())
	}
	// Closed field set: an extra key is rejected before the service.
	rec = doReq(t, rt, http.MethodPost, "/instance/v1/enroll", `{"instance_id":"i1","parameters":{},"extra":1}`, jsonCT)
	if rec.Code != 400 {
		t.Fatalf("closed set: %d %s", rec.Code, rec.Body.String())
	}
	// A well-formed enroll with valid authorization parameters
	// and a garbage proof reaches proof verification and fails as
	// a proof error (400, invalid_dpop_proof).
	params := `{"client_id":"wisespi-instance-agent","redirect_uri":"com.wisespi.instance:/connect",` +
		`"code_challenge_method":"S256","code_challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",` +
		`"dpop_jkt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","state":"state-fixture-0000000001"}`
	rec = doReq(t, rt, http.MethodPost, "/instance/v1/enroll", `{"instance_id":"i1","parameters":`+params+`}`, jsonCT)
	if rec.Code != 400 || rec.Body.String() != `{"error":"invalid_dpop_proof"}` {
		t.Fatalf("proof failure: %d %s", rec.Code, rec.Body.String())
	}
	// Heartbeat without a DPoP authorization header is a 401.
	rec = doReq(t, rt, http.MethodPost, "/instance/v1/heartbeat", `{"schema_version":1}`, jsonCT)
	if rec.Code != 401 || rec.Body.String() != `{"error":"invalid_token"}` {
		t.Fatalf("heartbeat auth: %d %s", rec.Code, rec.Body.String())
	}
	// Onboarding metadata advertises capabilities honestly.
	rec = doReq(t, rt, http.MethodGet, "/instances/v1/onboarding/metadata", "", nil)
	want = `{"enabled":true,"capabilities":{"registration_preparation":true,"automatic_publication":false,"software_instance_claim":false}}`
	if rec.Code != 200 || rec.Body.String() != want {
		t.Fatalf("onboarding metadata: %d %s", rec.Code, rec.Body.String())
	}
	// Claim without a claims service is a 404.
	rec = doReq(t, rt, http.MethodPost, "/instances/v1/onboarding/claim", `{"instance_id":"i1","order_id":"o1","csrf":"c"}`,
		map[string]string{"Content-Type": "application/json"})
	if rec.Code != 404 {
		t.Fatalf("claim unmounted: %d %s", rec.Code, rec.Body.String())
	}
	// Preview with a closed-set violation is request_rejected.
	rec = doReq(t, rt, http.MethodPost, "/instances/v1/onboarding/preview", `{"request_id":"x"}`,
		map[string]string{"Content-Type": "application/json"})
	if rec.Code != 400 || rec.Body.String() != `{"error":"request_rejected"}` {
		t.Fatalf("preview closed set: %d %s", rec.Code, rec.Body.String())
	}
}

type fakeAccounts struct{ db *sql.DB }

func (f fakeAccounts) DB() *sql.DB { return f.db }
func (f fakeAccounts) Now() int64  { return testNow }
func (f fakeAccounts) CipherEncrypt(plain []byte) (string, error) {
	return "", errFake
}
func (f fakeAccounts) CipherDecrypt(sealed string) ([]byte, error) {
	return nil, errFake
}

var errFake = &fakeError{"unavailable"}

type fakeError struct{ msg string }

func (e *fakeError) Error() string { return e.msg }

func TestHandoffRouteDiscipline(t *testing.T) {
	service := testService(t)
	rt := &Runtime{
		Fallback: fallbackMarker(), Enabled: true, Service: service,
		Peer:        func(r *http.Request) (string, error) { return "203.0.113.7", nil },
		OwnerHandle: func(r *http.Request) string { return "" },
	}
	// Without a handoff in an enabled runtime, the path belongs
	// to the native route set, which does not know it: 404, as in
	// Python (InstanceNativeRoutes' closed path set).
	rec := doReq(t, rt, http.MethodPost, "/instance/v1/authorization-result", `{}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != 404 || rec.Body.String() != `{"error":"not_found"}` {
		t.Fatalf("handoff absent in enabled runtime: %d %s", rec.Code, rec.Body.String())
	}
	rt.Handoff = &hub.Handoff{A: fakeAccounts{}, Service: service}
	// GET is a 405.
	rec = doReq(t, rt, http.MethodGet, "/instance/v1/authorization-result", "", nil)
	if rec.Code != 405 || rec.Body.String() != `{"error":"method_not_allowed"}` {
		t.Fatalf("handoff GET: %d %s", rec.Code, rec.Body.String())
	}
	// A query string is a ValueError-class rejection (400).
	rec = doReq(t, rt, http.MethodPost, "/instance/v1/authorization-result?x=1",
		`{"request_id":"123e4567-e89b-42d3-a456-426614174000"}`,
		map[string]string{"Content-Type": "application/json", "DPoP": "proof-fixture"})
	if rec.Code != 400 || rec.Body.String() != `{"error":"invalid_request"}` {
		t.Fatalf("handoff query: %d %s", rec.Code, rec.Body.String())
	}
	// A clean shape with a garbage proof fails in proof
	// verification as invalid_request (ProofError is a ValueError
	// outside the nonce challenge).
	rec = doReq(t, rt, http.MethodPost, "/instance/v1/authorization-result",
		`{"request_id":"123e4567-e89b-42d3-a456-426614174000"}`,
		map[string]string{"Content-Type": "application/json", "DPoP": "proof-fixture"})
	if rec.Code != 400 || rec.Body.String() != `{"error":"invalid_request"}` {
		t.Fatalf("handoff proof: %d %s", rec.Code, rec.Body.String())
	}
}
