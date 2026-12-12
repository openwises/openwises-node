package licensing

// Go translations of tests/integration/test_instance_enrollment.py
// (excluding the cases the migration plan assigns elsewhere: the mock
// HTTP transport round-trip and StateJournal gate belong to the
// heartbeat/journal slice, the Authority-backed storage cases to the
// authority slice, and the website consent UI to the deferred web
// layer). Synthetic accounts, keys and grants only.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"openwises/platform/internal/nodeidentity"
)

const (
	enrollNow       = int64(2000000000)
	enrollOwner     = "00000000000000000000000000000001"
	enrollOther     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	enrollOrigin    = "https://license.example.invalid"
	enrollSite      = "6d7b5f68-69d2-4d27-bb39-2d105a2143ca"
	enrollChallenge = "synthetic_heartbeat_challenge_001"
)

var enrollVerifier = "synthetic-verifier-" + strings.Repeat("x", 48)
var enrollRateKey = []byte("synthetic-rate-key-only-32-bytes!!")
var enrollNonceKey = []byte("synthetic-nonce-key-only-32-bytes!")

type enrollEnv struct {
	service   *InstanceService
	store     *identity.Store
	clock     *int64
	accounts  map[string]*identity.Account
	sessions  map[string]map[string]any
	snapshots map[string]*AuthoritySnapshot
	nonces    *identity.Nonces
	trust     *ReceiptTrust
	key       *ecdsa.PrivateKey
	jwk       map[string]any
	thumb     string
	factory   func() (*sql.DB, error)
	path      string
	proofSeq  int
}

type enrollEnvOpts struct {
	deviceKey  *ecdsa.PrivateKey
	signer     SignerFunc
	trust      *ReceiptTrust
	fixedState string
}

func ecdsaKeyFromScalar(t *testing.T, scalarHex string) *ecdsa.PrivateKey {
	t.Helper()
	raw, err := hex.DecodeString(scalarHex)
	if err != nil {
		t.Fatal(err)
	}
	priv := new(ecdsa.PrivateKey)
	priv.Curve = elliptic.P256()
	priv.D = new(big.Int).SetBytes(raw)
	priv.PublicKey.X, priv.PublicKey.Y = elliptic.P256().ScalarBaseMult(raw)
	return priv
}

func jwkOf(key *ecdsa.PrivateKey) map[string]any {
	return map[string]any{
		"kty": "EC", "crv": "P-256",
		"x": identity.B64(key.PublicKey.X.FillBytes(make([]byte, 32))),
		"y": identity.B64(key.PublicKey.Y.FillBytes(make([]byte, 32))),
	}
}

func newEnrollEnv(t *testing.T, opts enrollEnvOpts) *enrollEnv {
	t.Helper()
	path := filepath.Join(t.TempDir(), "synthetic.db")
	factory := func() (*sql.DB, error) {
		return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)")
	}
	raw, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("CREATE TABLE synthetic_audit(kind TEXT,device TEXT,owner TEXT)"); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	clock := new(int64)
	*clock = enrollNow
	accounts := map[string]*identity.Account{
		enrollOwner: {Subject: enrollOwner, Status: "active", PasswordStamp: "synthetic-stamp-A"},
		enrollOther: {Subject: enrollOther, Status: "active", PasswordStamp: "synthetic-stamp-B"},
	}
	auditFn := func(c *identity.Conn, kind, device string, userID any) error {
		_, err := c.Exec("INSERT INTO synthetic_audit VALUES(?,?,?)", kind, device, userID)
		return err
	}
	store, err := identity.NewStore(identity.StoreConfig{
		DB: factory, Now: func() int64 { return *clock },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) {
			name, _ := uid.(string)
			return accounts[name], nil
		},
		Audit: auditFn, Origin: enrollOrigin, SiteID: enrollSite,
		RateKey: enrollRateKey, Profile: identity.InstanceProfile,
	})
	if err != nil {
		t.Fatal(err)
	}
	nonces, err := identity.NewNonces(enrollNonceKey, NonceContext(enrollOrigin, enrollSite, identity.InstanceClientID))
	if err != nil {
		t.Fatal(err)
	}
	binding := Binding{OwnerID: enrollOwner, OrderID: "order-A", LicenseID: "license-A", InstanceID: "instance-A"}
	snapshots := map[string]*AuthoritySnapshot{
		"instance-A": {Binding: binding, Revision: 3, EntitlementEnd: enrollNow + 3600, Status: "active"},
		"instance-B": {Binding: Binding{OwnerID: enrollOther, OrderID: "order-B", LicenseID: "license-B", InstanceID: "instance-B"}, Revision: 3, EntitlementEnd: enrollNow + 3600, Status: "active"},
		"instance-C": {Binding: Binding{OwnerID: enrollOwner, OrderID: "order-A", LicenseID: "license-A", InstanceID: "instance-C"}, Revision: 3, EntitlementEnd: enrollNow + 3600, Status: "active"},
	}
	sessions := map[string]map[string]any{
		"session-A": {"uid": enrollOwner, "csrf": "synthetic-csrf-A", "auth_at": enrollNow},
		"session-B": {"uid": enrollOther, "csrf": "synthetic-csrf-B", "auth_at": enrollNow},
	}
	signKey := opts.deviceKey
	var trust *ReceiptTrust
	signer := opts.signer
	if signer == nil {
		if signKey == nil {
			signKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}
		counter := 0
		signer = func(b Binding, now, revision, entitlementEnd, sequence int64, challengeID string) (string, error) {
			counter++
			return IssueReceipt(signKey, "synthetic-key", enrollOrigin, &b, now, revision,
				entitlementEnd, sequence, challengeID, fmt.Sprintf("receipt_%032d", counter))
		}
	}
	if opts.trust != nil {
		trust = opts.trust
	} else {
		if signKey == nil {
			signKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}
		trust, err = NewReceiptTrust(enrollOrigin, map[string]*ecdsa.PublicKey{"synthetic-key": &signKey.PublicKey})
		if err != nil {
			t.Fatal(err)
		}
	}
	deviceKey := opts.deviceKey
	if deviceKey == nil {
		deviceKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	jwk := jwkOf(deviceKey)
	thumb, err := identity.PublicThumbprint(jwk)
	if err != nil {
		t.Fatal(err)
	}
	env := &enrollEnv{
		store: store, clock: clock, accounts: accounts, sessions: sessions,
		snapshots: snapshots, nonces: nonces, trust: trust, key: deviceKey,
		jwk: jwk, thumb: thumb, factory: factory, path: path,
	}
	service, err := NewInstanceService(InstanceServiceConfig{
		Store: store, Nonces: nonces,
		LoadSession: func(handle string) (map[string]any, error) { return sessions[handle], nil },
		LoadBinding: func(c *identity.Conn, instanceID string) (*AuthoritySnapshot, error) {
			return snapshots[instanceID], nil
		},
		Signer: signer, Trust: trust, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.service = service
	if err := service.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSiteAllowed(true, "synthetic-admin"); err != nil {
		t.Fatal(err)
	}
	return env
}

type proofOpts struct {
	key    *ecdsa.PrivateKey
	access *string
	nonce  *string
	method string
	target string
	nonces *identity.Nonces
}

func (e *enrollEnv) proof(t *testing.T, path string, opts proofOpts) string {
	t.Helper()
	key := opts.key
	if key == nil {
		key = e.key
	}
	jwk := jwkOf(key)
	thumb, err := identity.PublicThumbprint(jwk)
	if err != nil {
		t.Fatal(err)
	}
	nonces := opts.nonces
	if nonces == nil {
		nonces = e.nonces
	}
	e.proofSeq++
	claims := map[string]any{
		"jti":   fmt.Sprintf("proof_%032d", e.proofSeq),
		"iat":   *e.clock,
		"htm":   "POST",
		"htu":   enrollOrigin + path,
		"nonce": nil,
	}
	if opts.method != "" {
		claims["htm"] = opts.method
	}
	if opts.target != "" {
		claims["htu"] = opts.target
	}
	if opts.nonce != nil {
		claims["nonce"] = *opts.nonce
	} else {
		nonce, err := nonces.Issue(thumb, *e.clock)
		if err != nil {
			t.Fatal(err)
		}
		claims["nonce"] = nonce
	}
	if opts.access != nil {
		sum := sha256.Sum256([]byte(*opts.access))
		claims["ath"] = identity.B64(sum[:])
	}
	headerJSON, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "dpop+jwt", "jwk": jwk})
	claimsJSON, _ := json.Marshal(claims)
	input := identity.B64(headerJSON) + "." + identity.B64(claimsJSON)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + identity.B64(sig)
}

func (e *enrollEnv) parameters(t *testing.T, changes map[string]any) map[string]any {
	t.Helper()
	challenge, err := identity.Challenge(enrollVerifier)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]any{
		"client_id": identity.InstanceClientID, "redirect_uri": identity.InstanceProfile.Callback,
		"code_challenge_method": "S256", "code_challenge": challenge,
		"state":    "synthetic_pending_state_" + fmt.Sprintf("%032d", e.proofSeq+1000),
		"dpop_jkt": e.thumb, "scope": "license:heartbeat",
	}
	for k, v := range changes {
		values[k] = v
	}
	return values
}

func (e *enrollEnv) begin(t *testing.T, instance string, changes map[string]any) *BeginResult {
	t.Helper()
	return e.beginProof(t, instance, e.parameters(t, changes), e.proof(t, EnrollPath, proofOpts{}))
}

func (e *enrollEnv) beginProof(t *testing.T, instance string, params map[string]any, rawProof string) *BeginResult {
	t.Helper()
	pending, err := e.service.Begin(instance, params, rawProof, "synthetic-peer")
	if err != nil {
		t.Fatal(err)
	}
	return pending
}

func (e *enrollEnv) confirm(t *testing.T, pending *BeginResult) *identity.IssueResult {
	t.Helper()
	return e.confirmAs(t, pending, "session-A", "synthetic-csrf-A", enrollOrigin)
}

func (e *enrollEnv) confirmAs(t *testing.T, pending *BeginResult, handle, csrf, origin string) *identity.IssueResult {
	t.Helper()
	issued, err := e.service.Confirm(handle, origin, csrf, pending.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	return issued
}

func (e *enrollEnv) exchange(t *testing.T, issued *identity.IssueResult) *identity.TokenResult {
	t.Helper()
	grant, err := e.service.Exchange(issued.Code, enrollVerifier, identity.InstanceClientID,
		identity.InstanceProfile.Callback, e.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

func (e *enrollEnv) connected(t *testing.T) (*identity.IssueResult, *identity.TokenResult) {
	t.Helper()
	issued := e.confirm(t, e.begin(t, "instance-A", nil))
	return issued, e.exchange(t, issued)
}

func heartbeatPayload(changes map[string]any) map[string]any {
	data := map[string]any{
		"schema_version": 1, "instance_id": "instance-A",
		"challenge_id": enrollChallenge, "last_sequence": 0,
	}
	for k, v := range changes {
		data[k] = v
	}
	return data
}

func (e *enrollEnv) heartbeat(t *testing.T, grant *identity.TokenResult, changes map[string]any) *HeartbeatResult {
	t.Helper()
	result, err := e.service.Heartbeat(grant.AccessToken,
		e.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		heartbeatPayload(changes), "synthetic-peer")
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func (e *enrollEnv) queryInt(t *testing.T, query string, args ...any) int64 {
	t.Helper()
	raw, err := e.factory()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	var value int64
	if err := raw.QueryRow(query, args...).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func (e *enrollEnv) dumpTables(t *testing.T, tables ...string) string {
	t.Helper()
	raw, err := e.factory()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	var out strings.Builder
	for _, table := range tables {
		rows, err := raw.Query("SELECT * FROM " + table)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&out, "%s %v\n", table, vals)
		}
		_ = rows.Close()
	}
	return out.String()
}

func wantPairingErr(t *testing.T, err error, code string) *identity.PairingError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected PairingError %s, got success", code)
	}
	pe, ok := err.(*identity.PairingError)
	if !ok {
		t.Fatalf("expected PairingError %s, got %T (%v)", code, err, err)
	}
	if code != "" && pe.Code != code {
		t.Fatalf("expected code %s, got %s", code, pe.Code)
	}
	return pe
}

func wantProofErr(t *testing.T, err error, code string) *identity.ProofError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected ProofError %s, got success", code)
	}
	pe, ok := err.(*identity.ProofError)
	if !ok {
		t.Fatalf("expected ProofError %s, got %T (%v)", code, err, err)
	}
	if code != "" && pe.Code != code {
		t.Fatalf("expected code %s, got %s", code, pe.Code)
	}
	return pe
}

func TestConstructorValidation(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	base := InstanceServiceConfig{
		Store: env.store, Nonces: env.nonces,
		LoadSession: func(string) (map[string]any, error) { return nil, nil },
		LoadBinding: func(*identity.Conn, string) (*AuthoritySnapshot, error) { return nil, nil },
		Signer:      func(Binding, int64, int64, int64, int64, string) (string, error) { return "", nil },
		Trust:       env.trust,
	}
	if _, err := NewInstanceService(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	desktopStore, err := identity.NewStore(identity.StoreConfig{
		DB: env.factory, Now: func() int64 { return *env.clock },
		LoadAccount: func(*identity.Conn, any) (*identity.Account, error) { return nil, nil },
		Audit:       func(*identity.Conn, string, string, any) error { return nil },
		Origin:      enrollOrigin, SiteID: enrollSite, RateKey: enrollRateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := base
	cfg.Store = desktopStore
	if _, err := NewInstanceService(cfg); err == nil || err.Error() != "Consent-gated instance profile required" {
		t.Fatalf("desktop store: %v", err)
	}
	plainNonces, err := identity.NewNonces(enrollNonceKey, enrollSite)
	if err != nil {
		t.Fatal(err)
	}
	cfg = base
	cfg.Nonces = plainNonces
	if _, err := NewInstanceService(cfg); err == nil || err.Error() != "Instance nonce context required" {
		t.Fatalf("nonce context: %v", err)
	}
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherTrust, err := NewReceiptTrust("https://other.invalid",
		map[string]*ecdsa.PublicKey{"k": &otherKey.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	cfg = base
	cfg.Trust = otherTrust
	if _, err := NewInstanceService(cfg); err == nil || err.Error() != "Pinned authority required" {
		t.Fatalf("trust: %v", err)
	}
	cfg = base
	cfg.Signer = nil
	if _, err := NewInstanceService(cfg); err == nil || err.Error() != "Trusted adapters required" {
		t.Fatalf("adapters: %v", err)
	}
}

func TestDisabledContractDoesNotTouchAdaptersOrStorage(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	fail := func() { t.Fatal("adapter or storage touched while disabled") }
	deadStore, err := identity.NewStore(identity.StoreConfig{
		DB:          func() (*sql.DB, error) { fail(); return nil, errors.New("unreachable") },
		Now:         func() int64 { return *env.clock },
		LoadAccount: func(*identity.Conn, any) (*identity.Account, error) { return nil, nil },
		Audit:       func(*identity.Conn, string, string, any) error { return nil },
		Origin:      enrollOrigin, SiteID: enrollSite, RateKey: enrollRateKey,
		Profile: identity.InstanceProfile,
	})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewInstanceService(InstanceServiceConfig{
		Store: deadStore, Nonces: env.nonces,
		LoadSession: func(string) (map[string]any, error) { fail(); return nil, nil },
		LoadBinding: func(*identity.Conn, string) (*AuthoritySnapshot, error) { fail(); return nil, nil },
		Signer:      func(Binding, int64, int64, int64, int64, string) (string, error) { fail(); return "", nil },
		Trust:       env.trust, Enabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.Begin("instance-A", map[string]any{}, "", "test")
	wantPairingErr(t, err, "not_found")
	_, err = service.Confirm("fake", enrollOrigin, "x", "x")
	wantPairingErr(t, err, "not_found")
	_, err = service.Heartbeat("fake", "", map[string]any{}, "test")
	wantPairingErr(t, err, "not_found")
}

func TestBeginDoesNotClaimOrIssueBeforeConsent(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	pending := env.begin(t, "instance-A", nil)
	if got := env.queryInt(t, "SELECT COUNT(*) FROM instance_registrations"); got != 0 {
		t.Fatalf("registrations %d", got)
	}
	if got := env.queryInt(t, "SELECT COUNT(*) FROM instance_identity_devices"); got != 0 {
		t.Fatalf("devices %d", got)
	}
	_, err := env.service.Exchange(pending.RequestID, enrollVerifier, identity.InstanceClientID,
		identity.InstanceProfile.Callback, env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	wantPairingErr(t, err, "")
}

func TestExplicitOwnerPKCEAndDPoPToRealReceipt(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	issued, grant := env.connected(t)
	if len(grant.Scope) != 1 || grant.Scope[0] != "license:heartbeat" ||
		!strings.HasPrefix(grant.AccessToken, "wi_at_") {
		t.Fatalf("grant %+v", grant)
	}
	reply := env.heartbeat(t, grant, map[string]any{"last_sequence": 999999})
	lease, err := VerifyReceipt(reply.Receipt, env.trust, &env.snapshots["instance-A"].Binding,
		enrollChallenge, enrollNow)
	if err != nil {
		t.Fatal(err)
	}
	if lease.Sequence != 1 || lease.IssuedAt != enrollNow {
		t.Fatalf("lease %+v", lease)
	}
	raw, err := env.factory()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	var userID any
	if err := raw.QueryRow("SELECT user_id FROM instance_identity_devices").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if userID != enrollOwner {
		t.Fatalf("stored user_id %#v", userID)
	}
	var colType string
	if err := raw.QueryRow("SELECT type FROM pragma_table_info('instance_identity_devices') WHERE name='user_id'").Scan(&colType); err != nil {
		t.Fatal(err)
	}
	if colType != "TEXT" {
		t.Fatalf("user_id column type %q", colType)
	}
	devices, err := env.store.DevicesForOwner(enrollOwner, identity.PageRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(devices.Devices) != 1 || devices.Devices[0].ID != issued.DeviceID {
		t.Fatalf("devices %+v", devices)
	}
}

func TestWrongOwnerCannotClaimEvenWithKnownRequestID(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	pending := env.begin(t, "instance-A", nil)
	_, err := env.service.Confirm("session-B", enrollOrigin, "synthetic-csrf-B", pending.RequestID)
	wantPairingErr(t, err, "access_denied")
	issued := env.confirm(t, pending)
	grant := env.exchange(t, issued)
	if len(grant.Scope) != 1 || grant.Scope[0] != "license:heartbeat" {
		t.Fatalf("grant scope %v", grant.Scope)
	}
}

func TestConsentSessionGuards(t *testing.T) {
	for _, tc := range []string{"missing_session", "bad_csrf", "foreign_origin", "stale_auth", "future_auth"} {
		t.Run(tc, func(t *testing.T) {
			env := newEnrollEnv(t, enrollEnvOpts{})
			pending := env.begin(t, "instance-A", nil)
			handle, csrf, origin := "session-A", "synthetic-csrf-A", enrollOrigin
			switch tc {
			case "missing_session":
				handle = "forged-client-uid"
			case "bad_csrf":
				csrf = "forged"
			case "foreign_origin":
				origin = "https://attacker.invalid"
			case "stale_auth":
				env.sessions["session-A"]["auth_at"] = enrollNow - 300
			case "future_auth":
				env.sessions["session-A"]["auth_at"] = enrollNow + 1
			}
			_, err := env.service.Confirm(handle, origin, csrf, pending.RequestID)
			wantPairingErr(t, err, "")
			if got := env.queryInt(t, "SELECT COUNT(*) FROM instance_registrations"); got != 0 {
				t.Fatalf("registrations %d", got)
			}
		})
	}
}

func TestUnknownAndInactiveAuthorityNotClaimed(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	suspended := *env.snapshots["instance-A"]
	suspended.Status = "suspended"
	env.snapshots["instance-A"] = &suspended
	expired := *env.snapshots["instance-C"]
	expired.EntitlementEnd = enrollNow
	env.snapshots["instance-C"] = &expired
	for _, instance := range []string{"unknown", "instance-A", "instance-C"} {
		pending := env.begin(t, instance, nil)
		_, err := env.service.Confirm("session-A", enrollOrigin, "synthetic-csrf-A", pending.RequestID)
		wantPairingErr(t, err, "")
	}
}

func TestClientScopeKeyAndPKCESplicingRejected(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, err := env.service.Begin("instance-A", env.parameters(t, map[string]any{"scope": "profile ai:chat"}),
		env.proof(t, EnrollPath, proofOpts{}), "synthetic-peer")
	wantPairingErr(t, err, "")
	_, err = env.service.Begin("instance-A", env.parameters(t, map[string]any{"client_id": identity.ClientID}),
		env.proof(t, EnrollPath, proofOpts{}), "synthetic-peer")
	wantPairingErr(t, err, "")
	badKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// Parameters name the owner's device key; a proof signed by any
	// other key fails the begin-time thumbprint binding.
	_, err = env.service.Begin("instance-A", env.parameters(t, nil),
		env.proof(t, EnrollPath, proofOpts{key: badKey}), "synthetic-peer")
	wantPairingErr(t, err, "invalid_dpop_proof")
	issued := env.confirm(t, env.begin(t, "instance-A", nil))
	_, err = env.service.Exchange(issued.Code, enrollVerifier, identity.InstanceClientID,
		identity.InstanceProfile.Callback, env.proof(t, TokenPath, proofOpts{key: badKey}), "synthetic-peer")
	wantPairingErr(t, err, "")
	_, err = env.service.Exchange(issued.Code, strings.Repeat("b", 43), identity.InstanceClientID,
		identity.InstanceProfile.Callback, env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	wantPairingErr(t, err, "")
	grant := env.exchange(t, issued)
	if len(grant.Scope) != 1 || grant.Scope[0] != "license:heartbeat" {
		t.Fatalf("grant scope %v", grant.Scope)
	}
}

func TestDPoPNonceContextMethodTargetAndReplay(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	empty := ""
	_, err := env.service.Begin("instance-A", env.parameters(t, nil),
		env.proof(t, EnrollPath, proofOpts{nonce: &empty}), "synthetic-peer")
	proofErr := wantProofErr(t, err, "use_dpop_nonce")
	nonce, err := env.service.NonceFor(proofErr)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := env.service.Begin("instance-A", env.parameters(t, nil),
		env.proof(t, EnrollPath, proofOpts{nonce: &nonce}), "synthetic-peer")
	if err != nil {
		t.Fatal(err)
	}
	_ = pending
	desktopNonces, err := identity.NewNonces(enrollNonceKey, enrollSite)
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.service.Begin("instance-A", env.parameters(t, nil),
		env.proof(t, EnrollPath, proofOpts{nonces: desktopNonces}), "synthetic-peer")
	wantProofErr(t, err, "")
	raw := env.proof(t, EnrollPath, proofOpts{})
	if _, err := env.service.Begin("instance-A", env.parameters(t, nil), raw, "synthetic-peer"); err != nil {
		t.Fatal(err)
	}
	_, err = env.service.Begin("instance-A", env.parameters(t, nil), raw, "synthetic-peer")
	wantPairingErr(t, err, "invalid_dpop_proof")
	_, err = env.service.Begin("instance-A", env.parameters(t, nil),
		env.proof(t, EnrollPath, proofOpts{method: "GET"}), "synthetic-peer")
	wantProofErr(t, err, "")
	_, err = env.service.Begin("instance-A", env.parameters(t, nil),
		env.proof(t, EnrollPath, proofOpts{target: enrollOrigin + "/desktop/v1/token"}), "synthetic-peer")
	wantProofErr(t, err, "")
}

func TestConcurrentConfirmHasOneBindingAndOneGrant(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	pendings := []*BeginResult{env.begin(t, "instance-A", nil), env.begin(t, "instance-A", nil)}
	results := make([]string, 2)
	var wg sync.WaitGroup
	for i, pending := range pendings {
		wg.Add(1)
		go func(i int, pending *BeginResult) {
			defer wg.Done()
			issued, err := env.service.Confirm("session-A", enrollOrigin, "synthetic-csrf-A", pending.RequestID)
			if err == nil {
				results[i] = issued.DeviceID
			}
		}(i, pending)
	}
	wg.Wait()
	successes := 0
	for _, r := range results {
		if r != "" {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successes %d", successes)
	}
	if got := env.queryInt(t, "SELECT COUNT(*) FROM instance_registrations"); got != 1 {
		t.Fatalf("registrations %d", got)
	}
	if got := env.queryInt(t, "SELECT COUNT(*) FROM instance_identity_devices"); got != 1 {
		t.Fatalf("devices %d", got)
	}
	if got := env.queryInt(t, "SELECT COUNT(*) FROM instance_identity_codes"); got != 1 {
		t.Fatalf("codes %d", got)
	}
}

func TestConsentCodeExpiryReuseAndRefreshReplayRevokeFamily(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	first := env.begin(t, "instance-A", nil)
	*env.clock += 180
	_, err := env.service.Confirm("session-A", enrollOrigin, "synthetic-csrf-A", first.RequestID)
	wantPairingErr(t, err, "")
	*env.clock = enrollNow
	issued, grant := env.connected(t)
	_, err = env.service.Exchange(issued.Code, enrollVerifier, identity.InstanceClientID,
		identity.InstanceProfile.Callback, env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	wantPairingErr(t, err, "")
	_, err = env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "")
}

func TestAccessExpiryAndRefreshRotation(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	*env.clock += 300
	_, err := env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "invalid_token")
	current, err := env.service.Refresh(grant.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	if err != nil {
		t.Fatal(err)
	}
	if current.RefreshToken == grant.RefreshToken {
		t.Fatal("refresh token did not rotate")
	}
	env.heartbeat(t, current, nil)
	_, err = env.service.Refresh(grant.RefreshToken, identity.InstanceClientID,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	wantPairingErr(t, err, "")
	_, err = env.service.Heartbeat(current.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &current.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "device_revoked")
}

func TestCrossInstanceAndWrongATHOrKeyCannotGetReceipt(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	for _, instance := range []string{"instance-B", "instance-C"} {
		_, err := env.service.Heartbeat(grant.AccessToken,
			env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
			heartbeatPayload(map[string]any{"instance_id": instance}), "synthetic-peer")
		wantPairingErr(t, err, "binding_mismatch")
	}
	wrong := "wrong-token"
	_, err := env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &wrong}),
		heartbeatPayload(nil), "synthetic-peer")
	wantProofErr(t, err, "")
	badKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, err = env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{key: badKey, access: &grant.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "")
	env.heartbeat(t, grant, nil)
}

func TestLiveAccountOwnershipAndEntitlementRechecked(t *testing.T) {
	for _, change := range []string{"disabled_account", "password_stamp", "owner_changed", "license_expired"} {
		t.Run(change, func(t *testing.T) {
			env := newEnrollEnv(t, enrollEnvOpts{})
			_, grant := env.connected(t)
			switch change {
			case "disabled_account":
				mutated := *env.accounts[enrollOwner]
				mutated.Status = "suspended"
				env.accounts[enrollOwner] = &mutated
			case "password_stamp":
				mutated := *env.accounts[enrollOwner]
				mutated.PasswordStamp = "new-stamp"
				env.accounts[enrollOwner] = &mutated
			case "owner_changed":
				mutated := *env.snapshots["instance-A"]
				mutated.Binding.OwnerID = enrollOther
				env.snapshots["instance-A"] = &mutated
			case "license_expired":
				mutated := *env.snapshots["instance-A"]
				mutated.EntitlementEnd = enrollNow
				env.snapshots["instance-A"] = &mutated
			}
			_, err := env.service.Heartbeat(grant.AccessToken,
				env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
				heartbeatPayload(nil), "synthetic-peer")
			wantPairingErr(t, err, "")
			if got := env.queryInt(t, "SELECT sequence FROM instance_registrations"); got != 0 {
				t.Fatalf("sequence %d", got)
			}
			if change == "disabled_account" || change == "password_stamp" {
				if got := env.queryInt(t, "SELECT revoked_at FROM instance_identity_devices"); got != enrollNow {
					t.Fatalf("revoked_at %d", got)
				}
			}
		})
	}
}

func TestOwnerRevokeDoesNotAllowSilentRebinding(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	_, err := env.service.RevokeOwner("session-B", enrollOrigin, "synthetic-csrf-B", "instance-A")
	wantPairingErr(t, err, "")
	result, err := env.service.RevokeOwner("session-A", enrollOrigin, "synthetic-csrf-A", "instance-A")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Revoked {
		t.Fatal("not revoked")
	}
	_, err = env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "device_revoked")
	pending := env.begin(t, "instance-A", nil)
	_, err = env.service.Confirm("session-A", enrollOrigin, "synthetic-csrf-A", pending.RequestID)
	wantPairingErr(t, err, "instance_already_bound")
}

func TestGrantStoreContainsDigestsNotCredentials(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	issued, grant := env.connected(t)
	rawProof := env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken})
	if _, err := env.service.Heartbeat(grant.AccessToken, rawProof, heartbeatPayload(nil), "synthetic-peer"); err != nil {
		t.Fatal(err)
	}
	dump := env.dumpTables(t, "instance_identity_codes", "instance_identity_tokens",
		"instance_identity_devices", "instance_identity_proofs",
		"instance_enrollments", "instance_registrations")
	for _, secret := range []string{issued.Code, grant.AccessToken, grant.RefreshToken, enrollVerifier, rawProof} {
		if strings.Contains(dump, secret) {
			t.Fatalf("secret present in store dump: %.12q...", secret)
		}
	}
}

func TestOpaqueIDAndMalformedConsentInputDoNotBypass(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	pending := env.begin(t, "instance-A", nil)
	_, err := env.service.Confirm("session-A", enrollOrigin, "非ascii", pending.RequestID)
	wantPairingErr(t, err, "")
	_, err = env.service.Confirm("session-A", enrollOrigin, "synthetic-csrf-A", "not-a-uuid")
	wantPairingErr(t, err, "")
	issued := env.confirm(t, pending)
	grant := env.exchange(t, issued)
	if grant.Subject != enrollOwner {
		t.Fatalf("subject %q", grant.Subject)
	}
}

func TestUnreviewedProfileAndTransactionlessIssueRejected(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	tampered := *identity.InstanceProfile
	tampered.TablePrefix = "injected;drop_"
	_, err := identity.NewStore(identity.StoreConfig{
		DB: env.factory, Now: func() int64 { return *env.clock },
		LoadAccount: func(*identity.Conn, any) (*identity.Account, error) { return nil, nil },
		Audit:       func(*identity.Conn, string, string, any) error { return nil },
		Origin:      enrollOrigin, SiteID: enrollSite, RateKey: enrollRateKey,
		Profile: &tampered,
	})
	if err == nil {
		t.Fatal("unreviewed profile accepted")
	}
	err = env.store.WithConn(func(c *identity.Conn) error {
		_, err := env.store.IssueInTransaction(c, enrollOwner, env.parameters(t, nil), nextConsentForTest())
		return err
	})
	if err == nil || err.Error() != "Issuance transaction required" {
		t.Fatalf("transactionless issue: %v", err)
	}
}

var testConsentSeq int

func nextConsentForTest() string {
	testConsentSeq++
	return fmt.Sprintf("consent-%026d", testConsentSeq)
}

func TestHeartbeatProofReplayCannotAdvanceSequence(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	raw := env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken})
	if _, err := env.service.Heartbeat(grant.AccessToken, raw, heartbeatPayload(nil), "synthetic-peer"); err != nil {
		t.Fatal(err)
	}
	_, err := env.service.Heartbeat(grant.AccessToken, raw, heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "invalid_dpop_proof")
	if got := env.queryInt(t, "SELECT sequence FROM instance_registrations"); got != 1 {
		t.Fatalf("sequence %d", got)
	}
}

func TestConcurrentHeartbeatSameClockHasOneReceipt(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	raws := []string{
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
	}
	results := make([]any, 2)
	var wg sync.WaitGroup
	for i, raw := range raws {
		wg.Add(1)
		go func(i int, raw string) {
			defer wg.Done()
			result, err := env.service.Heartbeat(grant.AccessToken, raw, heartbeatPayload(nil), "synthetic-peer")
			if err != nil {
				if pe, ok := err.(*identity.PairingError); ok {
					results[i] = pe.Code
				} else {
					results[i] = err.Error()
				}
				return
			}
			results[i] = result
		}(i, raw)
	}
	wg.Wait()
	successes := 0
	tooSoon := false
	for _, r := range results {
		if _, ok := r.(*HeartbeatResult); ok {
			successes++
		}
		if r == "heartbeat_too_soon" {
			tooSoon = true
		}
	}
	if successes != 1 || !tooSoon {
		t.Fatalf("results %v", results)
	}
	if got := env.queryInt(t, "SELECT sequence FROM instance_registrations"); got != 1 {
		t.Fatalf("sequence %d", got)
	}
}

func TestServerClockRollbackAndBadSignerCannotMint(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	original := env.service.Signer
	env.service.Signer = func(b Binding, now, revision, entitlementEnd, sequence int64, challengeID string) (string, error) {
		return original(b, now, revision, entitlementEnd, 2, challengeID)
	}
	_, err := env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "invalid_authority_receipt")
	if got := env.queryInt(t, "SELECT sequence FROM instance_registrations"); got != 0 {
		t.Fatalf("sequence %d", got)
	}
	env.service.Signer = original
	env.heartbeat(t, grant, nil)
	*env.clock--
	_, err = env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "authority_clock_rollback")
}

func TestExpiredLicenseDoesNotPreventOwnGrantRevocation(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	mutated := *env.snapshots["instance-A"]
	mutated.EntitlementEnd = enrollNow
	env.snapshots["instance-A"] = &mutated
	result, err := env.service.RevokeOwner("session-A", enrollOrigin, "synthetic-csrf-A", "instance-A")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Revoked {
		t.Fatal("not revoked")
	}
	_, err = env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "device_revoked")
}

func TestProfileSQLNeverRewritesBoundOwnerOrInstanceValues(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	owner := "desktop_owner"
	env.accounts[owner] = &identity.Account{Subject: owner, Status: "active", PasswordStamp: "desktop_stamp"}
	env.sessions["session-extra"] = map[string]any{"uid": owner, "csrf": "synthetic-extra", "auth_at": enrollNow}
	b := Binding{OwnerID: owner, OrderID: "desktop_order", LicenseID: "desktop_license", InstanceID: "desktop_instance"}
	env.snapshots[b.InstanceID] = &AuthoritySnapshot{Binding: b, Revision: 3, EntitlementEnd: enrollNow + 3600, Status: "active"}
	pending := env.begin(t, b.InstanceID, nil)
	issued, err := env.service.Confirm("session-extra", enrollOrigin, "synthetic-extra", pending.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	grant := env.exchange(t, issued)
	if grant.Subject != owner {
		t.Fatalf("subject %q", grant.Subject)
	}
	result, err := env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		heartbeatPayload(map[string]any{"instance_id": b.InstanceID}), "synthetic-peer")
	if err != nil {
		t.Fatal(err)
	}
	lease, err := VerifyReceipt(result.Receipt, env.trust, &b, enrollChallenge, enrollNow)
	if err != nil {
		t.Fatal(err)
	}
	if lease.LicenseID != "desktop_license" {
		t.Fatalf("lease license %q", lease.LicenseID)
	}
}

func TestRestartRetainsBindingAndCounter(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	env.heartbeat(t, grant, nil)
	store2, err := identity.NewStore(identity.StoreConfig{
		DB: env.factory, Now: func() int64 { return *env.clock },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) {
			name, _ := uid.(string)
			return env.accounts[name], nil
		},
		Audit:  env.store.Audit,
		Origin: enrollOrigin, SiteID: enrollSite, RateKey: enrollRateKey,
		Profile: identity.InstanceProfile,
	})
	if err != nil {
		t.Fatal(err)
	}
	service2, err := NewInstanceService(InstanceServiceConfig{
		Store: store2, Nonces: env.nonces,
		LoadSession: env.service.LoadSession, LoadBinding: env.service.LoadBinding,
		Signer: env.service.Signer, Trust: env.trust, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service2.Initialize(); err != nil {
		t.Fatal(err)
	}
	env.service = service2
	env.store = store2
	*env.clock++
	result := env.heartbeat(t, grant, nil)
	lease, err := VerifyReceipt(result.Receipt, env.trust, &env.snapshots["instance-A"].Binding,
		enrollChallenge, enrollNow+1)
	if err != nil {
		t.Fatal(err)
	}
	if lease.Sequence != 2 || lease.IssuedAt != enrollNow+1 {
		t.Fatalf("lease %+v", lease)
	}
	pending := env.begin(t, "instance-A", nil)
	_, err = env.service.Confirm("session-A", enrollOrigin, "synthetic-csrf-A", pending.RequestID)
	wantPairingErr(t, err, "instance_already_bound")
}

func TestAuthorityRevisionHighwaterCannotRollBack(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	_, grant := env.connected(t)
	mutated := *env.snapshots["instance-A"]
	mutated.Revision = 4
	env.snapshots["instance-A"] = &mutated
	env.heartbeat(t, grant, nil)
	*env.clock++
	mutated.Revision = 3
	env.snapshots["instance-A"] = &mutated
	_, err := env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "binding_changed")
	raw, err := env.factory()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	var sequence, revision int64
	if err := raw.QueryRow("SELECT sequence, binding_revision FROM instance_registrations").Scan(&sequence, &revision); err != nil {
		t.Fatal(err)
	}
	if sequence != 1 || revision != 4 {
		t.Fatalf("sequence %d revision %d", sequence, revision)
	}
}

func TestProfileIsolationAndSiteSwitch(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	desktopStore, err := identity.NewStore(identity.StoreConfig{
		DB: env.factory, Now: func() int64 { return *env.clock },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) {
			if id, ok := uid.(int64); ok && id == 1 {
				return &identity.Account{Subject: "desktop-subject", Status: "active", PasswordStamp: "stamp"}, nil
			}
			return nil, nil
		},
		Audit:  env.store.Audit,
		Origin: enrollOrigin, SiteID: enrollSite, RateKey: enrollRateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if desktopStore.SQL(identity.GrantSchema) != identity.GrantSchema {
		t.Fatal("desktop profile rewrote its own schema")
	}
	if err := desktopStore.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := desktopStore.SetSiteAllowed(true, "synthetic-admin"); err != nil {
		t.Fatal(err)
	}
	challenge, err := identity.Challenge(enrollVerifier)
	if err != nil {
		t.Fatal(err)
	}
	desktopParams := map[string]any{
		"client_id": identity.ClientID, "redirect_uri": identity.Callback,
		"code_challenge_method": "S256", "code_challenge": challenge,
		"state": "synthetic_state_" + strings.Repeat("x", 16), "dpop_jkt": env.thumb,
		"scope": "profile",
	}
	issued, err := desktopStore.Issue(int64(1), desktopParams, nextConsentForTest())
	if err != nil {
		t.Fatal(err)
	}
	desktopNonces, err := identity.NewNonces(enrollNonceKey, enrollSite)
	if err != nil {
		t.Fatal(err)
	}
	rawProof := env.proof(t, "/desktop/v1/token", proofOpts{nonces: desktopNonces})
	verified, err := identity.Verify(rawProof, "POST", enrollOrigin+"/desktop/v1/token",
		enrollNow, desktopNonces, nil)
	if err != nil {
		t.Fatal(err)
	}
	desktopGrant, err := desktopStore.Exchange(issued.Code, enrollVerifier, identity.ClientID,
		identity.Callback, verified)
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.service.Heartbeat(desktopGrant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &desktopGrant.AccessToken}),
		heartbeatPayload(nil), "synthetic-peer")
	wantPairingErr(t, err, "invalid_token")
	_, instanceGrant := env.connected(t)
	statusProof := env.proof(t, "/desktop/v1/status", proofOpts{
		nonces: desktopNonces, access: &instanceGrant.AccessToken, method: "GET"})
	verifiedStatus, err := identity.Verify(statusProof, "GET", enrollOrigin+"/desktop/v1/status",
		enrollNow, desktopNonces, &instanceGrant.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	_, err = desktopStore.Status(instanceGrant.AccessToken, verifiedStatus)
	wantPairingErr(t, err, "invalid_token")
	if err := env.store.SetSiteAllowed(false, "synthetic-admin"); err != nil {
		t.Fatal(err)
	}
	desktopSettings, err := desktopStore.SiteSettings()
	if err != nil {
		t.Fatal(err)
	}
	instanceSettings, err := env.store.SiteSettings()
	if err != nil {
		t.Fatal(err)
	}
	if !desktopSettings.Allowed || instanceSettings.Allowed {
		t.Fatalf("settings desktop=%v instance=%v", desktopSettings.Allowed, instanceSettings.Allowed)
	}
}
