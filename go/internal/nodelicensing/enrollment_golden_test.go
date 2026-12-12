package licensing

// Differential replay of the enrollment_flow section of
// go/fixtures/identity/identity_golden.json: the whole
// begin -> preview -> confirm -> exchange -> heartbeat chain, scripted
// against the real Python InstanceService with a fixed clock, fixed
// device key and fixed receipt signer, replayed here against the Go
// service under the same conditions.

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/nodeidentity"
)

type enrollFxStep struct {
	Name   string          `json:"name"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
	Code   string          `json:"code"`
	Status int             `json:"status"`
}

type enrollFxFile struct {
	Meta struct {
		Now             int64  `json:"now"`
		Site            string `json:"site"`
		NonceKeyHex     string `json:"nonce_key_hex"`
		DeviceScalarHex string `json:"device_scalar_hex"`
		Thumbprint      string `json:"thumbprint"`
	} `json:"meta"`
	EnrollmentFlow []enrollFxStep `json:"enrollment_flow"`
}

func loadEnrollFixtures(t *testing.T) *enrollFxFile {
	t.Helper()
	raw, err := legacybrand.ReadFixture(filepath.Join("..", "..", "fixtures", "identity", "identity_golden.json"))
	if err != nil {
		t.Fatalf("read fixtures: %v", err)
	}
	var fx enrollFxFile
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse fixtures: %v", err)
	}
	return &fx
}

func enrollStep(t *testing.T, fx *enrollFxFile, name string) enrollFxStep {
	t.Helper()
	for _, s := range fx.EnrollmentFlow {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("fixture step %q missing", name)
	return enrollFxStep{}
}

func checkEnrollStep(t *testing.T, step enrollFxStep, err error) {
	t.Helper()
	if step.Error == "" {
		if err != nil {
			t.Fatalf("%s: expected success, got %v", step.Name, err)
		}
		return
	}
	pe, ok := err.(*identity.PairingError)
	if !ok {
		t.Fatalf("%s: expected PairingError %s, got %T (%v)", step.Name, step.Code, err, err)
	}
	if pe.Code != step.Code || pe.Status != step.Status {
		t.Fatalf("%s: expected %s/%d, got %s/%d", step.Name, step.Code, step.Status, pe.Code, pe.Status)
	}
}

func enrollResultMap(t *testing.T, step enrollFxStep) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(step.Result))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("%s: result is not an object: %v", step.Name, err)
	}
	return m
}

func fxInt(t *testing.T, m map[string]any, key string) int64 {
	t.Helper()
	n, ok := m[key].(json.Number)
	if !ok {
		t.Fatalf("key %s is %T, want number", key, m[key])
	}
	v, err := n.Int64()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestGoldenEnrollmentFlow(t *testing.T) {
	fx := loadEnrollFixtures(t)
	deviceKey := ecdsaKeyFromScalar(t, fx.Meta.DeviceScalarHex)
	counter := 0
	signer := func(b Binding, now, revision, entitlementEnd, sequence int64, challengeID string) (string, error) {
		counter++
		return IssueReceipt(deviceKey, "golden-key-1", enrollOrigin, &b, now, revision,
			entitlementEnd, sequence, challengeID, fmt.Sprintf("golden_receipt_%03d", counter))
	}
	trust, err := NewReceiptTrust(enrollOrigin,
		map[string]*ecdsa.PublicKey{"golden-key-1": &deviceKey.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	env := newEnrollEnv(t, enrollEnvOpts{deviceKey: deviceKey, signer: signer, trust: trust})
	if env.thumb != fx.Meta.Thumbprint {
		t.Fatalf("device thumbprint %q != fixture %q", env.thumb, fx.Meta.Thumbprint)
	}
	// Mirror the generator: session-B is only registered before the
	// known-session wrong-owner step.
	delete(env.sessions, "session-B")

	challenge, err := identity.Challenge(enrollVerifier)
	if err != nil {
		t.Fatal(err)
	}
	parameters := map[string]any{
		"client_id": identity.InstanceClientID, "redirect_uri": identity.InstanceProfile.Callback,
		"code_challenge_method": "S256", "code_challenge": challenge,
		"state":    "synthetic_pending_state_" + "00000000000000000000000000000000",
		"dpop_jkt": env.thumb, "scope": "license:heartbeat",
	}
	payload := func() map[string]any {
		return map[string]any{
			"schema_version": 1, "instance_id": "instance-A",
			"challenge_id": enrollChallenge, "last_sequence": 0,
		}
	}

	step := enrollStep(t, fx, "begin")
	pending, err := env.service.Begin("instance-A", parameters,
		env.proof(t, EnrollPath, proofOpts{}), "synthetic-peer")
	checkEnrollStep(t, step, err)
	if pending.ExpiresAt != fxInt(t, enrollResultMap(t, step), "expires_at") {
		t.Fatalf("begin expires_at %d != fixture", pending.ExpiresAt)
	}

	step = enrollStep(t, fx, "preview")
	preview, err := env.service.Preview("session-A", enrollOrigin, "synthetic-csrf-A", pending.RequestID)
	checkEnrollStep(t, step, err)
	want := enrollResultMap(t, step)
	if preview.InstanceID != want["instance_id"] || preview.OrderID != want["order_id"] ||
		preview.LicenseID != want["license_id"] ||
		preview.EntitlementEnd != fxInt(t, want, "entitlement_end") ||
		preview.ExpiresAt != fxInt(t, want, "expires_at") {
		t.Fatalf("preview %+v != fixture %v", preview, want)
	}

	step = enrollStep(t, fx, "preview_wrong_owner")
	_, err = env.service.Preview("session-B", enrollOrigin, "synthetic-csrf-B", pending.RequestID)
	checkEnrollStep(t, step, err)

	env.sessions["session-B"] = map[string]any{"uid": enrollOther, "csrf": "synthetic-csrf-B", "auth_at": enrollNow}
	step = enrollStep(t, fx, "preview_wrong_owner_known_session")
	_, err = env.service.Preview("session-B", enrollOrigin, "synthetic-csrf-B", pending.RequestID)
	checkEnrollStep(t, step, err)

	step = enrollStep(t, fx, "confirm")
	issued, err := env.service.Confirm("session-A", enrollOrigin, "synthetic-csrf-A", pending.RequestID)
	checkEnrollStep(t, step, err)
	if issued.State != enrollResultMap(t, step)["state"] {
		t.Fatalf("confirm state %q != fixture", issued.State)
	}

	step = enrollStep(t, fx, "confirm_replay")
	_, err = env.service.Confirm("session-A", enrollOrigin, "synthetic-csrf-A", pending.RequestID)
	checkEnrollStep(t, step, err)

	step = enrollStep(t, fx, "exchange_wrong_verifier")
	_, err = env.service.Exchange(issued.Code, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		identity.InstanceClientID, identity.InstanceProfile.Callback,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	checkEnrollStep(t, step, err)

	step = enrollStep(t, fx, "exchange")
	grant, err := env.service.Exchange(issued.Code, enrollVerifier,
		identity.InstanceClientID, identity.InstanceProfile.Callback,
		env.proof(t, TokenPath, proofOpts{}), "synthetic-peer")
	checkEnrollStep(t, step, err)
	want = enrollResultMap(t, step)
	var grantScopes []string
	for _, s := range want["scope"].([]any) {
		grantScopes = append(grantScopes, s.(string))
	}
	if grant.Site != want["site"] || grant.Subject != want["subject"] ||
		grant.TokenType != want["token_type"] ||
		grant.ExpiresAt != fxInt(t, want, "expires_at") ||
		grant.AccessToken[:6] != want["access_prefix"] ||
		grant.RefreshToken[:6] != want["refresh_prefix"] ||
		!reflect.DeepEqual(grant.Scope, grantScopes) {
		t.Fatalf("exchange grant %+v != fixture %v", grant, want)
	}

	runHeartbeat := func(name string) (map[string]any, string) {
		step := enrollStep(t, fx, name)
		rawProof := env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken})
		reply, err := env.service.Heartbeat(grant.AccessToken, rawProof, payload(), "synthetic-peer")
		checkEnrollStep(t, step, err)
		lease, err := VerifyReceipt(reply.Receipt, trust, &env.snapshots["instance-A"].Binding,
			enrollChallenge, *env.clock)
		if err != nil {
			t.Fatalf("%s: verify receipt: %v", name, err)
		}
		return map[string]any{
			"schema_version":  int64(reply.SchemaVersion),
			"sequence":        lease.Sequence,
			"issued_at":       lease.IssuedAt,
			"revision":        lease.Revision,
			"entitlement_end": lease.EntitlementEnd,
			"receipt_id":      lease.ReceiptID,
		}, rawProof
	}
	compareLease := func(name string, got map[string]any) {
		want := enrollResultMap(t, enrollStep(t, fx, name))
		for _, key := range []string{"schema_version", "sequence", "issued_at", "revision", "entitlement_end"} {
			if got[key] != fxInt(t, want, key) {
				t.Fatalf("%s: lease %s = %v, fixture %v", name, key, got[key], want[key])
			}
		}
		if got["receipt_id"] != want["receipt_id"] {
			t.Fatalf("%s: receipt_id %v != fixture %v", name, got["receipt_id"], want["receipt_id"])
		}
	}

	lease1, firstProof := runHeartbeat("heartbeat")
	compareLease("heartbeat", lease1)

	step = enrollStep(t, fx, "heartbeat_proof_replay")
	_, err = env.service.Heartbeat(grant.AccessToken, firstProof, payload(), "synthetic-peer")
	checkEnrollStep(t, step, err)

	step = enrollStep(t, fx, "heartbeat_too_soon")
	_, err = env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}), payload(), "synthetic-peer")
	checkEnrollStep(t, step, err)

	step = enrollStep(t, fx, "advance_clock")
	*env.clock++
	if *env.clock != fxInt(t, enrollResultMap(t, step), "now") {
		t.Fatalf("clock %d != fixture", *env.clock)
	}

	lease2, _ := runHeartbeat("heartbeat_second")
	compareLease("heartbeat_second", lease2)

	step = enrollStep(t, fx, "revoke_owner")
	revoked, err := env.service.RevokeOwner("session-A", enrollOrigin, "synthetic-csrf-A", "instance-A")
	checkEnrollStep(t, step, err)
	if !revoked.Revoked || enrollResultMap(t, step)["revoked"] != true {
		t.Fatalf("revoke result %+v", revoked)
	}

	step = enrollStep(t, fx, "heartbeat_after_revoke")
	_, err = env.service.Heartbeat(grant.AccessToken,
		env.proof(t, HeartbeatPath, proofOpts{access: &grant.AccessToken}), payload(), "synthetic-peer")
	checkEnrollStep(t, step, err)

	step = enrollStep(t, fx, "audit_kinds")
	raw, err := env.factory()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	rows, err := raw.Query("SELECT kind FROM synthetic_audit ORDER BY rowid")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var kinds []string
	for rows.Next() {
		var kind string
		if err := rows.Scan(&kind); err != nil {
			t.Fatal(err)
		}
		kinds = append(kinds, kind)
	}
	var wantKinds []string
	var rawKinds []any
	if err := json.Unmarshal(step.Result, &rawKinds); err != nil {
		t.Fatal(err)
	}
	for _, k := range rawKinds {
		wantKinds = append(wantKinds, k.(string))
	}
	if !reflect.DeepEqual(kinds, wantKinds) {
		t.Fatalf("audit kinds %v != fixture %v", kinds, wantKinds)
	}
}
