package identity

// Differential tests against golden fixtures exported from the Python
// implementation (see go/fixtures/generate_identity_golden.py). Every
// case in the JSON file was produced by running the real Python
// functions, so a green run here means the Go port agrees with Python on
// every probed input.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

type fxOutcome struct {
	Result     json.RawMessage `json:"result"`
	Error      string          `json:"error"`
	Code       string          `json:"code"`
	Status     int             `json:"status"`
	Thumbprint string          `json:"thumbprint"`
	Message    string          `json:"message"`
}

type fxFile struct {
	Meta struct {
		Now             int64             `json:"now"`
		Site            string            `json:"site"`
		OtherSite       string            `json:"other_site"`
		TokenURL        string            `json:"token_url"`
		NonceKeyHex     string            `json:"nonce_key_hex"`
		RateKeyHex      string            `json:"rate_key_hex"`
		DeviceScalarHex string            `json:"device_scalar_hex"`
		Thumbprint      string            `json:"thumbprint"`
		JWK             map[string]string `json:"jwk"`
	} `json:"meta"`
	Thumbprint []struct {
		Name string            `json:"name"`
		JWK  map[string]string `json:"jwk"`
		fxOutcome
	} `json:"thumbprint"`
	Nonces []struct {
		Name       string `json:"name"`
		Nonce      string `json:"nonce"`
		Thumbprint string `json:"thumbprint"`
		Now        int64  `json:"now"`
		fxOutcome
	} `json:"nonces"`
	DPoPVerify []struct {
		Name        string  `json:"name"`
		Token       string  `json:"token"`
		AccessToken *string `json:"access_token"`
		NonceSite   string  `json:"nonce_site"`
		fxOutcome
	} `json:"dpop_verify"`
	AuthorizationParameters []struct {
		Name       string         `json:"name"`
		Profile    string         `json:"profile"`
		Parameters map[string]any `json:"parameters"`
		fxOutcome
	} `json:"authorization_parameters"`
	Challenge []struct {
		Name     string `json:"name"`
		Verifier string `json:"verifier"`
		fxOutcome
	} `json:"challenge"`
	VerifyChallenge []struct {
		Name     string `json:"name"`
		Verifier string `json:"verifier"`
		Expected string `json:"expected"`
		fxOutcome
	} `json:"verify_challenge"`
	Identity []struct {
		Name   string `json:"name"`
		Origin string `json:"origin"`
		SiteID string `json:"site_id"`
		fxOutcome
	} `json:"identity"`
	Callback []struct {
		Name   string `json:"name"`
		Origin string `json:"origin"`
		State  string `json:"state"`
		Code   string `json:"code"`
		fxOutcome
	} `json:"callback"`
	Origins []struct {
		Name   string `json:"name"`
		Input  string `json:"input"`
		Result string `json:"result"`
	} `json:"origins"`
	LoginRemaining []struct {
		Name              string `json:"name"`
		PasswordAvailable bool   `json:"password_available"`
		PasskeyCount      int64  `json:"passkey_count"`
		OAuthCount        int64  `json:"oauth_count"`
		fxOutcome
	} `json:"login_remaining"`
	LoginRecent []struct {
		Name       string          `json:"name"`
		Session    json.RawMessage `json:"session"`
		Now        int64           `json:"now"`
		MaximumAge *int64          `json:"maximum_age"`
		fxOutcome
	} `json:"login_recent"`
	StoreFlow []fxStep `json:"store_flow"`
}

type fxStep struct {
	Name string `json:"name"`
	fxOutcome
}

func loadIdentityFixtures(t *testing.T) *fxFile {
	t.Helper()
	raw, err := legacybrand.ReadFixture(filepath.Join("..", "..", "fixtures", "identity", "identity_golden.json"))
	if err != nil {
		t.Fatalf("read fixtures: %v", err)
	}
	var fx fxFile
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse fixtures: %v", err)
	}
	return &fx
}

func checkOutcome(t *testing.T, name string, oc fxOutcome, err error) {
	t.Helper()
	if oc.Error == "" {
		if err != nil {
			t.Fatalf("%s: expected success, got error %v", name, err)
		}
		return
	}
	if err == nil {
		t.Fatalf("%s: expected %s, got success", name, oc.Error)
	}
	switch oc.Error {
	case "PairingError":
		var pe *PairingError
		if !errors.As(err, &pe) {
			t.Fatalf("%s: expected PairingError, got %T (%v)", name, err, err)
		}
		if pe.Code != oc.Code || pe.Status != oc.Status {
			t.Fatalf("%s: expected %s/%d, got %s/%d", name, oc.Code, oc.Status, pe.Code, pe.Status)
		}
	case "ProofError":
		var pe *ProofError
		if !errors.As(err, &pe) {
			t.Fatalf("%s: expected ProofError, got %T (%v)", name, err, err)
		}
		if pe.Code != oc.Code || pe.Thumbprint != oc.Thumbprint {
			t.Fatalf("%s: expected proof error %s thumb %q, got %s thumb %q",
				name, oc.Code, oc.Thumbprint, pe.Code, pe.Thumbprint)
		}
	default:
		if err.Error() != oc.Message {
			t.Fatalf("%s: expected %s %q, got %v", name, oc.Error, oc.Message, err)
		}
	}
}

func resultString(t *testing.T, oc fxOutcome) string {
	t.Helper()
	var s string
	if err := json.Unmarshal(oc.Result, &s); err != nil {
		t.Fatalf("result is not a string: %v", err)
	}
	return s
}

func TestGoldenThumbprint(t *testing.T) {
	fx := loadIdentityFixtures(t)
	for _, tc := range fx.Thumbprint {
		jwk := make(map[string]any, len(tc.JWK))
		for k, v := range tc.JWK {
			jwk[k] = v
		}
		got, err := PublicThumbprint(jwk)
		checkOutcome(t, tc.Name, tc.fxOutcome, err)
		if tc.Error == "" && got != resultString(t, tc.fxOutcome) {
			t.Fatalf("%s: thumbprint %q != fixture %q", tc.Name, got, resultString(t, tc.fxOutcome))
		}
	}
}

func TestGoldenNonces(t *testing.T) {
	fx := loadIdentityFixtures(t)
	key, err := hex.DecodeString(fx.Meta.NonceKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	nonces, err := NewNonces(key, fx.Meta.Site)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range fx.Nonces {
		if tc.Nonce == "" { // issue case
			// Python's issue embeds 16 random bytes, so the recorded
			// string itself cannot be reproduced; equivalence is the
			// wire shape (8-byte big-endian issue time + 16 random
			// bytes + 32-byte MAC) plus acceptance by Valid — and the
			// valid cases below prove the MAC framing matches Python's
			// by validating Python-issued nonces.
			got, err := nonces.Issue(tc.Thumbprint, tc.Now)
			checkOutcome(t, tc.Name, tc.fxOutcome, err)
			if tc.Error == "" {
				raw, err := Unb64(got)
				if err != nil || len(raw) != 56 {
					t.Fatalf("%s: issued nonce shape wrong (%v)", tc.Name, err)
				}
				issued := int64(0)
				for _, b := range raw[:8] {
					issued = issued<<8 | int64(b)
				}
				if issued != tc.Now {
					t.Fatalf("%s: issued time %d != %d", tc.Name, issued, tc.Now)
				}
				if !nonces.Valid(got, tc.Thumbprint, tc.Now) {
					t.Fatalf("%s: own issued nonce does not validate", tc.Name)
				}
			}
			continue
		}
		got := nonces.Valid(tc.Nonce, tc.Thumbprint, tc.Now)
		var want bool
		if err := json.Unmarshal(tc.Result, &want); err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		if got != want {
			t.Fatalf("%s: valid=%v, fixture %v", tc.Name, got, want)
		}
	}
}

func TestGoldenDPoPVerify(t *testing.T) {
	fx := loadIdentityFixtures(t)
	key, err := hex.DecodeString(fx.Meta.NonceKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	siteNonces, err := NewNonces(key, fx.Meta.Site)
	if err != nil {
		t.Fatal(err)
	}
	otherNonces, err := NewNonces(key, fx.Meta.OtherSite)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range fx.DPoPVerify {
		pool := siteNonces
		if tc.NonceSite == "other" {
			pool = otherNonces
		}
		proof, err := Verify(tc.Token, "POST", fx.Meta.TokenURL, fx.Meta.Now, pool, tc.AccessToken)
		checkOutcome(t, tc.Name, tc.fxOutcome, err)
		if tc.Error == "" {
			var want struct {
				Thumbprint string `json:"thumbprint"`
				JTI        string `json:"jti"`
				IssuedAt   int64  `json:"issued_at"`
			}
			if err := json.Unmarshal(tc.Result, &want); err != nil {
				t.Fatalf("%s: %v", tc.Name, err)
			}
			if proof.Thumbprint != want.Thumbprint || proof.JTI != want.JTI || proof.IssuedAt != want.IssuedAt {
				t.Fatalf("%s: proof %+v != fixture %+v", tc.Name, proof, want)
			}
		}
	}
}

func TestGoldenAuthorizationParameters(t *testing.T) {
	fx := loadIdentityFixtures(t)
	for _, tc := range fx.AuthorizationParameters {
		profile := DesktopProfile
		if tc.Profile == "instance" {
			profile = InstanceProfile
		}
		got, err := AuthorizationParameters(tc.Parameters, profile)
		checkOutcome(t, tc.Name, tc.fxOutcome, err)
		if tc.Error == "" {
			var want struct {
				ClientID    string   `json:"client_id"`
				RedirectURI string   `json:"redirect_uri"`
				State       string   `json:"state"`
				Challenge   string   `json:"challenge"`
				DPoPJKT     string   `json:"dpop_jkt"`
				Scopes      []string `json:"scopes"`
			}
			if err := json.Unmarshal(tc.Result, &want); err != nil {
				t.Fatalf("%s: %v", tc.Name, err)
			}
			if got.ClientID != want.ClientID || got.RedirectURI != want.RedirectURI ||
				got.State != want.State || got.Challenge != want.Challenge ||
				got.DPoPJKT != want.DPoPJKT || !reflect.DeepEqual(got.Scopes, want.Scopes) {
				t.Fatalf("%s: params %+v != fixture %+v", tc.Name, got, want)
			}
		}
	}
}

func TestGoldenChallengeAndVerify(t *testing.T) {
	fx := loadIdentityFixtures(t)
	for _, tc := range fx.Challenge {
		got, err := Challenge(tc.Verifier)
		checkOutcome(t, tc.Name, tc.fxOutcome, err)
		if tc.Error == "" && got != resultString(t, tc.fxOutcome) {
			t.Fatalf("%s: challenge %q != fixture %q", tc.Name, got, resultString(t, tc.fxOutcome))
		}
	}
	for _, tc := range fx.VerifyChallenge {
		err := VerifyChallenge(tc.Verifier, tc.Expected)
		checkOutcome(t, tc.Name, tc.fxOutcome, err)
	}
}

func TestGoldenIdentityAndCallback(t *testing.T) {
	fx := loadIdentityFixtures(t)
	for _, tc := range fx.Identity {
		origin, site, err := Identity(tc.Origin, tc.SiteID)
		checkOutcome(t, tc.Name, tc.fxOutcome, err)
		if tc.Error == "" {
			var want []string
			if err := json.Unmarshal(tc.Result, &want); err != nil {
				t.Fatalf("%s: %v", tc.Name, err)
			}
			if origin != want[0] || site != want[1] {
				t.Fatalf("%s: identity (%q,%q) != fixture %v", tc.Name, origin, site, want)
			}
		}
	}
	for _, tc := range fx.Callback {
		got := CallbackURL(tc.Origin, tc.State, tc.Code)
		if got != resultString(t, tc.fxOutcome) {
			t.Fatalf("%s: callback %q != fixture %q", tc.Name, got, resultString(t, tc.fxOutcome))
		}
	}
}

func TestGoldenOrigins(t *testing.T) {
	fx := loadIdentityFixtures(t)
	for _, tc := range fx.Origins {
		if got := CanonicalHTTPSOrigin(tc.Input); got != tc.Result {
			t.Fatalf("%s: origin %q -> %q, fixture %q", tc.Name, tc.Input, got, tc.Result)
		}
	}
}

func TestGoldenLoginMethods(t *testing.T) {
	fx := loadIdentityFixtures(t)
	for _, tc := range fx.LoginRemaining {
		err := RequireRemainingLoginMethod(tc.PasswordAvailable, tc.PasskeyCount, tc.OAuthCount)
		checkOutcome(t, tc.Name, tc.fxOutcome, err)
	}
	for _, tc := range fx.LoginRecent {
		dec := json.NewDecoder(bytes.NewReader(tc.Session))
		dec.UseNumber()
		var session map[string]any
		if err := dec.Decode(&session); err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		age := int64(300)
		if tc.MaximumAge != nil {
			age = *tc.MaximumAge
		}
		err := RequireRecentIdentityAuth(session, tc.Now, age)
		if tc.Error == "" {
			if err != nil {
				t.Fatalf("%s: expected ok, got %v", tc.Name, err)
			}
			continue
		}
		if !errors.Is(err, ErrPermission) || !strings.Contains(err.Error(), tc.Message) {
			t.Fatalf("%s: expected permission error containing %q, got %v", tc.Name, tc.Message, err)
		}
	}
}

func stepByName(t *testing.T, steps []fxStep, name string) fxStep {
	t.Helper()
	for _, s := range steps {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("fixture step %q missing", name)
	return fxStep{}
}

func resultMap(t *testing.T, oc fxOutcome) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(oc.Result))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("result is not an object: %v", err)
	}
	return m
}

func numEq(v any, want int64) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	got, err := n.Int64()
	return err == nil && got == want
}

// TestGoldenStoreFlow replays the scripted desktop-profile store scenario
// from the fixture generator, comparing every recorded projection and
// error against the Go store driven by the same fixed clock and accounts.
func TestGoldenStoreFlow(t *testing.T) {
	fx := loadIdentityFixtures(t)
	env := newStoreTestEnv(t, false)
	store := env.store
	if err := store.Initialize(); err != nil {
		t.Fatal(err)
	}
	jkt := env.jkt
	params := env.parameters(false)
	var issued *IssueResult
	var grant *TokenResult

	step := stepByName(t, fx.StoreFlow, "issue")
	got, err := store.Issue(int64(1), params, "golden-consent-0000000001")
	checkOutcome(t, step.Name, step.fxOutcome, err)
	issued = got
	if resultMap(t, step.fxOutcome)["state"] != issued.State {
		t.Fatalf("issue state %q != fixture", issued.State)
	}

	step = stepByName(t, fx.StoreFlow, "exchange_wrong_verifier")
	_, err = store.Exchange(issued.Code, strings.Repeat("b", 43), ClientID, Callback, env.proof())
	checkOutcome(t, step.Name, step.fxOutcome, err)

	step = stepByName(t, fx.StoreFlow, "exchange")
	grant, err = store.Exchange(issued.Code, strings.Repeat("a", 43), ClientID, Callback, env.proof())
	checkOutcome(t, step.Name, step.fxOutcome, err)
	want := resultMap(t, step.fxOutcome)
	if grant.Site != want["site"] || grant.SiteID != want["site_id"] ||
		grant.Subject != want["subject"] || grant.TokenType != want["token_type"] ||
		!numEq(want["expires_at"], grant.ExpiresAt) ||
		grant.AccessToken[:6] != want["access_prefix"] ||
		grant.RefreshToken[:6] != want["refresh_prefix"] {
		t.Fatalf("exchange grant %+v != fixture %v", grant, want)
	}
	var wantScopes []string
	for _, s := range want["scope"].([]any) {
		wantScopes = append(wantScopes, s.(string))
	}
	if !reflect.DeepEqual(grant.Scope, wantScopes) {
		t.Fatalf("exchange scope %v != fixture %v", grant.Scope, wantScopes)
	}

	step = stepByName(t, fx.StoreFlow, "status")
	status, err := store.Status(grant.AccessToken, env.proof())
	checkOutcome(t, step.Name, step.fxOutcome, err)
	want = resultMap(t, step.fxOutcome)
	if status.Subject != want["subject"] || status.Account.Status != want["account_status"] ||
		status.Plan.Name != want["plan_name"] || status.Plan.Expired != want["plan_expired"] ||
		(status.Balance == nil) != want["balance_is_none"] ||
		status.Entitlements.AIChat != want["ai_chat"] ||
		status.Entitlements.RemoteWorkspace != want["remote_workspace"] {
		t.Fatalf("status %+v != fixture %v", status, want)
	}
	_ = jkt

	step = stepByName(t, fx.StoreFlow, "authorize_ai")
	auth, err := store.Authorize(grant.AccessToken, env.proof(), "ai:chat", false)
	checkOutcome(t, step.Name, step.fxOutcome, err)
	want = resultMap(t, step.fxOutcome)
	var scopes []string
	for _, s := range want["scopes"].([]any) {
		scopes = append(scopes, s.(string))
	}
	if !reflect.DeepEqual(auth.Scopes, scopes) {
		t.Fatalf("authorize scopes %v != fixture %v", auth.Scopes, scopes)
	}

	step = stepByName(t, fx.StoreFlow, "authorize_workspace")
	_, err = store.Authorize(grant.AccessToken, env.proof(), "workspace:remote", false)
	checkOutcome(t, step.Name, step.fxOutcome, err)

	step = stepByName(t, fx.StoreFlow, "exchange_replay")
	_, err = store.Exchange(issued.Code, strings.Repeat("a", 43), ClientID, Callback, env.proof())
	checkOutcome(t, step.Name, step.fxOutcome, err)

	step = stepByName(t, fx.StoreFlow, "status_after_replay")
	_, err = store.Status(grant.AccessToken, env.proof())
	checkOutcome(t, step.Name, step.fxOutcome, err)

	step = stepByName(t, fx.StoreFlow, "audit_kinds")
	kinds := env.auditKinds(t)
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
