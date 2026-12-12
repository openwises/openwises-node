package identity

// Go translations of platform/tests/test_desktop_dpop.py. Synthetic
// device cryptography only; never real user grants or server secrets.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

const dpopTestURL = "https://site-a.mock.test/desktop/v1/token"

func newDevice(t *testing.T) (*ecdsa.PrivateKey, map[string]any, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]any{
		"kty": "EC", "crv": "P-256",
		"x": B64(key.PublicKey.X.FillBytes(make([]byte, 32))),
		"y": B64(key.PublicKey.Y.FillBytes(make([]byte, 32))),
	}
	thumb, err := PublicThumbprint(jwk)
	if err != nil {
		t.Fatal(err)
	}
	return key, jwk, thumb
}

func signES256(t *testing.T, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := B64(headerJSON) + "." + B64(claimsJSON)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + B64(sig)
}

func testNonces(t *testing.T) *Nonces {
	t.Helper()
	nonces, err := NewNonces([]byte("MOCK-NONCE-CONTEXT-ONLY-32-BYTES!!"), testSiteA)
	if err != nil {
		t.Fatal(err)
	}
	return nonces
}

func deviceProof(t *testing.T, key *ecdsa.PrivateKey, jwk map[string]any, thumb string, nonces *Nonces, changes map[string]any) string {
	t.Helper()
	nonce, err := nonces.Issue(thumb, testNow)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"jti":   "synthetic-proof-" + strings.Repeat("x", 16),
		"iat":   testNow,
		"htm":   "POST",
		"htu":   dpopTestURL,
		"nonce": nonce,
	}
	for k, v := range changes {
		claims[k] = v
	}
	return signES256(t, key, map[string]any{"alg": "ES256", "typ": "dpop+jwt", "jwk": jwk}, claims)
}

func wantProofError(t *testing.T, err error, code string) *ProofError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected ProofError %s, got success", code)
	}
	pe, ok := err.(*ProofError)
	if !ok {
		t.Fatalf("expected ProofError %s, got %T (%v)", code, err, err)
	}
	if pe.Code != code {
		t.Fatalf("expected code %s, got %s", code, pe.Code)
	}
	return pe
}

func TestVerifyValidProofAndDeviceBinding(t *testing.T) {
	key, jwk, thumb := newDevice(t)
	nonces := testNonces(t)
	proof, err := Verify(deviceProof(t, key, jwk, thumb, nonces, nil),
		"POST", dpopTestURL, testNow, nonces, nil)
	if err != nil {
		t.Fatal(err)
	}
	if proof.Thumbprint != thumb || proof.IssuedAt != testNow {
		t.Fatalf("proof %+v", proof)
	}
}

func TestVerifyRejectsMethodSiteTimeAndClaimChanges(t *testing.T) {
	key, jwk, thumb := newDevice(t)
	nonces := testNonces(t)
	changes := []map[string]any{
		{"htm": "GET"},
		{"htu": "https://site-b.mock.test/desktop/v1/token"},
		{"htu": dpopTestURL + "?extra=1"},
		{"iat": testNow - 61},
		{"iat": testNow + 11},
		{"iat": true},
		{"jti": "short"},
		{"jti": nil},
		{"sub": "injected"},
	}
	for i, change := range changes {
		token := deviceProof(t, key, jwk, thumb, nonces, change)
		_, err := Verify(token, "POST", dpopTestURL, testNow, nonces, nil)
		if err == nil {
			t.Fatalf("case %d (%v): expected ProofError", i, change)
		}
		wantProofError(t, err, "invalid_dpop_proof")
	}
}

func TestSignatureTamperAndAlgorithmDowngradeRejected(t *testing.T) {
	key, jwk, thumb := newDevice(t)
	nonces := testNonces(t)
	token := deviceProof(t, key, jwk, thumb, nonces, nil)
	parts := strings.Split(token, ".")
	payloadRaw, err := Unb64(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		t.Fatal(err)
	}
	payload["jti"] = "changed-but-not-signed"
	modifiedJSON, _ := json.Marshal(payload)
	modified := parts[0] + "." + B64(modifiedJSON) + "." + parts[2]
	_, err = Verify(modified, "POST", dpopTestURL, testNow, nonces, nil)
	wantProofError(t, err, "invalid_dpop_proof")

	headerJSON, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "jwk": jwk, "alg": "HS256"})
	claimsJSON, _ := json.Marshal(map[string]any{"iat": testNow})
	input := B64(headerJSON) + "." + B64(claimsJSON)
	mac := hmac.New(sha256.New, []byte(strings.Repeat("MOCK-HMAC-KEY", 4)))
	mac.Write([]byte(input))
	unsafe := input + "." + B64(mac.Sum(nil))
	_, err = Verify(unsafe, "POST", dpopTestURL, testNow, nonces, nil)
	wantProofError(t, err, "invalid_dpop_proof")
}

func TestNonceRequiredAndBoundToSiteAndDevice(t *testing.T) {
	key, jwk, thumb := newDevice(t)
	nonces := testNonces(t)
	token := deviceProof(t, key, jwk, thumb, nonces, map[string]any{"nonce": ""})
	_, err := Verify(token, "POST", dpopTestURL, testNow, nonces, nil)
	pe := wantProofError(t, err, "use_dpop_nonce")
	if pe.Thumbprint != thumb {
		t.Fatalf("challenge thumbprint %q != %q", pe.Thumbprint, thumb)
	}
	wrongSite, err := NewNonces([]byte("MOCK-NONCE-CONTEXT-ONLY-32-BYTES!!"), testSiteB)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(deviceProof(t, key, jwk, thumb, nonces, nil),
		"POST", dpopTestURL, testNow, wrongSite, nil)
	wantProofError(t, err, "use_dpop_nonce")
	old, err := nonces.Issue(thumb, testNow-121)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(deviceProof(t, key, jwk, thumb, nonces, map[string]any{"nonce": old}),
		"POST", dpopTestURL, testNow, nonces, nil)
	wantProofError(t, err, "use_dpop_nonce")
}

func TestAccessTokenProofHashIsMandatory(t *testing.T) {
	key, jwk, thumb := newDevice(t)
	nonces := testNonces(t)
	access := "MOCK-ACCESS-NOT-A-REAL-GRANT"
	_, err := Verify(deviceProof(t, key, jwk, thumb, nonces, nil),
		"POST", dpopTestURL, testNow, nonces, &access)
	wantProofError(t, err, "invalid_dpop_proof")
	athSum := sha256.Sum256([]byte(access))
	ath := B64(athSum[:])
	withATH := deviceProof(t, key, jwk, thumb, nonces, map[string]any{"ath": ath})
	if _, err := Verify(withATH, "POST", dpopTestURL, testNow, nonces, &access); err != nil {
		t.Fatal(err)
	}
	other := "OTHER-MOCK"
	_, err = Verify(withATH, "POST", dpopTestURL, testNow, nonces, &other)
	wantProofError(t, err, "invalid_dpop_proof")
	_, err = Verify(withATH, "POST", dpopTestURL, testNow, nonces, nil)
	wantProofError(t, err, "invalid_dpop_proof")
}

func TestPrivateJWKAndDuplicateJSONRejected(t *testing.T) {
	key, jwk, thumb := newDevice(t)
	nonces := testNonces(t)
	private := map[string]any{
		"kty": "EC", "crv": "P-256",
		"x": jwk["x"], "y": jwk["y"],
		"d": B64(key.D.FillBytes(make([]byte, 32))),
	}
	if _, err := PublicThumbprint(private); err == nil {
		t.Fatal("private JWK accepted")
	} else {
		wantProofError(t, err, "invalid_dpop_proof")
	}
	token := deviceProof(t, key, jwk, thumb, nonces, nil)
	parts := strings.Split(token, ".")
	headerRaw, err := Unb64(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	raw := string(headerRaw)
	duplicate := B64([]byte(raw[:len(raw)-1] + `,"alg":"ES256"}`))
	_, err = Verify(duplicate+"."+parts[1]+"."+parts[2], "POST", dpopTestURL, testNow, nonces, nil)
	wantProofError(t, err, "invalid_dpop_proof")
}
