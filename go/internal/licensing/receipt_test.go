package licensing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func p256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestReceiptTrustValidation(t *testing.T) {
	key := p256(t)
	issuer := "https://license.example.invalid"
	if _, err := NewReceiptTrust("http://license.example.invalid", map[string]*ecdsa.PublicKey{"k": &key.PublicKey}); err == nil {
		t.Fatal("http issuer accepted")
	}
	if _, err := NewReceiptTrust(issuer, nil); err == nil {
		t.Fatal("empty keys accepted")
	}
	if _, err := NewReceiptTrust(issuer, map[string]*ecdsa.PublicKey{"bad kid!": &key.PublicKey}); err == nil {
		t.Fatal("bad kid accepted")
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewReceiptTrust(issuer, map[string]*ecdsa.PublicKey{"k": &p384.PublicKey}); err == nil {
		t.Fatal("P-384 key accepted")
	}
	keys := map[string]*ecdsa.PublicKey{"kid-1": &key.PublicKey}
	trust, err := NewReceiptTrust(issuer, keys)
	if err != nil {
		t.Fatal(err)
	}
	// The trust copies the key map: mutating the caller's map afterwards
	// must not change verification behavior (Python MappingProxyType copy).
	delete(keys, "kid-1")
	binding := &Binding{OwnerID: "o", OrderID: "ord", LicenseID: "lic", InstanceID: "inst"}
	token, err := IssueReceipt(key, "kid-1", issuer, binding, 2_000_000_000, 1, 2_000_003_600, 1,
		"challenge_00000001", "receipt_00000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceipt(token, trust, binding, "challenge_00000001", 2_000_000_000); err != nil {
		t.Fatalf("verify after caller map mutation: %v", err)
	}
}

func TestIssueReceiptValidation(t *testing.T) {
	key := p256(t)
	issuer := "https://license.example.invalid"
	binding := &Binding{OwnerID: "o", OrderID: "ord", LicenseID: "lic", InstanceID: "inst"}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := IssueReceipt(p384, "kid-1", issuer, binding, 100, 1, 200, 1, "challenge_00000001", "receipt_00000001"); err == nil ||
		!strings.Contains(err.Error(), "P-256") {
		t.Fatalf("P-384 issue: %v", err)
	}
	broken := &Binding{OwnerID: "", OrderID: "ord", LicenseID: "lic", InstanceID: "inst"}
	if _, err := IssueReceipt(key, "kid-1", issuer, broken, 100, 1, 200, 1, "challenge_00000001", "receipt_00000001"); !errors.Is(err, ErrReceipt) {
		t.Fatalf("broken binding issue: %v", err)
	}
	// Sequence 0 passes issue-side integer checks but the mandatory
	// self-verification must reject it, exactly like Python.
	if _, err := IssueReceipt(key, "kid-1", issuer, binding, 100, 1, 200, 0, "challenge_00000001", "receipt_00000001"); !errors.Is(err, ErrReceipt) {
		t.Fatalf("sequence 0 issue: %v", err)
	}
	// A challenge that is not a valid identifier fails self-verification.
	if _, err := IssueReceipt(key, "kid-1", issuer, binding, 100, 1, 200, 1, "short", "receipt_00000001"); !errors.Is(err, ErrReceipt) {
		t.Fatalf("bad challenge issue: %v", err)
	}
}

func TestVerifyReceiptStructuralRejections(t *testing.T) {
	key := p256(t)
	issuer := "https://license.example.invalid"
	trust, err := NewReceiptTrust(issuer, map[string]*ecdsa.PublicKey{"kid-1": &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	binding := &Binding{OwnerID: "o", OrderID: "ord", LicenseID: "lic", InstanceID: "inst"}
	now := int64(2_000_000_000)
	for name, token := range map[string]string{
		"empty":        "",
		"one_segment":  "abc",
		"four_segment": "a.b.c.d",
		"bad_b64":      "!!!.@@@.###",
		"non_ascii":    "éé.éé.éé",
		"array_header": b64Encode([]byte("[1,2]")) + "." + b64Encode([]byte("{}")) + "." + b64Encode(make([]byte, 64)),
		"dup_keys": b64Encode([]byte(`{"typ":"x","typ":"y","alg":"ES256","kid":"kid-1"}`)) + "." +
			b64Encode([]byte("{}")) + "." + b64Encode(make([]byte, 64)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyReceipt(token, trust, binding, "challenge_00000001", now); !errors.Is(err, ErrReceipt) {
				t.Fatalf("got %v", err)
			}
		})
	}
	// Nil trust and invalid challenge preconditions are ReceiptErrors too.
	if _, err := VerifyReceipt("a.b.c", nil, binding, "challenge_00000001", now); !errors.Is(err, ErrReceipt) {
		t.Fatalf("nil trust: %v", err)
	}
	if _, err := VerifyReceipt("a.b.c", trust, binding, "short", now); !errors.Is(err, ErrReceipt) {
		t.Fatalf("bad challenge precondition: %v", err)
	}
}

func TestCanonicalOriginDirect(t *testing.T) {
	for _, ok := range []string{"https://license.example.invalid", "https://a.b"} {
		if got, err := CanonicalOrigin(ok); err != nil || got != ok {
			t.Fatalf("%q: got %q err %v", ok, got, err)
		}
	}
	for _, bad := range []string{
		"https://license.example.invalid:8443", "https://license.example.invalid.",
		"https://.example.invalid", "https://example..invalid",
	} {
		if _, err := CanonicalOrigin(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
