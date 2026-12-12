package licensing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
)

const rbIssuer, rbKid = "https://openwises.com", "receipt-1"

var (
	rbOld = Binding{OwnerID: "uid-old", OrderID: "order-old", LicenseID: "lic-old", InstanceID: "inst-rb"}
	rbNew = Binding{OwnerID: "uid-new", OrderID: "order-new", LicenseID: "lic-new", InstanceID: "inst-rb"}
)

func rbKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// agentTrust builds the trust the way the node agent does (agent/cli.go):
// the pinned receipt_keys JWK coordinates and the configured origin go
// through NewReceiptTrust.
func agentTrust(t *testing.T, pub *ecdsa.PublicKey) *ReceiptTrust {
	t.Helper()
	x, y := make([]byte, 32), make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	jwk := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	trust, err := NewReceiptTrust(rbIssuer, map[string]*ecdsa.PublicKey{rbKid: jwk})
	if err != nil {
		t.Fatal(err)
	}
	return trust
}

func rbMessage(now int64) OwnerRebind {
	return OwnerRebind{RebindID: "rb_000000000000000000000001", Nonce: "0123456789abcdef0123456789abcdef", From: rbOld, To: rbNew,
		Revision: 4, IssuedAt: now, Expires: now + 7*Day, Reason: RebindReasonAdmin}
}

// The rebind is signed with the license receipt key and verifies with
// the trust the agent already builds for receipts: a receipt and a
// rebind from the same key pass the same trust.
func TestOwnerRebindSignedWithReceiptKey(t *testing.T) {
	key := rbKey(t)
	now := int64(2_000_000_000)
	tok, err := IssueOwnerRebind(key, rbKid, rbIssuer, rbMessage(now))
	if err != nil {
		t.Fatal(err)
	}
	trust := agentTrust(t, &key.PublicKey)
	got, err := VerifyOwnerRebind(tok, trust, &rbOld, 3, func(string) bool { return false }, now+60)
	if err != nil || !got.SignatureVerified || got.To != rbNew || got.From != rbOld || got.Revision != 4 || got.Reason != RebindReasonAdmin {
		t.Fatalf("verify %+v %v", got, err)
	}
	receipt, err := IssueReceipt(key, rbKid, rbIssuer, &rbNew, now, 4, now+30*Day, 1, "challenge-0000000000000001", "receipt-00000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceipt(receipt, trust, &rbNew, "challenge-0000000000000001", now); err != nil {
		t.Fatalf("same trust, receipt: %v", err)
	}
	// Canonical encoding: ES256 (r||s, 64 bytes) over the first two
	// segments as sent; header and claims are exact.
	parts := strings.Split(tok, ".")
	sig, _ := unb64(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("signature is not ES256 over header.claims")
	}
	header, _ := strictJSONObjectB64(parts[0])
	claims, _ := strictJSONObjectB64(parts[1])
	if header["typ"] != OwnerRebindType || header["kid"] != rbKid || len(header) != 3 || claims["aud"] != OwnerRebindAudience || len(claims) != len(ownerRebindClaimNames) {
		t.Fatalf("header %v claims %v", header, claims)
	}
	// A receipt is not a rebind and a rebind is not a receipt.
	if _, err := VerifyOwnerRebind(receipt, trust, &rbOld, 3, nil, now); err == nil {
		t.Fatal("receipt accepted as rebind")
	}
	if _, err := VerifyReceipt(tok, trust, &rbNew, "challenge-0000000000000001", now); err == nil {
		t.Fatal("rebind accepted as receipt")
	}
	// Another key is refused.
	if _, err := VerifyOwnerRebind(tok, agentTrust(t, &rbKey(t).PublicKey), &rbOld, 3, nil, now); !errors.Is(err, ErrRebindSignature) {
		t.Fatalf("foreign key: %v", err)
	}
}

func resign(t *testing.T, key *ecdsa.PrivateKey, tok string, edit func(map[string]any)) string {
	t.Helper()
	parts := strings.Split(tok, ".")
	claims, _ := strictJSONObjectB64(parts[1])
	edit(claims)
	raw, _ := json.Marshal(claims)
	signing := parts[0] + "." + b64Encode(raw)
	d := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + b64Encode(sig)
}

// Expired, not yet valid, replayed, stale and foreign messages are
// refused, each with its own code.
func TestOwnerRebindRefusals(t *testing.T) {
	key := rbKey(t)
	now := int64(2_000_000_000)
	tok, err := IssueOwnerRebind(key, rbKid, rbIssuer, rbMessage(now))
	if err != nil {
		t.Fatal(err)
	}
	trust := agentTrust(t, &key.PublicKey)
	seen := map[string]bool{}
	check := func(name, token string, cur Binding, last, at int64, want *RebindError) {
		t.Helper()
		_, err := VerifyOwnerRebind(token, trust, &cur, last, func(n string) bool { return seen[n] }, at)
		if want == nil && err != nil || want != nil && !errors.Is(err, want) {
			t.Fatalf("%s: %v, want %v", name, err, want)
		}
	}
	check("expired", tok, rbOld, 3, now+7*Day, ErrRebindExpired)
	check("not yet valid", tok, rbOld, 3, now-1, ErrRebindExpired)
	check("stale revision", tok, rbOld, 4, now, ErrRebindStale)
	check("older revision", tok, rbOld, 9, now, ErrRebindStale)
	check("already applied", tok, rbNew, 3, now, ErrRebindBinding)
	other := rbOld
	other.InstanceID = "inst-other"
	check("other instance", tok, other, 3, now, ErrRebindInstance)
	seen["0123456789abcdef0123456789abcdef"] = true
	check("replayed nonce", tok, rbOld, 3, now, ErrRebindReplay)
	delete(seen, "0123456789abcdef0123456789abcdef")
	parts := strings.Split(tok, ".")
	tampered := parts[0] + "." + b64Encode([]byte(strings.Replace(string(mustUnb64(t, parts[1])), "uid-new", "uid-bad", 1))) + "." + parts[2]
	check("tampered claims", tampered, rbOld, 3, now, ErrRebindSignature)
	check("too long", resign(t, key, tok, func(c map[string]any) { c["exp"] = now + 7*Day + 1 }), rbOld, 3, now, ErrRebindExpired)
	check("wrong audience", resign(t, key, tok, func(c map[string]any) { c["aud"] = ReceiptAudience }), rbOld, 3, now, ErrRebindIssuer)
	check("wrong issuer", resign(t, key, tok, func(c map[string]any) { c["iss"] = "https://example.com" }), rbOld, 3, now, ErrRebindIssuer)
	check("extra claim", resign(t, key, tok, func(c map[string]any) { c["extra"] = "x" }), rbOld, 3, now, ErrRebindMalformed)
	check("free-text reason", resign(t, key, tok, func(c map[string]any) { c["reason"] = "because" }), rbOld, 3, now, ErrRebindMalformed)
	check("garbage", "a.b.c", rbOld, 3, now, ErrRebindMalformed)
	check("ok", tok, rbOld, 3, now, nil)
	// The issuer refuses incomplete messages.
	bad := rbMessage(now)
	bad.To.OwnerID = bad.From.OwnerID
	if _, err := IssueOwnerRebind(key, rbKid, rbIssuer, bad); err == nil {
		t.Fatal("same owner signed")
	}
	bad = rbMessage(now)
	bad.Expires = now + 8*Day
	if _, err := IssueOwnerRebind(key, rbKid, rbIssuer, bad); err == nil {
		t.Fatal("8-day rebind signed")
	}
}

func mustUnb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := unb64(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
