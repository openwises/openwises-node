package licensing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

func brandWireReceipt(t *testing.T, priv *ecdsa.PrivateKey, typ, aud string, b *Binding, now int64) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "k1", "typ": typ})
	c, _ := json.Marshal(map[string]any{
		"iss": "https://openwises.com", "aud": aud, "sub": b.InstanceID,
		"iat": now, "nbf": now, "exp": now + OfflineSeconds, "jti": "receipt_0123456789abcdef",
		"owner_id": b.OwnerID, "order_id": b.OrderID, "license_id": b.LicenseID, "instance_id": b.InstanceID,
		"revision": 1, "entitlement_end": now + 10*OfflineSeconds,
		"challenge_id": "challenge_0123456789abcd", "sequence": 1,
	})
	signing := b64Encode(h) + "." + b64Encode(c)
	d := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, priv, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	_ = big.NewInt
	return signing + "." + b64Encode(sig)
}

func TestBrandWireReceiptPairs(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	trust, err := NewReceiptTrust("https://openwises.com", map[string]*ecdsa.PublicKey{"k1": &priv.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	b := &Binding{OwnerID: "owner_0123456789abcdef", OrderID: "order_0123456789abcdef",
		LicenseID: "license_0123456789abcd", InstanceID: "instance_0123456789abc"}
	if !ValidBinding(b) {
		t.Skip("binding shape differs on this branch")
	}
	now := int64(1_800_000_000)
	for _, tc := range []struct {
		typ, aud string
		ok       bool
	}{
		{ReceiptType, ReceiptAudience, true},
		{LegacyReceiptType, LegacyReceiptAudience, true},
		{ReceiptType, LegacyReceiptAudience, false},
		{LegacyReceiptType, ReceiptAudience, false},
		{"other+jwt", ReceiptAudience, false},
	} {
		tok := brandWireReceipt(t, priv, tc.typ, tc.aud, b, now)
		_, err := VerifyReceipt(tok, trust, b, "challenge_0123456789abcd", now)
		if (err == nil) != tc.ok {
			t.Fatalf("%s/%s: err=%v want ok=%v", tc.typ, tc.aud, err, tc.ok)
		}
	}
	// The authority issues the pre-rename pair until every installable
	// agent accepts both (public 1.0.3's agent accepts only that pair):
	// this pins it; flipping AllNodesAcceptOpenWisesReceipt must come with
	// the coordinator's confirmation and this test's update.
	if AllNodesAcceptOpenWisesReceipt {
		t.Fatal("AllNodesAcceptOpenWisesReceipt flipped: only after node release 1.0.4 is the only installable version (confirmed)")
	}
	tok, err := IssueReceipt(priv, "k1", "https://openwises.com", b, now, 1, now+10*OfflineSeconds, 1, "challenge_0123456789abcd", "receipt_0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	hdr, _ := unb64(strings.Split(tok, ".")[0])
	if !strings.Contains(string(hdr), `"`+LegacyReceiptType+`"`) || strings.Contains(string(hdr), `"`+ReceiptType+`"`) {
		t.Fatalf("issued header %s", hdr)
	}
	payload, _ := unb64(strings.Split(tok, ".")[1])
	if !strings.Contains(string(payload), `"aud":"`+LegacyReceiptAudience+`"`) {
		t.Fatalf("issued aud %s", payload)
	}
	// Both pairs still verify.
	if _, err := VerifyReceipt(tok, trust, b, "challenge_0123456789abcd", now); err != nil {
		t.Fatalf("issued receipt does not verify: %v", err)
	}
}
