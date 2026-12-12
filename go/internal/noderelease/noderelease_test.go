package noderelease

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func testKey(t *testing.T) (string, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	return base64.StdEncoding.EncodeToString(der), priv
}

func feed(t *testing.T, spki string, priv ed25519.PrivateKey, version, sha string, mutate func(map[string]any)) []byte {
	sig := ed25519.Sign(priv, Message(version, sha))
	doc := map[string]any{"schema_version": 1, "version": version, "installer_sha256": sha, "bundles": map[string]any{},
		"signature": map[string]any{"alg": "ed25519", "key_id": KeyID(spki), "sig": base64.StdEncoding.EncodeToString(sig)}}
	if mutate != nil {
		mutate(doc)
	}
	raw, _ := json.Marshal(doc)
	return raw
}

func TestVerify(t *testing.T) {
	spki, priv := testKey(t)
	other, otherPriv := testKey(t)
	sha := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if r, err := VerifyWith(feed(t, spki, priv, "1.0.5", sha, nil), spki); err != nil || r.Version != "1.0.5" || r.InstallerSHA256 != sha {
		t.Fatalf("good feed refused: %v", err)
	}
	bad := map[string][]byte{
		"other key":       feed(t, other, otherPriv, "1.0.5", sha, nil),
		"version swapped": feed(t, spki, priv, "1.0.5", sha, func(d map[string]any) { d["version"] = "1.0.9" }),
		"sha swapped":     feed(t, spki, priv, "1.0.5", sha, func(d map[string]any) { d["installer_sha256"] = "f" + sha[1:] }),
		"unsigned":        feed(t, spki, priv, "1.0.5", sha, func(d map[string]any) { delete(d, "signature") }),
		"bad version":     feed(t, spki, priv, "1.0", sha, nil),
		"wrong alg":       feed(t, spki, priv, "1.0.5", sha, func(d map[string]any) { d["signature"].(map[string]any)["alg"] = "rsa" }),
		"schema":          feed(t, spki, priv, "1.0.5", sha, func(d map[string]any) { d["schema_version"] = 2 }),
		"garbage":         []byte("{"),
	}
	for name, raw := range bad {
		if _, err := VerifyWith(raw, spki); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPinnedKeyParses(t *testing.T) {
	if _, err := PublicKey(PinnedKey); err != nil {
		t.Fatal(err)
	}
	if KeyID(PinnedKey) != "894cff3389f73d17" {
		t.Fatalf("pinned key id %s", KeyID(PinnedKey))
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"1.0.5", "1.0.4", true}, {"1.0.4", "1.0.5", false}, {"1.0.10", "1.0.9", true}, {"2.0.0", "1.9.9", true}, {"1.0.5", "1.0.5", false}} {
		if Newer(c.a, c.b) != c.want {
			t.Errorf("Newer(%s,%s)", c.a, c.b)
		}
	}
}
