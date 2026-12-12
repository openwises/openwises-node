//go:build linux

package codexownership

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/testsupport"
)

func markerFixture(t *testing.T) (FileContext, *ServiceMarkerCodec) {
	t.Helper()
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid, gid = 1000, 1000
	} // Synthetic IDs only; no OS/account lookup.
	home := testsupport.NewPrivateTemp(t)
	if os.Chmod(home, 0700) != nil {
		t.Fatal("fixture mode")
	}
	c := FileContext{Home: home, Sysuser: "openwises_test", OwnerID: "42", PortalOrigin: "https://gateway.example.com", UID: uid, GID: gid}
	if e := os.Chown(home, uid, gid); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{".codex", ".codex/openwises"} {
		if e := os.Mkdir(filepath.Join(home, p), 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, p := range []string{".codex", ".codex/openwises"} {
		if e := os.Chown(filepath.Join(home, p), uid, gid); e != nil {
			t.Fatal(e)
		}
	}
	codec, e := NewServiceMarkerCodec(bytes.Repeat([]byte{0x49}, 32))
	if e != nil {
		t.Fatal(e)
	}
	return c, codec
}
func putMarkerFile(t *testing.T, c FileContext, path string, raw []byte) {
	t.Helper()
	if e := os.WriteFile(filepath.Join(c.Home, path), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(filepath.Join(c.Home, path), c.UID, c.GID); e != nil {
		t.Fatal(e)
	}
}
func sealFixture(t *testing.T, c FileContext, codec *ServiceMarkerCodec) {
	t.Helper()
	o, e := ObservePrivateFiles(c)
	if e != nil {
		t.Fatal(e)
	}
	token, e := codec.SealObserved(o)
	if e != nil {
		t.Fatal(e)
	}
	putMarkerFile(t, c, legacyMarkerPath, []byte(token))
}

func TestServiceMarkerRealFilesystemAndCrypto(t *testing.T) {
	c, codec := markerFixture(t)
	state, e := codec.InspectFiles(c)
	if e != nil || state.ConfigurationOwner != "absent" {
		t.Fatal("fresh inspection", e)
	}
	putMarkerFile(t, c, legacyConfigPath, []byte("model='synthetic-model'\nmodel_provider='openwises'\n[model_providers.openwises]\nname='OpenWises 网关'\nbase_url='https://gateway.example.com/v1'\nwire_api='responses'\n"))
	putMarkerFile(t, c, legacyProviderPath, []byte(`{"key":"synthetic-not-a-real-key","base_url":"https://gateway.example.com/v1"}`))
	putMarkerFile(t, c, legacyLauncherPath, []byte("# inert synthetic launcher; never executed\n"))
	if _, e := codec.InspectFiles(c); !errors.Is(e, ErrCustomConfigurationRequiresReview) {
		t.Fatal("unsealed managed surface must fail", e)
	}
	sealFixture(t, c, codec)
	state, e = codec.InspectFiles(c)
	if e != nil || state.ConfigurationOwner != "platform" || state.AuthOwner != "platform" {
		t.Fatal("actual service decrypt", e)
	}
	original, e := os.ReadFile(filepath.Join(c.Home, legacyProviderPath))
	if e != nil {
		t.Fatal(e)
	}
	putMarkerFile(t, c, legacyProviderPath, append(original, ' '))
	if _, e := codec.InspectFiles(c); !errors.Is(e, ErrManagedConfigurationChanged) {
		t.Fatal("changed provider accepted", e)
	}
	putMarkerFile(t, c, legacyProviderPath, original)
	for _, v := range []struct {
		name   string
		modify func(*FileContext)
	}{
		{"owner", func(c *FileContext) { c.OwnerID = "43" }},
		{"sysuser", func(c *FileContext) { c.Sysuser = "different_user" }},
		{"origin", func(c *FileContext) { c.PortalOrigin = "https://other.example.com" }},
	} {
		t.Run(v.name, func(t *testing.T) {
			other := c
			v.modify(&other)
			if _, e := codec.InspectFiles(other); !errors.Is(e, ErrManagedConfigurationChanged) {
				t.Fatal("changed binding accepted", e)
			}
		})
	}
	o, e := ObservePrivateFiles(c)
	if e != nil {
		t.Fatal(e)
	}
	wrong, _ := NewServiceMarkerCodec(bytes.Repeat([]byte{0x50}, 32))
	if _, e := wrong.VerifyObserved(o); !errors.Is(e, ErrMarkerInvalid) {
		t.Fatal("wrong key accepted")
	}
	for _, value := range []any{c, codec, o} {
		raw, e := json.Marshal(value)
		if e != nil || strings.Contains(string(raw), c.Home) || strings.Contains(string(raw), "synthetic-not-a-real-key") {
			t.Fatal("redaction")
		}
	}
}

func TestServiceMarkerSourceWireAndDomain(t *testing.T) {
	c, codec := markerFixture(t)
	o, e := ObservePrivateFiles(c)
	if e != nil {
		t.Fatal(e)
	}
	// Python _json oracle: sort_keys/separators/ensure_ascii=False, including
	// characters that Go's default JSON encoder escapes (HTML and U+2028).
	raw, e := pythonJSON(map[string]any{"z": "<网关>\u2028\\u2028", "a": int64(2)})
	if e != nil || string(raw) != "{\"a\":2,\"z\":\"<网关>\u2028\\\\u2028\"}" {
		t.Fatal("Python canonical JSON mismatch", e)
	}
	token, e := codec.SealObserved(o)
	if e != nil {
		t.Fatal(e)
	}
	blob, e := base64.URLEncoding.DecodeString(token)
	if e != nil {
		t.Fatal(e)
	}
	block, _ := aes.NewCipher(bytes.Repeat([]byte{0x49}, 32))
	aead, _ := cipher.NewGCM(block)
	plain, e := aead.Open(nil, blob[:12], blob[12:], []byte("gateway-key"))
	if e != nil || !bytes.Equal(plain, o.binding) {
		t.Fatal("legacy nonce/AAD/GCM wire mismatch", e)
	}
	// Independent direct crypto, not a verified-value constructor. Wrong domain
	// is authenticated but must still fail the exact current binding comparison.
	var fields map[string]any
	if json.Unmarshal(plain, &fields) != nil {
		t.Fatal("fixture JSON")
	}
	fields["purpose"] = "openwises-not-the-legacy-domain"
	bad, _ := json.Marshal(fields)
	nonce := bytes.Repeat([]byte{3}, 12)
	o.marker = []byte(base64.URLEncoding.EncodeToString(aead.Seal(nonce, nonce, bad, []byte("gateway-key"))))
	if _, e := codec.VerifyObserved(o); !errors.Is(e, ErrMarkerInvalid) {
		t.Fatal("wrong purpose accepted")
	}
	o.marker = []byte(base64.URLEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, []byte("wrong-aad"))))
	if _, e := codec.VerifyObserved(o); !errors.Is(e, ErrMarkerInvalid) {
		t.Fatal("wrong AAD accepted")
	}
	if _, e := codec.VerifyObserved(FileObservation{}); !errors.Is(e, ErrMarkerInvalid) {
		t.Fatal("zero observation")
	}
	if _, e := NewServiceMarkerCodec([]byte("synthetic-short")); !errors.Is(e, ErrMarkerKey) {
		t.Fatal("invalid key")
	}
}

func TestServiceMarkerPrivateStorageRefusals(t *testing.T) {
	t.Run("auth-symlink-first", func(t *testing.T) {
		c, codec := markerFixture(t)
		putMarkerFile(t, c, legacyConfigPath, []byte("not valid = TOML???"))
		if e := os.Symlink("/absent-synthetic", filepath.Join(c.Home, legacyAuthPath)); e != nil {
			t.Fatal(e)
		}
		if _, e := codec.InspectFiles(c); !errors.Is(e, ErrPersonalAuthRequiresReview) {
			t.Fatal("personal auth priority", e)
		}
	})
	t.Run("provider-link", func(t *testing.T) {
		c, _ := markerFixture(t)
		if e := os.Symlink("/absent-synthetic", filepath.Join(c.Home, legacyProviderPath)); e != nil {
			t.Fatal(e)
		}
		if _, e := ObservePrivateFiles(c); !errors.Is(e, ErrMarkerStorage) {
			t.Fatal("link accepted", e)
		}
	})
	t.Run("public-root", func(t *testing.T) {
		c, _ := markerFixture(t)
		if e := os.Chmod(c.Home, 0755); e != nil {
			t.Fatal(e)
		}
		if _, e := ObservePrivateFiles(c); !errors.Is(e, ErrMarkerStorage) {
			t.Fatal("public root accepted", e)
		}
	})
	t.Run("root-uid", func(t *testing.T) {
		c, _ := markerFixture(t)
		c.UID = 0
		if _, e := ObservePrivateFiles(c); !errors.Is(e, ErrMarkerStorage) {
			t.Fatal("root UID accepted", e)
		}
	})
}

func TestServiceMarkerSourceDirectoryModes(t *testing.T) {
	c, codec := markerFixture(t)
	for _, p := range []string{".local", ".local/share", ".local/share/code-server", ".local/share/code-server/User"} {
		if e := os.Mkdir(filepath.Join(c.Home, p), 0755); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(filepath.Join(c.Home, p), c.UID, c.GID); e != nil {
			t.Fatal(e)
		}
	}
	putMarkerFile(t, c, ".local/share/code-server/User/settings.json", []byte(`{"other":"preserved"}`))
	if _, e := codec.InspectFiles(c); e != nil {
		t.Fatal("source-compatible owner-only writable public settings ancestors", e)
	}
	if e := os.Chmod(c.Home, 0500); e != nil {
		t.Fatal(e)
	}
	if _, e := ObservePrivateFiles(c); !errors.Is(e, ErrMarkerStorage) {
		t.Fatal("home must be exactly 0700", e)
	}
	if e := os.Chmod(c.Home, 0700); e != nil {
		t.Fatal(e)
	}
}
