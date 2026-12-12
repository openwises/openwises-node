package liveentry

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/portal"
)

func writeRuntime(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "runtime")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	k32 := base64.URLEncoding.EncodeToString(make([]byte, 32))
	doc := map[string]any{
		"schema_version": 1,
		"site_id":        "a2fdd6c4-455f-4bb4-8c50-e4e6cee2adc5",
		"origin":         "https://openwises.com",
		"zone":           "openwises.com",
		"account_id":     "acct",
		"zone_id":        "zone",
		"signing_pem":    pemText,
		"stamp_key":      k32,
		"rate_key":       k32,
		"nonce_key":      k32,
	}
	if mutate != nil {
		mutate(doc)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "runtime.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestLoadRuntimeConfig(t *testing.T) {
	root := writeRuntime(t, nil)
	cfg, err := LoadRuntimeConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SiteID != "a2fdd6c4-455f-4bb4-8c50-e4e6cee2adc5" || len(cfg.StampKey) != 32 || cfg.SignKey == nil {
		t.Fatalf("config: %+v", cfg)
	}
}

func TestLoadRuntimeConfigRejects(t *testing.T) {
	cases := map[string]func(map[string]any){
		"extra field":   func(d map[string]any) { d["surprise"] = 1 },
		"missing field": func(d map[string]any) { delete(d, "zone") },
		"bad origin":    func(d map[string]any) { d["origin"] = "https://example.com" },
		"bad version":   func(d map[string]any) { d["schema_version"] = 2 },
		"short key":     func(d map[string]any) { d["stamp_key"] = base64.URLEncoding.EncodeToString(make([]byte, 16)) },
		"bad site id":   func(d map[string]any) { d["site_id"] = "NOT-A-UUID" },
	}
	for name, mutate := range cases {
		root := writeRuntime(t, mutate)
		if _, err := LoadRuntimeConfig(root); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// A non-0700 runtime root is refused.
	root := writeRuntime(t, nil)
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRuntimeConfig(root); err == nil {
		t.Error("mode 0755 runtime root accepted")
	}
}

func TestBuildCustomerAssembly(t *testing.T) {
	stateRoot := filepath.Join(t.TempDir(), "portal")
	if err := os.MkdirAll(stateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	accounts, err := portal.Open(stateRoot, portal.PlaneCustomer, portal.CustomerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	runtimeRoot := writeRuntime(t, nil)
	if _, err := BuildCustomerAssembly(accounts, runtimeRoot, false, Options{}); err == nil {
		t.Fatal("disabled assembly accepted")
	}
	asm, err := BuildCustomerAssembly(accounts, runtimeRoot, true, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if asm.Trust == nil || asm.Signer == nil || asm.Scheduler != nil {
		t.Fatalf("assembly: trust=%v signer=%v scheduler=%v", asm.Trust != nil, asm.Signer != nil, asm.Scheduler)
	}
	if !strings.HasPrefix(asm.Config.Origin, "https://") {
		t.Fatal("origin not wired")
	}
}
