//go:build linux

package runtimes

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"openwises/platform/internal/codexownership"
	"openwises/platform/internal/gatewayplan"
)

func codexRequest(t *testing.T) CodexConfigFileRequest {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	return CodexConfigFileRequest{Root: root, OwnerUID: os.Geteuid(), OwnerGID: os.Getegid(), GatewayPublicURL: "https://gateway.example.com", Model: "synthetic-model", PermittedModels: []string{"synthetic-model"}, ProviderSupportsResponses: true}
}
func codexFixture(t *testing.T, r CodexConfigFileRequest, path, content string) {
	t.Helper()
	p := filepath.Join(r.Root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCodexRealTOMLFilesystemWritePreservesNonmanaged(t *testing.T) {
	r := codexRequest(t)
	before := `approval_policy = 'on-request'
sandbox_mode = 'workspace-write'
"quoted.dot" = 'literal'
instructions = """first line
second line"""
[projects."/synthetic/project"]
trust_level = 'untrusted'
`
	codexFixture(t, r, CodexConfigPath, before)
	old, err := decodeCodexTOML([]byte(before))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ApplyCodexConfigFile(r)
	if err != nil || !got.Changed || got.Status != "configured_only" {
		t.Fatalf("file apply: %+v %v", got, err)
	}
	b, err := os.ReadFile(filepath.Join(r.Root, CodexConfigPath))
	if err != nil {
		t.Fatal(err)
	}
	after, err := decodeCodexTOML(b)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := plannedCodexMap(old, codexPlanDefaults(gatewayplan.ConfigPlan{}, old))
	if err != nil || !reflect.DeepEqual(codexOther(expected), codexOther(after)) {
		t.Fatal("nonmanaged values changed")
	}
	if after["quoted.dot"] != "literal" || after["instructions"] != "first line\nsecond line" || after["approval_policy"] != "on-request" {
		t.Fatal("real TOML semantics not preserved")
	}
	provider := after["model_providers"].(map[string]any)[LegacyCodexProviderID].(map[string]any)
	if after["model"] != r.Model || after["model_provider"] != LegacyCodexProviderID || provider["base_url"] != "https://gateway.example.com/v1" || provider["env_key"] != LegacyCodexScopedEnvKey || provider["name"] != "OpenWises gateway" {
		t.Fatal("managed plan data incorrect")
	}
	info, _ := os.Stat(filepath.Join(r.Root, CodexConfigPath))
	if info.Mode().Perm() != 0600 {
		t.Fatal("config is not private")
	}
	// Full profile/sealed ownership integration is explicitly missing, so a
	// newly managed surface is never silently reclassified as trusted.
	if _, err := ApplyCodexConfigFile(r); !errors.Is(err, codexownership.ErrCustomConfigurationRequiresReview) {
		t.Fatal("unsealed state incorrectly became verified")
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", r, r), r.GatewayPublicURL) {
		t.Fatal("request formatting leaked configuration")
	}
}

func TestCodexRealTOMLQuotedForeignProviderAndMultiline(t *testing.T) {
	r := codexRequest(t)
	raw := `"literal.dot" = 'keep'
[model_providers."foreign.dot"]
name = """foreign
provider"""
base_url = 'https://foreign.example.com/v1'
`
	v, err := decodeCodexTOML([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	foreign := v["model_providers"].(map[string]any)["foreign.dot"].(map[string]any)
	if foreign["name"] != "foreign\nprovider" || v["literal.dot"] != "keep" {
		t.Fatal("quoted TOML or multiline decode failed")
	}
	codexFixture(t, r, CodexConfigPath, raw)
	if _, err := ApplyCodexConfigFile(r); !errors.Is(err, codexownership.ErrCustomConfigurationRequiresReview) {
		t.Fatal("foreign unowned provider was overwritten")
	}
	b, _ := os.ReadFile(filepath.Join(r.Root, CodexConfigPath))
	if string(b) != raw {
		t.Fatal("foreign TOML bytes changed on refusal")
	}
}

func TestCodexUnverifiedMarkerAndPersonalAuthRefused(t *testing.T) {
	t.Run("marker", func(t *testing.T) {
		r := codexRequest(t)
		codexFixture(t, r, CodexConfigPath, "theme='keep'\n")
		codexFixture(t, r, LegacyCodexMarkerPath, "opaque-unverified")
		if _, err := ApplyCodexConfigFile(r); !errors.Is(err, codexownership.ErrManagedConfigurationChanged) {
			t.Fatal("unverified managed marker accepted")
		}
		b, _ := os.ReadFile(filepath.Join(r.Root, CodexConfigPath))
		if string(b) != "theme='keep'\n" {
			t.Fatal("managed refusal changed file")
		}
	})
	t.Run("authBeforeParse", func(t *testing.T) {
		r := codexRequest(t)
		codexFixture(t, r, CodexConfigPath, "not = [valid\n")
		outside := filepath.Join(t.TempDir(), "auth")
		os.WriteFile(outside, []byte("synthetic-personal-data"), 0600)
		os.Symlink(outside, filepath.Join(r.Root, LegacyCodexAuthPath))
		if _, err := ApplyCodexConfigFile(r); !errors.Is(err, codexownership.ErrPersonalAuthRequiresReview) {
			t.Fatal("personal auth gate did not precede TOML parse")
		}
		b, _ := os.ReadFile(outside)
		if string(b) != "synthetic-personal-data" {
			t.Fatal("personal auth content changed")
		}
	})
}

func TestCodexParserErrorSanitizedAndNoWrites(t *testing.T) {
	r := codexRequest(t)
	secret := "synthetic-do-not-echo"
	raw := "private = \"" + secret + "\"\nbroken = [\n"
	codexFixture(t, r, CodexConfigPath, raw)
	_, err := ApplyCodexConfigFile(r)
	if !errors.Is(err, ErrCodexTOML) || strings.Contains(err.Error(), secret) {
		t.Fatal("parser error was not sanitized")
	}
	b, _ := os.ReadFile(filepath.Join(r.Root, CodexConfigPath))
	if string(b) != raw {
		t.Fatal("malformed TOML changed")
	}
	if _, err := os.Stat(filepath.Join(r.Root, ".openwises-runtime-settings.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("parse refusal created writer lock")
	}
}

func TestCodexFilesystemPathRefusal(t *testing.T) {
	r := codexRequest(t)
	outside := t.TempDir()
	os.Symlink(outside, filepath.Join(r.Root, ".codex"))
	if _, err := ApplyCodexConfigFile(r); err == nil {
		t.Fatal("symlink configuration parent accepted")
	}
	entries, _ := os.ReadDir(outside)
	if len(entries) != 0 {
		t.Fatal("outside directory written")
	}
}
