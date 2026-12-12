//go:build linux

package runtimes

import (
	"bytes"
	"encoding/json"
	"fmt"
	"openwises/platform/internal/testsupport"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gatewayProfileFixture(t *testing.T) GatewayProfileRequest {
	t.Helper()
	home := testsupport.NewPrivateTemp(t)
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid, gid = 1000, 1000
	}
	if e := os.Chmod(home, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(home, uid, gid); e != nil {
		t.Fatal(e)
	}
	return GatewayProfileRequest{Home: home, OwnerUID: uid, OwnerGID: gid, BaseURL: "http://127.0.0.1:3425/", OwnKey: "synthetic'$(not_run);$HOME <value>"}
}
func gatewayProfilePut(t *testing.T, r GatewayProfileRequest, raw string) {
	t.Helper()
	p := filepath.Join(r.Home, GatewayProfilePath)
	if e := os.WriteFile(p, []byte(raw), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(p, r.OwnerUID, r.OwnerGID); e != nil {
		t.Fatal(e)
	}
}

func TestGatewayProfileRealWritePreservationAndQuoting(t *testing.T) {
	r := gatewayProfileFixture(t)
	sentinel := filepath.Join(r.Home, "must-not-be-executed")
	prefix := "# user content\ntouch '" + sentinel + "'\nexport KEEP='unchanged'\n"
	suffix := "# user suffix\nexport KEEP_TOO=42\n"
	old := LegacyGatewayBlockStart + "\nexport ANTHROPIC_API_KEY=synthetic-previous\n" + LegacyGatewayBlockEnd + "\n"
	gatewayProfilePut(t, r, prefix+"\n"+old+suffix)
	result, e := ApplyGatewayProfile(r)
	if e != nil || !result.Changed || result.Status != "configured_only" {
		t.Fatal("real private write", e, result)
	}
	raw, e := os.ReadFile(filepath.Join(r.Home, GatewayProfilePath))
	if e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(string(raw), prefix) || !strings.Contains(string(raw), suffix) || strings.Contains(string(raw), "synthetic-previous") || strings.Count(string(raw), LegacyGatewayBlockPrefix) != 1 || strings.Count(string(raw), LegacyGatewayBlockEnd) != 1 {
		t.Fatal("unmanaged content or managed replacement changed")
	}
	// Exact Python shlex.quote output, not interpolated shell syntax.
	expectedKey := `'synthetic'"'"'$(not_run);$HOME <value>'`
	for _, line := range []string{"export ANTHROPIC_BASE_URL=http://127.0.0.1:3425", "export OPENAI_BASE_URL=http://127.0.0.1:3425/v1", "export ANTHROPIC_API_KEY=" + expectedKey, "export OPENAI_API_KEY=" + expectedKey, "# OpenWises managed gateway environment."} {
		if !strings.Contains(string(raw), line+"\n") {
			t.Fatal("source protocol/quoting differs")
		}
	}
	info, e := os.Stat(filepath.Join(r.Home, GatewayProfilePath))
	if e != nil || !private(info, r.OwnerUID, r.OwnerGID, false) || info.Mode().Perm() != 0600 {
		t.Fatal("file is not private owner600", e)
	}
	again, e := ApplyGatewayProfile(r)
	if e != nil || again.Changed {
		t.Fatal("repeat must be idempotent", e, again)
	}
	// Syntax only: this does not source/execute profile commands or expansions.
	cmd := exec.Command("sh", "-n", filepath.Join(r.Home, GatewayProfilePath))
	if output, e := cmd.CombinedOutput(); e != nil {
		t.Fatal("POSIX syntax-only check", e, string(output))
	}
	if _, e = os.Stat(sentinel); !os.IsNotExist(e) {
		t.Fatal("profile commands were executed")
	}
	encoded, _ := json.Marshal(r)
	if strings.Contains(fmt.Sprintf("%v %#v", r, r), r.OwnKey) || bytes.Contains(encoded, []byte(r.OwnKey)) || bytes.Contains(encoded, []byte(r.Home)) {
		t.Fatal("request secret/path formatting leaked")
	}
}

func TestGatewayProfileMissingAndBoundaryBlocks(t *testing.T) {
	for _, v := range []struct{ name, existing string }{{"missing", ""}, {"byte0-eof", LegacyGatewayBlockStart + "\nold-secret\n" + LegacyGatewayBlockEnd}, {"adjacent", LegacyGatewayBlockStart + "\none\n" + LegacyGatewayBlockEnd + "\n" + LegacyGatewayBlockStart + "\ntwo\n" + LegacyGatewayBlockEnd + "\n"}} {
		t.Run(v.name, func(t *testing.T) {
			r := gatewayProfileFixture(t)
			if v.name != "missing" {
				gatewayProfilePut(t, r, v.existing)
			}
			if e := PreflightGatewayProfile(r.Home, r.OwnerUID, r.OwnerGID); e != nil {
				t.Fatal(e)
			}
			if v.name == "missing" {
				files, e := os.ReadDir(r.Home)
				if e != nil || len(files) != 0 {
					t.Fatal("preflight wrote private files/lock", e)
				}
			}
			if _, e := ApplyGatewayProfile(r); e != nil {
				t.Fatal(e)
			}
			raw, e := os.ReadFile(filepath.Join(r.Home, GatewayProfilePath))
			if e != nil || strings.Contains(string(raw), "{}") || strings.Count(string(raw), LegacyGatewayBlockPrefix) != 1 {
				t.Fatal("missing/boundary managed block", e)
			}
		})
	}
}

func TestGatewayProfileRefusesUnsafeInputsUnchanged(t *testing.T) {
	for _, name := range []string{"orphan", "nested", "profile-symlink", "profile-hardlink", "profile-public", "home-public", "wrong-owner", "newline-secret", "url-userinfo"} {
		t.Run(name, func(t *testing.T) {
			r := gatewayProfileFixture(t)
			original := "# preserve unchanged\n"
			gatewayProfilePut(t, r, original)
			target := filepath.Join(r.Home, GatewayProfilePath)
			outside := filepath.Join(t.TempDir(), "unrelated")
			if e := os.WriteFile(outside, []byte("outside untouched"), 0600); e != nil {
				t.Fatal(e)
			}
			switch name {
			case "orphan":
				original = LegacyGatewayBlockStart + "\nunclosed\n"
				gatewayProfilePut(t, r, original)
			case "nested":
				original = LegacyGatewayBlockStart + "\n" + LegacyGatewayBlockStart + "\n" + LegacyGatewayBlockEnd + "\n"
				gatewayProfilePut(t, r, original)
			case "profile-symlink":
				if e := os.Remove(target); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(outside, target); e != nil {
					t.Fatal(e)
				}
			case "profile-hardlink":
				if e := os.Link(target, filepath.Join(r.Home, "linked-copy")); e != nil {
					t.Fatal(e)
				}
			case "profile-public":
				if e := os.Chmod(target, 0644); e != nil {
					t.Fatal(e)
				}
			case "home-public":
				if e := os.Chmod(r.Home, 0755); e != nil {
					t.Fatal(e)
				}
			case "wrong-owner":
				r.OwnerUID++
			case "newline-secret":
				r.OwnKey = "synthetic\ninjected"
			case "url-userinfo":
				r.BaseURL = "https://synthetic:password@example.com"
			}
			_, e := ApplyGatewayProfile(r)
			if e == nil {
				t.Fatal("unsafe request accepted")
			}
			if strings.Contains(e.Error(), r.OwnKey) {
				t.Fatal("secret returned in error")
			}
			if name != "profile-symlink" {
				raw, e := os.ReadFile(target)
				if e != nil || string(raw) != original {
					t.Fatal("refused profile changed", e)
				}
			}
			raw, e := os.ReadFile(outside)
			if e != nil || string(raw) != "outside untouched" {
				t.Fatal("outside file changed", e)
			}
			if _, e = os.Stat(filepath.Join(r.Home, ".openwises-runtime-settings.lock")); !os.IsNotExist(e) {
				t.Fatal("refusal created lock")
			}
		})
	}
}
