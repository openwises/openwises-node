//go:build linux

package ideextensions

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/legacybrand"
)

func installWorkerFile(t *testing.T, raw []byte) (*os.File, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "public.vsix")
	if e := os.WriteFile(path, raw, 0400); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { f.Close() })
	sum := sha256.Sum256(raw)
	return f, hex.EncodeToString(sum[:])
}
func installWorkerRegistry(t *testing.T, home string, rows []map[string]any) {
	t.Helper()
	path := filepath.Join(home, ".local/share/code-server/extensions/extensions.json")
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(rows)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
}
func installWorkerRow(id, version string, pin bool) map[string]any {
	return map[string]any{"identifier": map[string]any{"id": id}, "version": version, "metadata": map[string]any{"pinned": pin}}
}
func installWorkerFixture(t *testing.T) (InstallFiles, installEnvironment, *[]string) {
	t.Helper()
	home := t.TempDir()
	if e := os.Chmod(home, 0700); e != nil {
		t.Fatal(e)
	}
	installWorkerRegistry(t, home, []map[string]any{})
	codex, digest := installWorkerFile(t, []byte("synthetic hash-checked public Codex VSIX data"))
	vsix, e := BuildVSIX("claude_startup", "../../../platform/app/ide_startup")
	if e != nil {
		t.Fatal(e)
	}
	startup, startHash := installWorkerFile(t, vsix.Archive)
	calls := new([]string)
	env := installEnvironment{home: home, uid: os.Geteuid(), approvedDigest: digest, checkCode: func() error { return nil }}
	env.run = func(_ context.Context, args ...string) error {
		if len(args) == 2 && args[0] == "--uninstall-extension" && args[1] == StartupLegacyID {
			*calls = append(*calls, "uninstall "+args[1])
			installWorkerRegistry(t, home, installWorkerRows(t, home, StartupLegacyID))
			return nil
		}
		if len(args) < 2 || args[0] != "--install-extension" {
			t.Fatal("not fixed extension operation")
		}
		switch args[1] {
		case "MS-CEINTL.vscode-language-pack-zh-hans", "Anthropic.claude-code":
			if len(args) != 2 {
				t.Fatal("unexpected marketplace flags")
			}
			*calls = append(*calls, args[1])
		default:
			if len(args) != 3 || args[2] != "--force" {
				t.Fatal("not versioned local install")
			}
			raw, e := os.ReadFile(args[1])
			if e != nil {
				t.Fatal(e)
			}
			info, e := os.Stat(args[1])
			if e != nil || info.Mode().Perm() != 0400 {
				t.Fatal("stage is not private readonly")
			}
			if strings.HasPrefix(string(raw), "synthetic hash-checked") {
				*calls = append(*calls, CodexExtensionID)
				installWorkerRegistry(t, home, []map[string]any{installWorkerRow(CodexExtensionID, ApprovedExtensionVersion, true)})
			} else {
				*calls = append(*calls, StartupCurrentID)
			}
		}
		return nil
	}
	return InstallFiles{Codex: codex, Startup: startup, StartupSHA256: startHash}, env, calls
}
func TestInstallWorkerActualFilesAndFreshRegistry(t *testing.T) {
	files, env, calls := installWorkerFixture(t)
	result, e := installInEnvironment(context.Background(), files, env)
	want := []string{"MS-CEINTL.vscode-language-pack-zh-hans", CodexExtensionID, "Anthropic.claude-code", StartupCurrentID}
	if e != nil || !result.Complete || !reflect.DeepEqual(*calls, want) || !reflect.DeepEqual(result.Installed, want) || len(result.Failed) != 0 {
		t.Fatal("bounded fixed install sequence failed", e, result)
	}
	installed, e := ReadCodexInstallation(env.home)
	if e != nil || installed.Version == nil || *installed.Version != ApprovedExtensionVersion || !installed.Pinned {
		t.Fatal("fresh real registry not checked")
	}
}
func TestInstallWorkerPartialPreserveAndCleanup(t *testing.T) {
	for _, kind := range []string{"preserve-pin-no-artifact", "missing-codex", "wrong-digest", "wrong-after-pin", "startup-other-publisher", "missing-startup", "language-fails", "cleanup-pending"} {
		t.Run(kind, func(t *testing.T) {
			files, env, calls := installWorkerFixture(t)
			if kind == "preserve-pin-no-artifact" || kind == "startup-other-publisher" {
				installWorkerRegistry(t, env.home, []map[string]any{installWorkerRow(CodexExtensionID, "99.8", true)})
				files.Codex = nil
			}
			switch kind {
			case "missing-codex":
				files.Codex = nil
			case "wrong-digest":
				env.approvedDigest = strings.Repeat("0", 64)
			case "missing-startup":
				files.Startup = nil
			case "startup-other-publisher":
				installWorkerRegistry(t, env.home, []map[string]any{installWorkerRow(CodexExtensionID, "99.8", true), installWorkerRow(StartupCurrentID, "1.3.0", false)})
				files.Startup, files.StartupSHA256 = installWorkerFile(t, legacyStartupVSIX(t))
			}
			base := env.run
			env.run = func(c context.Context, args ...string) error {
				e := base(c, args...)
				if e != nil {
					return e
				}
				if kind == "language-fails" && args[1] == "MS-CEINTL.vscode-language-pack-zh-hans" {
					return errors.New("recorded private CLI failure")
				}
				if len(args) == 3 {
					raw, _ := os.ReadFile(args[1])
					if strings.HasPrefix(string(raw), "synthetic hash-checked") {
						if kind == "wrong-after-pin" {
							installWorkerRegistry(t, env.home, []map[string]any{installWorkerRow(CodexExtensionID, ApprovedExtensionVersion, false)})
						}
						if kind == "cleanup-pending" {
							dir := filepath.Dir(args[1])
							foreign := filepath.Join(dir, "owned-test-foreign")
							if e = os.WriteFile(foreign, []byte("preserve foreign"), 0600); e != nil {
								t.Fatal(e)
							}
							t.Cleanup(func() { os.Remove(foreign); os.Remove(dir) })
						}
					}
				}
				return nil
			}
			result, e := installInEnvironment(context.Background(), files, env)
			if kind == "preserve-pin-no-artifact" {
				if e != nil || !result.Complete || !reflect.DeepEqual(result.Preserved, []string{CodexExtensionID}) || len(*calls) != 3 {
					t.Fatal("existing pin required or replaced artifact", e, result)
				}
				return
			}
			if e != ErrInstallPartial || result.Complete {
				t.Fatal("partial became success", e, result)
			}
			if kind == "missing-codex" || kind == "wrong-digest" {
				for _, id := range *calls {
					if id == CodexExtensionID {
						t.Fatal("unverified Codex fetched/installed")
					}
				}
			}
			if kind == "startup-other-publisher" {
				for _, id := range *calls {
					if id == StartupLegacyID || id == StartupCurrentID || strings.HasPrefix(id, "uninstall ") {
						t.Fatal("renamed duplicate startup installed")
					}
				}
			}
			if kind == "wrong-after-pin" {
				for _, id := range result.Installed {
					if id == CodexExtensionID {
						t.Fatal("command exit replaced fresh pin proof")
					}
				}
			}
			if kind == "cleanup-pending" && !result.CleanupPending {
				t.Fatal("failed owned cleanup hidden")
			}
		})
	}
}
func TestInstallWorkerOwnedReadOnlyTransfer(t *testing.T) {
	file, digest := installWorkerFile(t, []byte("owned immutable public archive"))
	if _, e := file.Seek(7, 0); e != nil {
		t.Fatal(e)
	}
	path, cleanup, e := copyInstallArtifact(file, digest, 1024)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := legacybrand.ReadFixture(path)
	if e != nil || string(raw) != "owned immutable public archive" {
		t.Fatal("offset altered transferred bytes")
	}
	offset, e := file.Seek(0, 1)
	if e != nil || offset != 7 {
		t.Fatal("shared source offset changed")
	}
	if cleanup() != nil {
		t.Fatal("owned cleanup failed")
	}
	if e = file.Chmod(0600); e != nil {
		t.Fatal(e)
	}
	rw, e := os.OpenFile(file.Name(), os.O_RDWR, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer rw.Close()
	if _, cleanup, e = copyInstallArtifact(rw, digest, 1024); e != ErrInstallUnavailable {
		cleanup()
		t.Fatal("writable inherited descriptor accepted")
	}
	if os.Geteuid() == 0 {
		if _, e := InstallCurrentUser(context.Background(), InstallFiles{}); e != ErrInstallUnavailable {
			t.Fatal("root installed into another user's state")
		}
	}
}

// installWorkerRows returns the registry rows without the given id.
func installWorkerRows(t *testing.T, home, drop string) []map[string]any {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join(home, ".local/share/code-server/extensions/extensions.json"))
	if e != nil {
		t.Fatal(e)
	}
	var rows []map[string]any
	if e = json.Unmarshal(raw, &rows); e != nil {
		t.Fatal(e)
	}
	out := []map[string]any{}
	for _, r := range rows {
		if !strings.EqualFold(r["identifier"].(map[string]any)["id"].(string), drop) {
			out = append(out, r)
		}
	}
	return out
}

// legacyStartupVSIX is the bundled startup package as it was before the
// rename (publisher legacy-brand), built by rewriting the two identity entries.
func legacyStartupVSIX(t *testing.T) []byte {
	t.Helper()
	v, e := BuildVSIX("claude_startup", "../../../platform/app/ide_startup")
	if e != nil {
		t.Fatal(e)
	}
	zr, e := zip.NewReader(bytes.NewReader(v.Archive), int64(len(v.Archive)))
	if e != nil {
		t.Fatal(e)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		rc, e := f.Open()
		if e != nil {
			t.Fatal(e)
		}
		var data bytes.Buffer
		if _, e = data.ReadFrom(rc); e != nil {
			t.Fatal(e)
		}
		rc.Close()
		b := data.Bytes()
		switch f.Name {
		case "extension.vsixmanifest":
			b = bytes.Replace(b, []byte(`Publisher="OpenWises"`), []byte(`Publisher="`+legacybrand.Title+`"`), 1)
		case "extension/package.json":
			b = bytes.Replace(b, []byte(`"publisher": "OpenWises"`), []byte(`"publisher": "`+legacybrand.Title+`"`), 1)
		}
		w, e := zw.CreateHeader(&zip.FileHeader{Name: f.Name, Method: zip.Deflate})
		if e != nil {
			t.Fatal(e)
		}
		w.Write(b)
	}
	if e := zw.Close(); e != nil {
		t.Fatal(e)
	}
	return buf.Bytes()
}

func TestBuildVSIXStartupIsOpenWises(t *testing.T) {
	v, e := BuildVSIX("claude_startup", "../../../platform/app/ide_startup")
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(v.Manifest, `Publisher="OpenWises"/><DisplayName>OpenWises Claude Startup</DisplayName>`) || !strings.HasPrefix(v.TempPrefix, "openwises-claude-startup-") {
		t.Fatalf("manifest %s prefix %s", v.Manifest, v.TempPrefix)
	}
	path := filepath.Join(t.TempDir(), "s.vsix")
	if e = os.WriteFile(path, v.Archive, 0400); e != nil {
		t.Fatal(e)
	}
	if p, e := startupPublisher(path); e != nil || p+".claude-startup" != StartupCurrentID {
		t.Fatal("bundled startup package is not "+StartupCurrentID, p, e)
	}
}

// The renamed OpenWises package replaces the pre-rename legacy-brand copy: the
// legacy id is uninstalled first, so the user never keeps two copies.
func TestInstallWorkerReplacesLegacyStartup(t *testing.T) {
	codexPinned := installWorkerRow(CodexExtensionID, "99.8", true)
	for _, kind := range []string{"legacy", "legacy-and-current", "uninstall-fails", "two-legacy"} {
		t.Run(kind, func(t *testing.T) {
			files, env, calls := installWorkerFixture(t)
			files.Codex = nil // pinned Codex preserved: registry stays as set below
			rows := []map[string]any{codexPinned, installWorkerRow(legacybrand.Word+".claude-startup", "1.3.0", false)}
			switch kind {
			case "legacy-and-current":
				rows = append(rows, installWorkerRow(StartupCurrentID, "1.3.0", false))
			case "two-legacy":
				rows = append(rows, installWorkerRow(StartupLegacyID, "1.2.0", false))
			}
			installWorkerRegistry(t, env.home, rows)
			if kind == "uninstall-fails" {
				base := env.run
				env.run = func(c context.Context, args ...string) error {
					if args[0] == "--uninstall-extension" {
						*calls = append(*calls, "uninstall-failed")
						return errors.New("recorded private CLI failure")
					}
					return base(c, args...)
				}
			}
			result, e := installInEnvironment(context.Background(), files, env)
			switch kind {
			case "legacy", "legacy-and-current":
				want := []string{"MS-CEINTL.vscode-language-pack-zh-hans", "Anthropic.claude-code", "uninstall " + StartupLegacyID, StartupCurrentID}
				if e != nil || !result.Complete || !reflect.DeepEqual(*calls, want) || !reflect.DeepEqual(result.Installed[len(result.Installed)-1:], []string{StartupCurrentID}) {
					t.Fatal("legacy startup not replaced", e, result, *calls)
				}
				if left := installWorkerRows(t, env.home, StartupLegacyID); len(left) != len(rows)-1 {
					t.Fatal("legacy startup row left behind")
				}
			case "uninstall-fails":
				want := []string{"MS-CEINTL.vscode-language-pack-zh-hans", "Anthropic.claude-code", "uninstall-failed"}
				if e != ErrInstallPartial || result.Complete || !reflect.DeepEqual(*calls, want) || !reflect.DeepEqual(result.Failed, []string{StartupLegacyID, StartupCurrentID}) {
					t.Fatal("renamed startup installed next to legacy copy", e, result, *calls)
				}
			case "two-legacy":
				for _, c := range *calls {
					if c == StartupCurrentID || strings.HasPrefix(c, "uninstall") {
						t.Fatal("ambiguous registry was changed", *calls)
					}
				}
				if e != ErrInstallPartial || !reflect.DeepEqual(result.Failed, []string{StartupCurrentID}) {
					t.Fatal("ambiguous registry not failed closed", e, result)
				}
			}
		})
	}
}

func TestBuildVSIXLayoutIsOpenWises(t *testing.T) {
	v, e := BuildVSIX("layout", "../../../platform/app/ide_layout")
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(v.Manifest, `Id="ide-layout" Version="1.0.0" Publisher="OpenWises"/><DisplayName>OpenWises IDE Layout</DisplayName>`) || !strings.HasPrefix(v.TempPrefix, "openwises-ide-layout-") {
		t.Fatalf("manifest %s prefix %s", v.Manifest, v.TempPrefix)
	}
}

// A pre-rename legacy-brand.ide-layout helper is removed on update; no layout
// helper is installed in its place (the default installer never adds one).
func TestInstallWorkerRemovesLegacyLayout(t *testing.T) {
	codexPinned := installWorkerRow(CodexExtensionID, "99.8", true)
	for _, kind := range []string{"absent", "legacy", "uninstall-fails"} {
		t.Run(kind, func(t *testing.T) {
			files, env, calls := installWorkerFixture(t)
			files.Codex = nil
			rows := []map[string]any{codexPinned}
			if kind != "absent" {
				rows = append(rows, installWorkerRow(legacybrand.Word+".ide-layout", "1.0.0", false))
			}
			installWorkerRegistry(t, env.home, rows)
			base := env.run
			env.run = func(c context.Context, args ...string) error {
				if len(args) == 2 && args[0] == "--uninstall-extension" && args[1] == LayoutLegacyID {
					if kind == "uninstall-fails" {
						*calls = append(*calls, "uninstall-failed")
						return errors.New("recorded private CLI failure")
					}
					*calls = append(*calls, "uninstall "+args[1])
					installWorkerRegistry(t, env.home, installWorkerRows(t, env.home, LayoutLegacyID))
					return nil
				}
				return base(c, args...)
			}
			result, e := installInEnvironment(context.Background(), files, env)
			want := []string{"MS-CEINTL.vscode-language-pack-zh-hans", "Anthropic.claude-code", StartupCurrentID}
			switch kind {
			case "absent":
				if e != nil || !result.Complete || !reflect.DeepEqual(*calls, want) {
					t.Fatal("layout clean-up ran without a legacy copy", e, result, *calls)
				}
			case "legacy":
				want = append(want, "uninstall "+LayoutLegacyID)
				if e != nil || !result.Complete || !reflect.DeepEqual(*calls, want) || len(installWorkerRows(t, env.home, LayoutLegacyID)) != len(rows)-1 {
					t.Fatal("legacy layout not removed", e, result, *calls)
				}
				for _, id := range result.Installed {
					if strings.Contains(strings.ToLower(id), "ide-layout") {
						t.Fatal("a layout helper was installed", result.Installed)
					}
				}
			case "uninstall-fails":
				want = append(want, "uninstall-failed")
				if e != ErrInstallPartial || result.Complete || !reflect.DeepEqual(*calls, want) || !reflect.DeepEqual(result.Failed, []string{LayoutLegacyID}) {
					t.Fatal("failed legacy layout removal not reported", e, result, *calls)
				}
			}
		})
	}
}

// Everyday extensions: installed once each by id after the fixed set; an
// installed one is skipped and a failure leaves the workspace complete.
func TestInstallWorkerCommonExtensions(t *testing.T) {
	home := t.TempDir()
	ext := filepath.Join(home, ".local/share/code-server/extensions")
	if err := os.MkdirAll(filepath.Join(ext, "golang.go-0.58.0"), 0o700); err != nil {
		t.Fatal(err)
	}
	var got []string
	env := installEnvironment{home: home, common: []string{"golang.go", "ms-python.python", "redhat.vscode-yaml"},
		run: func(_ context.Context, args ...string) error {
			got = append(got, strings.Join(args, " "))
			if strings.Contains(args[len(args)-1], "yaml") {
				return errors.New("offline")
			}
			return nil
		}}
	r := InstallResult{}
	installCommon(context.Background(), env, &r, func(id string, args ...string) bool { return env.run(context.Background(), args...) == nil })
	if strings.Join(got, "|") != "--install-extension ms-python.python|--install-extension redhat.vscode-yaml" ||
		strings.Join(r.Installed, ",") != "ms-python.python" || len(r.Failed) != 0 {
		t.Fatalf("calls %v result %+v", got, r)
	}
}

func TestInstallWorkerRetiresHeavyExtensions(t *testing.T) {
	home := t.TempDir()
	ext := filepath.Join(home, ".local/share/code-server/extensions")
	if err := os.MkdirAll(filepath.Join(ext, "eamodio.gitlens-17.0.0"), 0o700); err != nil {
		t.Fatal(err)
	}
	var got []string
	env := installEnvironment{home: home, retired: RetiredExtensions(), run: func(_ context.Context, args ...string) error {
		got = append(got, strings.Join(args, " "))
		return nil
	}}
	r := InstallResult{}
	installCommon(context.Background(), env, &r, func(id string, args ...string) bool { return env.run(context.Background(), args...) == nil })
	if strings.Join(got, "|") != "--uninstall-extension eamodio.gitlens" {
		t.Fatalf("calls %v", got)
	}
	for _, id := range CommonExtensions() {
		for _, x := range RetiredExtensions() {
			if id == x {
				t.Fatal("retired extension still a default:", id)
			}
		}
	}
}

func TestInstallPinnedClaudeCode(t *testing.T) {
	home := t.TempDir()
	ext := filepath.Join(home, ".local/share/code-server/extensions")
	var got []string
	env := installEnvironment{home: home, run: func(_ context.Context, args ...string) error {
		got = append(got, args[0])
		return nil
	}}
	call := func(id string, _ time.Duration, args ...string) bool {
		return env.run(context.Background(), args...) == nil
	}
	if err := os.MkdirAll(filepath.Join(ext, "anthropic.claude-code-"+ClaudeCodePinnedVersion+"-linux-x64"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := InstallResult{}
	installPinnedClaudeCode(env, InstallFiles{ClaudeCodeSHA256: strings.Repeat("a", 64)}, &r, call)
	if len(got) != 0 || strings.Join(r.Preserved, ",") != ClaudeCodeExtensionID {
		t.Fatalf("pinned version not preserved: %v %+v", got, r)
	}
	// drifted: another version next to the pin is re-pinned (here the pinned
	// VSIX file is absent, so it fails closed instead of being preserved)
	if err := os.MkdirAll(filepath.Join(ext, "anthropic.claude-code-2.1.329-linux-x64"), 0o700); err != nil {
		t.Fatal(err)
	}
	r = InstallResult{}
	installPinnedClaudeCode(env, InstallFiles{ClaudeCodeSHA256: strings.Repeat("a", 64)}, &r, call)
	if len(r.Preserved) != 0 || strings.Join(r.Failed, ",") != ClaudeCodeExtensionID {
		t.Fatalf("a drifted pin must not count as preserved: %+v", r)
	}
	_ = os.RemoveAll(ext)
	r = InstallResult{}
	installPinnedClaudeCode(env, InstallFiles{ClaudeCodeSHA256: strings.Repeat("a", 64)}, &r, call)
	if len(got) != 0 || strings.Join(r.Failed, ",") != ClaudeCodeExtensionID {
		t.Fatalf("missing pinned VSIX must fail, never use the marketplace: %v %+v", got, r)
	}
}
