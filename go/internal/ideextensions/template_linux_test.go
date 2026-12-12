//go:build linux

package ideextensions

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const testCodeServerSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func buildTestTemplate(t *testing.T, codeServer string) (root, ext string) {
	t.Helper()
	root = t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	build := filepath.Join(root, "build-20261121T000000Z")
	ext = filepath.Join(build, "extensions")
	for _, d := range []string{ext, filepath.Join(ext, "openai.chatgpt-26.1007.21434-linux-x64"), filepath.Join(ext, "ms-ceintl.vscode-language-pack-zh-hans-1.106.0")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ext, "openai.chatgpt-26.1007.21434-linux-x64", "package.json"), []byte(`{"name":"chatgpt"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := `[{"identifier":{"id":"openai.chatgpt"},"version":"26.1007.21434","location":{"$mid":1,"path":"` + ext + `/openai.chatgpt-26.1007.21434-linux-x64","scheme":"file"},"relativeLocation":"openai.chatgpt-26.1007.21434-linux-x64","metadata":{"pinned":true}}]`
	if err := os.WriteFile(filepath.Join(ext, "extensions.json"), []byte(reg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(build, "template.json"), []byte(`{"code_server_sha256":"`+codeServer+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("build-20261121T000000Z", filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	return root, ext
}

func TestSeedFromTemplate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the template must be root-owned")
	}
	root, _ := buildTestTemplate(t, testCodeServerSHA)
	old := TemplateRoot
	TemplateRoot = root
	defer func() { TemplateRoot = old }()
	home := t.TempDir()
	dest := filepath.Join(home, ".local/share/code-server/extensions")

	// another code-server: not used
	if seedFromTemplate(context.Background(), home, strings.Repeat("f", 64)) {
		t.Fatal("used a template built for another code-server")
	}
	if !seedFromTemplate(context.Background(), home, testCodeServerSHA) {
		t.Fatal("fresh seat not seeded")
	}
	if _, err := os.Stat(filepath.Join(dest, "openai.chatgpt-26.1007.21434-linux-x64", "package.json")); err != nil {
		t.Fatal(err)
	}
	reg, _ := os.ReadFile(filepath.Join(dest, "extensions.json"))
	if strings.Contains(string(reg), root) || !strings.Contains(string(reg), dest+"/openai.chatgpt-26.1007.21434-linux-x64") {
		t.Fatalf("registry not repointed: %s", reg)
	}
	inst, err := ReadCodexInstallation(home)
	if err != nil || inst.Version == nil || *inst.Version != "26.1007.21434" || !inst.Pinned {
		t.Fatalf("codex not recognised after the copy: %+v %v", inst, err)
	}
	// a seat that already has extensions is never touched
	if seedFromTemplate(context.Background(), home, testCodeServerSHA) {
		t.Fatal("seeded a seat that already has extensions")
	}
	left, _ := filepath.Glob(filepath.Join(home, ".local/share/code-server/.openwises-template-*"))
	if len(left) != 0 {
		t.Fatalf("temporary copy left: %v", left)
	}
}

func TestSeedFromTemplateRefusesWritableTemplate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the template must be root-owned")
	}
	root, ext := buildTestTemplate(t, testCodeServerSHA)
	if err := os.Chmod(ext, 0o777); err != nil {
		t.Fatal(err)
	}
	old := TemplateRoot
	TemplateRoot = root
	defer func() { TemplateRoot = old }()
	home := t.TempDir()
	if seedFromTemplate(context.Background(), home, testCodeServerSHA) {
		t.Fatal("used a world-writable template")
	}
	if _, err := os.Stat(filepath.Join(home, ".local/share/code-server/extensions")); !os.IsNotExist(err) {
		t.Fatal("a refused copy left an extensions directory")
	}
}

// The build script installs the same sets as the worker (lists and the
// approved Codex VSIX).
func TestTemplateBuildLists(t *testing.T) {
	raw, err := os.ReadFile("../../../deploy/node/openwises-ide-template-build")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	val := func(name string) string {
		m := regexp.MustCompile(`(?m)^` + name + `="?([^"\n]*)"?$`).FindStringSubmatch(s)
		if m == nil {
			t.Fatalf("%s missing", name)
		}
		return m[1]
	}
	var plain []string
	for _, id := range DefaultExtensions() {
		if id != CodexExtensionID && id != ClaudeCodeExtensionID {
			plain = append(plain, id)
		}
	}
	if got := val("PLAIN_IDS"); got != strings.Join(plain, " ") {
		t.Fatalf("PLAIN_IDS %q, worker %q", got, plain)
	}
	if got := val("COMMON_IDS"); got != strings.Join(CommonExtensions(), " ") {
		t.Fatalf("COMMON_IDS %q, worker %q", got, CommonExtensions())
	}
	if val("CODEX_VSIX") != ApprovedCodexVSIXName || val("CODEX_SHA256") != ApprovedVSIXSHA256 {
		t.Fatal("Codex VSIX differs from the approved one")
	}
}
