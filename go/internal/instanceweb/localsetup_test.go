package instanceweb

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLocalSetupPackagePinned(t *testing.T) {
	src, err := os.ReadFile("localsetup/SOURCE.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "sha256 "+syncPackageSHA256()+"\n") {
		t.Fatalf("embedded package %s not the one recorded in SOURCE.txt", syncPackageSHA256())
	}
}

func setupApp(base string) *App {
	return &App{Settings: &Settings{BaseURL: base, SSHHost: "ssh.example.invalid", SSHPort: 2222, SSHUserPrefix: "u_"}}
}

func TestLocalSetupScriptsAndCommands(t *testing.T) {
	a := setupApp("https://node.example.invalid/")
	for _, f := range []func(http.ResponseWriter, *http.Request, map[string]string) (*response, error){
		a.localSetupScriptSh, a.localSetupScriptPs1} {
		resp, err := f(nil, nil, nil)
		if err != nil || resp.status != 200 {
			t.Fatal(err)
		}
		body := string(resp.body)
		if strings.Contains(body, "@PKG_") || !strings.Contains(body, "https://node.example.invalid/local-setup/openwises-sync.pkg") ||
			!strings.Contains(body, syncPackageSHA256()) {
			t.Fatalf("placeholders not filled:\n%s", body)
		}
		if strings.Contains(strings.ToLower(body), "marketplace") || regexp.MustCompile(`(?i)(echo|write-output)[^\n]*vsix`).MatchString(body) {
			t.Fatal("store/package-format words in user-visible output")
		}
	}
	resp, _ := a.localSetupPackage(nil, nil, nil)
	if resp.status != 200 || len(resp.body) != len(syncPackage) || resp.header.Get("Content-Type") != "application/octet-stream" {
		t.Fatal("package route")
	}
	sh, ps := a.localSetupCommands("u_erin")
	if sh != "curl -fsSL 'https://node.example.invalid/local-setup.sh' | sh -s -- u_erin ssh.example.invalid 2222" ||
		ps != "& ([scriptblock]::Create((irm 'https://node.example.invalid/local-setup.ps1'))) u_erin ssh.example.invalid 2222" {
		t.Fatalf("%q\n%q", sh, ps)
	}
	for _, bad := range []*App{setupApp("https://x.invalid/'; rm -rf ~"), {Settings: &Settings{BaseURL: "https://n.invalid", SSHHost: "<服务器IP>", SSHPort: 22}}} {
		if sh, ps := bad.localSetupCommands("u_erin"); sh != "" || ps != "" {
			t.Fatalf("unsafe command rendered: %q", sh)
		}
	}
	if sh, _ := a.localSetupCommands("u_示例用户"); sh != "" {
		t.Fatal("sample user rendered")
	}
}

// Runs the real sh script against a local server with a fake `code`:
// SSH block written once (re-run replaces it, user lines kept), package
// checked and installed, sshHost preset; without `code` nothing else.
func TestLocalSetupShellRun(t *testing.T) {
	for _, tool := range []string{"sh", "curl", "awk", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not available")
		}
	}
	if _, err := exec.LookPath("code"); err == nil {
		t.Skip("a real `code` is on PATH")
	}
	// The handler runs on server goroutines; publish the app atomically
	// (it needs the server URL, so it is created after the server).
	var ap atomic.Pointer[App]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := ap.Load()
		var resp *response
		switch r.URL.Path {
		case localSetupShPath:
			resp, _ = a.localSetupScriptSh(w, r, nil)
		case syncPackagePath:
			resp, _ = a.localSetupPackage(w, r, nil)
		default:
			w.WriteHeader(404)
			return
		}
		resp.write(w, false)
	}))
	defer srv.Close()
	ap.Store(setupApp(srv.URL))
	a := ap.Load()
	resp, _ := a.localSetupScriptSh(nil, nil, nil)
	dir := t.TempDir()
	script := filepath.Join(dir, "local-setup.sh")
	os.WriteFile(script, resp.body, 0o644)
	home := filepath.Join(dir, "home")
	bin := filepath.Join(dir, "bin")
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	os.MkdirAll(bin, 0o755)
	userCfg := "Host other\n    HostName other.example.invalid\n"
	os.WriteFile(filepath.Join(home, ".ssh/config"), []byte(userCfg), 0o600)
	log := filepath.Join(dir, "code.log")
	os.WriteFile(filepath.Join(bin, "code"), []byte("#!/bin/sh\necho \"$@\" >> "+log+"\ncp \"$2\" "+filepath.Join(dir, "installed.pkg")+"\n"), 0o755)
	run := func(withCode bool) string {
		path := "/usr/local/bin:/usr/bin:/bin"
		if withCode {
			path = bin + ":" + path
		}
		cmd := exec.Command("sh", script, "u_erin", "ssh.example.invalid", "2222")
		cmd.Env = []string{"HOME=" + home, "PATH=" + path}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	run(true)
	out := run(true)
	cfg, _ := os.ReadFile(filepath.Join(home, ".ssh/config"))
	want := "# >>> openwises >>>\nHost openwises\n    HostName ssh.example.invalid\n    User u_erin\n    Port 2222\n" +
		"    IdentityFile ~/.ssh/id_gateway\n# <<< openwises <<<\n\n" + userCfg
	if string(cfg) != want {
		t.Fatalf("ssh config after two runs:\n%s", cfg)
	}
	if !strings.Contains(out, "SSH: ssh openwises") || !strings.Contains(out, "OpenWises Sync: OK") || strings.Contains(strings.ToLower(out), "vsix") {
		t.Fatalf("output: %s", out)
	}
	calls, _ := os.ReadFile(log)
	if !regexp.MustCompile(`^--install-extension \S+\.vsix --force\n--install-extension \S+\.vsix --force\n$`).Match(calls) {
		t.Fatalf("code calls: %q", calls)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "installed.pkg")); string(got) != string(syncPackage) {
		t.Fatal("installed package differs")
	}
	settings, _ := os.ReadFile(filepath.Join(home, ".config/Code/User/settings.json"))
	if strings.Count(string(settings), `"openwisesSync.sshHost": "openwises"`) != 1 {
		t.Fatalf("settings: %s", settings)
	}
	// existing settings keep their keys; the host is added once
	sp := filepath.Join(home, ".config/Code/User/settings.json")
	os.WriteFile(sp, []byte("{\n  \"editor.fontSize\": 14\n}\n"), 0o644)
	run(true)
	settings, _ = os.ReadFile(sp)
	if string(settings) != "{\n    \"openwisesSync.sshHost\": \"openwises\",\n  \"editor.fontSize\": 14\n}\n" {
		t.Fatalf("settings: %q", settings)
	}
	// without VS Code: SSH only, silent about the rest
	os.RemoveAll(filepath.Join(home, ".config"))
	out = run(false)
	if strings.Contains(out, "Sync") {
		t.Fatalf("output without code: %s", out)
	}
	if _, err := os.Stat(sp); !os.IsNotExist(err) {
		t.Fatal("settings written without VS Code")
	}
	// a tampered package is never installed
	os.Remove(log)
	orig := syncPackage
	tampered := append([]byte(nil), orig...)
	tampered[len(tampered)/2] ^= 0xff
	syncPackage = tampered
	// Restore only after the server is closed: a handler goroutine may
	// still be writing the tampered bytes.
	defer func() { srv.Close(); syncPackage = orig }()
	os.WriteFile(script, resp.body, 0o644) // still carries the original sha256
	run(true)
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatal("tampered package installed")
	}
}

// The three paths are public through the full app (no login, no portal
// middleware in the way).
func TestLocalSetupRoutedPublicly(t *testing.T) {
	a := platformApp(t)
	for path, ctype := range map[string]string{localSetupShPath: "text/plain; charset=utf-8",
		localSetupPs1Path: "text/plain; charset=utf-8", syncPackagePath: "application/octet-stream"} {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || w.Header().Get("Content-Type") != ctype {
			t.Fatalf("%s: %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
}
