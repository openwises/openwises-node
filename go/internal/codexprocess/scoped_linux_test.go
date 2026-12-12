//go:build linux

package codexprocess

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"openwises/platform/internal/testsupport"
)

func scopedArtifactFixture(t *testing.T) LauncherArtifact {
	t.Helper()
	p := os.Getenv("OPENWISES_TEST_SCOPED_ARTIFACT")
	if p == "" {
		p, _ = testsupport.BuildScopedLauncher(t)
		t.Log("built actual project scoped launcher; no CLI execution")
	}
	f, e := os.Open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	data, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	d := sha256.Sum256(data)
	a, e := LoadLauncherArtifact(f, hex.EncodeToString(d[:]))
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func writeScopedProvider(t *testing.T, f *Factory, home string) {
	t.Helper()
	account, e := f.lookup("u_alice")
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(home, ".codex/openwises")
	if e = os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(dir, int(account.uid), int(account.gid)); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(dir, "provider.json")
	if e = os.WriteFile(p, []byte(`{"key":"synthetic-scoped-owner-key","base_url":"https://gateway.example.invalid/v1","managed_key_fingerprints":[]}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(p, int(account.uid), int(account.gid)); e != nil {
		t.Fatal(e)
	}
}
func TestActualGoArtifactInstallAndCAS(t *testing.T) {
	artifact := scopedArtifactFixture(t)
	if artifact.Size() <= 0 || artifact.Size() > MaxLauncherBytes {
		t.Fatal("artifact exceeds unchanged observer limit")
	}
	f, _, home, _ := processFixture(t, "install")
	ctx := context.Background()
	result, e := f.InstallScopedLauncher(ctx, 1, artifact)
	if e != nil || !result.Changed() || result.RelativePath() != LauncherRelativePath {
		t.Fatal("actual artifact install failed", e)
	}
	p := filepath.Join(home, LauncherRelativePath)
	raw, e := os.ReadFile(p)
	if e != nil || len(raw) != artifact.Size() {
		t.Fatal("installed bytes missing")
	}
	d := sha256.Sum256(raw)
	if hex.EncodeToString(d[:]) != artifact.SHA256() {
		t.Fatal("artifact changed while installing")
	}
	result, e = f.InstallScopedLauncher(ctx, 1, artifact)
	if e != nil || result.Changed() {
		t.Fatal("identical install rewrote executable")
	}
	if e = os.WriteFile(p, []byte("unknown-owned-launcher"), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = f.InstallScopedLauncher(ctx, 1, artifact); e == nil {
		t.Fatal("unknown launcher overwritten")
	}
	before, _ := os.ReadFile(p)
	d = sha256.Sum256(before)
	if _, e = f.InstallScopedLauncher(ctx, 1, artifact, hex.EncodeToString(d[:])); e != nil {
		t.Fatal("exact caller-proved CAS refused", e)
	}
	if _, e = f.InstallScopedLauncher(ctx, 1, LauncherArtifact{}); e == nil {
		t.Fatal("zero artifact accepted")
	}
	current, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	foreign, e := os.Open(current)
	if e != nil {
		t.Fatal(e)
	}
	defer foreign.Close()
	body, e := os.ReadFile(current)
	if e != nil {
		t.Fatal(e)
	}
	d = sha256.Sum256(body)
	if _, e = LoadLauncherArtifact(foreign, hex.EncodeToString(d[:])); !errors.Is(e, ErrBinary) {
		t.Fatal("non-project test ELF passed public artifact loader")
	}
}
func TestPrivateProviderScopedArgumentsAndEnvironment(t *testing.T) {
	f, _, home, _ := processFixture(t, "provider")
	writeScopedProvider(t, f, home)
	account, _ := f.lookup("u_alice")
	root, e := openHome(home, account.uid)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	p, e := loadProvider(root, account.uid)
	if e != nil {
		t.Fatal(e)
	}
	env, e := scopedEnvironment(home, p, []string{"HOME=" + home, "CODEX_HOME=" + filepath.Join(home, ".codex"), "PATH=/usr/bin:/bin", "LANG=C.UTF-8"})
	if e != nil || len(env) != 5 {
		t.Fatal("scoped environment missing", e)
	}
	found := false
	for _, s := range env {
		if s == ScopedEnvironmentKey+"="+p.key {
			found = true
		}
	}
	if !found {
		t.Fatal("actual private credential not scoped to child environment")
	}
	args, e := scopedArguments([]string{"app-server", "--strict-config", "--stdio"}, p)
	if e != nil || len(args) != 7 {
		t.Fatal("wrong scoped fixed argv", e)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, p.key) || !strings.Contains(joined, `model_provider="openwises"`) || !strings.Contains(joined, `"name" = "OpenWises gateway"`) || !strings.Contains(joined, `"requires_openai_auth" = false`) || !strings.Contains(joined, `"supports_websockets" = false`) || !strings.Contains(joined, ScopedEnvironmentKey) {
		t.Fatal("source provider overlay/credential separation differs")
	}
	for _, ok := range [][]string{{}, {"say hello in one line"}} {
		if got, e := scopedArguments(ok, p); e != nil || len(got) != len(ok)+5 || got[4] != "--no-daemon" {
			t.Fatal("terminal codex argv rejected, given -c or not --no-daemon", ok, got, e)
		}
	}
	for _, ok := range [][]string{{"--model", "gpt-5.5"}, {"-m", "openai/gpt-5:latest", "fix the bug please"}} {
		if got, e := scopedArguments(ok, p); e != nil || len(got) != len(ok)+5 || got[4] != "--no-daemon" || strings.Count(strings.Join(got, " "), "-c ") != 2 {
			t.Fatal("model argv rejected, given -c or not --no-daemon", ok, got, e)
		}
	}
	for _, bad := range [][]string{{"--model"}, {"--model", "-c"}, {"--model", "a b"}, {"-m", strings.Repeat("x", 101)}, {"--model", "x", "-c", "y"}, {"--model", "x", "nospace"}, {"--model=x"}} {
		if _, e := scopedArguments(bad, p); e == nil {
			t.Fatal("model argv accepted", bad)
		}
	}
	for _, c := range []struct{ in, want []string }{
		{[]string{"resume"}, []string{"-c", "model_providers.openwises.request_max_retries=0", "-c", "model_providers.openwises.stream_max_retries=0", "resume", "--no-daemon"}},
		{[]string{"resume", "--last"}, []string{"-c", "model_providers.openwises.request_max_retries=0", "-c", "model_providers.openwises.stream_max_retries=0", "resume", "--no-daemon", "--last"}},
		{[]string{"resume", "--last", "--model", "gpt-6.2-sol"}, []string{"-c", "model_providers.openwises.request_max_retries=0", "-c", "model_providers.openwises.stream_max_retries=0", "resume", "--no-daemon", "--model", "gpt-6.2-sol", "--last"}},
		{[]string{"resume", "--last", "--model", "codex/gpt-6.2-sol"}, []string{"-c", "model_providers.openwises.request_max_retries=0", "-c", "model_providers.openwises.stream_max_retries=0", "resume", "--no-daemon", "--model", "gpt-6.2-sol", "--last"}},
		{[]string{"resume", "--model", "gpt-6.1-terra"}, []string{"-c", "model_providers.openwises.request_max_retries=0", "-c", "model_providers.openwises.stream_max_retries=0", "resume", "--no-daemon", "--model", "gpt-6.1-terra"}},
		{[]string{"resume", "0199a2b3-c4d5-7e8f-9a0b-1c2d3e4f5a6b"}, []string{"-c", "model_providers.openwises.request_max_retries=0", "-c", "model_providers.openwises.stream_max_retries=0", "resume", "--no-daemon", "0199a2b3-c4d5-7e8f-9a0b-1c2d3e4f5a6b"}},
		{[]string{"resume", "0199a2b3-c4d5-7e8f-9a0b-1c2d3e4f5a6b", "--model", "gpt-6.2-sol"}, []string{"-c", "model_providers.openwises.request_max_retries=0", "-c", "model_providers.openwises.stream_max_retries=0", "resume", "--no-daemon", "--model", "gpt-6.2-sol", "0199a2b3-c4d5-7e8f-9a0b-1c2d3e4f5a6b"}},
		{[]string{"resume", "Sess1234abcd"}, []string{"-c", "model_providers.openwises.request_max_retries=0", "-c", "model_providers.openwises.stream_max_retries=0", "resume", "--no-daemon", "Sess1234abcd"}},
		{[]string{"--model", "gpt-6.2", "fork", "0199a2b3-c4d5-7e8f-9a0b-1c2d3e4f5a6b"}, []string{"-c", "model_providers.openwises.request_max_retries=0", "-c", "model_providers.openwises.stream_max_retries=0", "fork", "--no-daemon", "--model", "gpt-6.2", "0199a2b3-c4d5-7e8f-9a0b-1c2d3e4f5a6b"}},
	} {
		if got, e := scopedArguments(c.in, p); e != nil || strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Fatal("resume/fork argv", c.in, got, e)
		}
	}
	for in, want := range map[string]string{"codex/gpt-6.1-terra": "gpt-6.1-terra", "openai/gpt-6.2-sol": "gpt-6.2-sol", "Codex/gpt-6.2-astra": "gpt-6.2-astra", "gpt-6.1-sol": "gpt-6.1-sol", "deepseek/deepseek-chat": "deepseek/deepseek-chat", "gemini/gemini-2.5-pro": "gemini/gemini-2.5-pro", "qwen3-coder": "qwen3-coder"} {
		got, e := scopedArguments([]string{"--model", in}, p)
		if e != nil || len(got) != 7 || got[6] != want {
			t.Fatal("model prefix", in, got, e)
		}
	}
	for _, bad := range [][]string{{"resume", "short"}, {"resume", "-abcdefgh"}, {"resume", "a_b-cdefgh"}, {"resume", "--last", "--model"}, {"resume", "--last", "--model", "a b"}, {"resume", "--last", "--model", "x", "--model", "y"}, {"resume", "-c"}, {"resume", "x;y"}, {"fork", "a", "b"}} {
		if _, e := scopedArguments(bad, p); e == nil {
			t.Fatal("bad resume/fork accepted", bad)
		}
	}
	for _, bad := range [][]string{{"login"}, {"logout"}, {"-c x=1"}, {"hello", "world"}, {"exec", "hi there"}} {
		if _, e := scopedArguments(bad, p); e == nil {
			t.Fatal("terminal argv accepted", bad)
		}
	}
	ext := []string{"-c", "features.code_mode_host=true", "app-server", "--analytics-default-enabled"}
	if got, e := scopedArguments(ext, p); e != nil || len(got) != 8 || got[2] != "app-server" {
		t.Fatal("IDE extension 26.1007 app-server argv rejected", e)
	}
	for _, bad := range [][]string{{"-c", "model_provider=\"x\"", "app-server"}, {"-c", "features.code_mode_host=true"}, {"-c", "features.code_mode_host=true", "exec"}, {"app-server", "-c", "features.code_mode_host=true"}, {"app-server", "--analytics-default-enabled", "--analytics-default-enabled"}} {
		if _, e = scopedArguments(bad, p); e == nil {
			t.Fatal("unlisted leading override accepted", bad)
		}
	}
	for _, bad := range [][]string{{"app-server", "--", "untrusted"}, {"app-server", "--config", "/renderer/path"}, {"exec", "model"}, {"app-server", "--stdio", "--stdio"}} {
		if _, e = scopedArguments(bad, p); e == nil {
			t.Fatal("unbounded caller native arguments accepted")
		}
	}
	for _, bad := range [][]string{{"OPENAI_API_KEY=foreign"}, {"CODEX_API_KEY=foreign"}, {ScopedEnvironmentKey + "=foreign"}, {"HOME=/foreign"}, {"CODEX_HOME=/foreign"}, {"OPENAI_BASE_URL=https://foreign.example.invalid/v1"}} {
		if _, e = scopedEnvironment(home, p, bad); e == nil {
			t.Fatal("personal context overwritten")
		}
	}
	if e = os.WriteFile(filepath.Join(home, ".codex/auth.json"), []byte(`{"private":"not-read"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e = noPersonalAuth(root, account.uid); e == nil {
		t.Fatal("personal authentication was not preserved")
	}
}
func TestScopedFactoryUsesInstalledArtifactAndActualWire(t *testing.T) {
	artifact := scopedArtifactFixture(t)
	f, _, home, _ := processFixture(t, "scoped-wire")
	writeScopedProvider(t, f, home)
	if _, e := f.InstallScopedLauncher(context.Background(), 1, artifact); e != nil {
		t.Fatal(e)
	}
	launches := 0
	joined := make(chan struct{})
	//Recording execution is confined to this private session. The public factory
	//always constructs the real startOwned executor, never an injected readiness.
	session := &scopedSession{factory: f, artifact: artifact, launch: func(ctx context.Context, binary, workspace *os.File, identity Identity, grace time.Duration) (*Process, error) {
		launches++
		if e := artifact.matches(binary); e != nil || identity.AccountID() != 1 || identity.Workspace() != filepath.Join(home, "workspace") {
			t.Fatal("wrong installed executable/owner")
		}
		in, writer := io.Pipe()
		reader, out := io.Pipe()
		done := make(chan struct{})
		p := &Process{stdin: writer, stdout: reader, identity: identity, done: done, grace: grace, once: &sync.Once{}, signal: func(syscall.Signal) error { in.Close(); out.Close(); return nil }}
		go func() {
			defer close(joined)
			defer close(done)
			defer in.Close()
			defer out.Close()
			scan := bufio.NewScanner(in)
			for scan.Scan() {
				var r map[string]json.RawMessage
				if json.Unmarshal(scan.Bytes(), &r) != nil {
					return
				}
				var method string
				json.Unmarshal(r["method"], &method)
				if method == "initialized" {
					continue
				}
				result := `{}`
				if method == "config/read" {
					result = `{"config":{"model_provider":"openwises"},"layers":[{"name":{"type":"user"},"version":"recorded-version"}]}`
				}
				if method == "account/read" {
					result = `{"account":null,"requiresOpenaiAuth":false}`
				}
				raw, _ := json.Marshal(map[string]any{"id": json.RawMessage(r["id"]), "result": json.RawMessage(result)})
				if _, e := out.Write(append(raw, '\n')); e != nil {
					return
				}
			}
		}()
		return p, nil
	}}
	client, identity, e := session.start(context.Background(), 1)
	if e != nil {
		t.Fatal(e)
	}
	if identity.AccountID() != 1 || launches != 1 {
		t.Fatal("scoped acquisition bypassed")
	}
	if _, e = client.ReadConfig(context.Background()); e != nil {
		t.Fatal(e)
	}
	if _, e = client.ReadAccount(context.Background()); e != nil {
		t.Fatal(e)
	}
	client.Close()
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("owned fixture stream not joined")
	}
}
