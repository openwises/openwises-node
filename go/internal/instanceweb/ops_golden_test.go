package instanceweb

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/ops"
)

// Golden replay of the ops-pages area: testdata/golden_ops.json from
// go/fixtures/generate_instanceweb_ops_golden.py. Every transport is a fake
// that follows the scenario's "ops" script and records its calls, which must
// equal the Python side calls (paths normalized to @DATA@, @APP@, @REPO@,
// @SRC@, @BANNED@, @MANY@): the update feed/package and GitHub HTTP
// requests, git on the private clone, apply-update.sh, the deploy key pair
// and mail. Nothing touches the network, git, systemctl, sudo or any path
// outside the test's temporary directories.

type opsHTTPRule struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Raise  string `json:"raise"`
	Status int    `json:"status"`
	Body   string `json:"body"`
	B64    string `json:"b64"`
}

type opsGitRule struct {
	Args []string `json:"args"`
	Fail bool     `json:"fail"`
	Out  string   `json:"out"`
	B64  string   `json:"b64"`
}

type opsScript struct {
	KV       map[string]string `json:"kv"`
	HTTP     []opsHTTPRule     `json:"http"`
	Git      []opsGitRule      `json:"git"`
	MailFail bool              `json:"mail_fail"`
	NoScript bool              `json:"no_script"`
	Apply    *struct {
		RC  int    `json:"rc"`
		Out string `json:"out"`
		Err string `json:"err"`
	} `json:"apply"`
}

type opsExtra struct {
	Name         string             `json:"name"`
	Ops          opsScript          `json:"ops"`
	KVAfter      map[string]*string `json:"kv_after"`
	UpdatesTree  []string           `json:"updates_tree"`
	Packages     []string           `json:"packages"`
	HasTreeField bool               `json:"-"`
}

type opsGoldenDoc struct {
	Scenarios    []json.RawMessage  `json:"scenarios"`
	SrcFiles     map[string]string  `json:"ops_src_files"`
	BannedFiles  map[string]string  `json:"ops_banned_files"`
	ManyFiles    map[string]string  `json:"ops_many_files"`
	SrcMtime     int64              `json:"ops_src_mtime"`
	PlatformFile string             `json:"ops_platform_file"`
	GatewayBase  map[string]*string `json:"ops_gateway_base_url"`
}

func opsLoadDoc(t *testing.T) (opsGoldenDoc, map[string]opsExtra) {
	t.Helper()
	raw, err := legacybrand.ReadFixture(filepath.Join("testdata", "golden_ops.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc opsGoldenDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]opsExtra{}
	for _, s := range doc.Scenarios {
		var e opsExtra
		if err := json.Unmarshal(s, &e); err != nil {
			t.Fatal(err)
		}
		var probe map[string]json.RawMessage
		json.Unmarshal(s, &probe)
		_, e.HasTreeField = probe["updates_tree"]
		out[e.Name] = e
	}
	return doc, out
}

// opsFake records every external call of one scenario.
type opsFake struct {
	mu    sync.Mutex
	s     opsScript
	calls []map[string]any
	norm  func(string) string
	app   string // Go install tree (scripts/apply-update.sh)
}

func (f *opsFake) normAny(v any) any {
	switch x := v.(type) {
	case string:
		return f.norm(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = f.normAny(e)
		}
		return out
	case []string:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = f.norm(e)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			out[k] = f.normAny(e)
		}
		return out
	}
	return v
}

func (f *opsFake) rec(call string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, map[string]any{"call": call, "args": f.normAny(args)})
}

func (f *opsFake) RoundTrip(r *http.Request) (*http.Response, error) {
	var jbody any
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		if len(b) > 0 {
			if err := json.Unmarshal(b, &jbody); err != nil {
				return nil, fmt.Errorf("fake: request body is not JSON: %v", err)
			}
		}
	}
	timeout := any(nil)
	if dl, ok := r.Context().Deadline(); ok {
		timeout = math.Round(time.Until(dl).Seconds())
	}
	u := r.URL.String()
	f.rec("http", r.Method, u, r.Header.Get("User-Agent"), r.Header.Get("Authorization"), r.Header.Get("Accept"),
		r.Header.Get("X-GitHub-Api-Version"), timeout, jbody)
	for _, rule := range f.s.HTTP {
		if (rule.Method == "" || rule.Method == r.Method) && strings.HasSuffix(u, rule.Path) {
			if rule.Raise != "" {
				return nil, errors.New(rule.Raise)
			}
			status, statusText := 200, "200 OK"
			if rule.Status != 0 {
				status, statusText = rule.Status, fmt.Sprintf("%d err", rule.Status)
			}
			body := []byte(rule.Body)
			if rule.B64 != "" {
				body, _ = base64.StdEncoding.DecodeString(rule.B64)
			}
			return &http.Response{StatusCode: status, Status: statusText, Header: http.Header{},
				Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
		}
	}
	return nil, errors.New("no route for " + r.Method + " " + u)
}

func (f *opsFake) Git(_ context.Context, _ string, args ...string) ([]byte, error) {
	f.rec("git", stringsToAny(args)...)
	for _, rule := range f.s.Git {
		if len(args) >= len(rule.Args) && strings.Join(args[:len(rule.Args)], "\x00") == strings.Join(rule.Args, "\x00") {
			if rule.Fail {
				return nil, &ops.GitError{Msg: "Private update repository access failed; check authorization or expiry"}
			}
			if rule.B64 != "" {
				return base64.StdEncoding.DecodeString(rule.B64)
			}
			return []byte(rule.Out), nil
		}
	}
	return nil, &ops.GitError{Msg: "Private update repository access failed; check authorization or expiry"}
}

func stringsToAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func (f *opsFake) Script() (string, error) {
	if f.s.NoScript {
		return "", ops.ErrUpdateScriptMissing
	}
	return filepath.Join(f.app, "scripts", "apply-update.sh"), nil
}

func (f *opsFake) Run(_ context.Context, req ops.ApplyRequest) (ops.ApplyResult, error) {
	f.rec("apply.run", []any{"bash", req.Script, req.Stage, req.AppDir, req.Mode, req.BackupDir}, req.RestartCmd, float64(600))
	res := ops.ApplyResult{Stdout: "ok\n"}
	if f.s.Apply != nil {
		res = ops.ApplyResult{ExitCode: f.s.Apply.RC, Stdout: f.s.Apply.Out, Stderr: f.s.Apply.Err}
	}
	return res, nil
}

func (f *opsFake) Send(_ context.Context, to, subject, text, _ string) (bool, string) {
	f.rec("mail.send", to, subject, text)
	if f.s.MailFail {
		return false, "smtp down"
	}
	return true, ""
}

func (f *opsFake) keygen() (string, string, error) {
	f.rec("keygen")
	return "ssh-ed25519 AAAAC3NzaFAKEPUB dist-deploy-key",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEPRIV\n-----END OPENSSH PRIVATE KEY-----\n", nil
}

func opsWriteTree(t *testing.T, dir string, files map[string]string, mtime int64) {
	t.Helper()
	for rel, b64 := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		b, _ := base64.StdEncoding.DecodeString(b64)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		if mtime != 0 {
			mt := time.Unix(mtime, 0)
			os.Chtimes(p, mt, mt)
		}
	}
}

func opsTree(root string) []string {
	var out []string
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || p == root {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			rel += "/"
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(out)
	return out
}

// opsZipEntries lists (name, content) of a zip.
func opsZipEntries(b []byte) ([][2]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, err
	}
	var out [][2]string
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		out = append(out, [2]string{f.Name, string(data)})
	}
	return out, nil
}

// opsSameCalls compares recorded calls; a zip upload's content is compared
// entry by entry (Go's zip bytes differ from CPython zipfile's).
func opsSameCalls(t *testing.T, got []map[string]any, want []map[string]any) {
	t.Helper()
	gj, _ := json.Marshal(got)
	wj, _ := json.Marshal(want)
	var g, w []map[string]any
	json.Unmarshal(gj, &g)
	json.Unmarshal(wj, &w)
	if len(g) != len(w) {
		t.Errorf("side calls: %d, want %d\n got %s\nwant %s", len(g), len(w), gj, wj)
		return
	}
	for i := range g {
		ga, _ := g[i]["args"].([]any)
		wa, _ := w[i]["args"].([]any)
		if g[i]["call"] == "http" && len(ga) == 8 && len(wa) == 8 && strings.HasSuffix(fmt.Sprint(ga[1]), ".zip") {
			gb, _ := ga[7].(map[string]any)
			wb, _ := wa[7].(map[string]any)
			gz, _ := base64.StdEncoding.DecodeString(fmt.Sprint(gb["content"]))
			wz, _ := base64.StdEncoding.DecodeString(fmt.Sprint(wb["content"]))
			ge, err1 := opsZipEntries(gz)
			we, err2 := opsZipEntries(wz)
			if err1 != nil || err2 != nil || fmt.Sprint(ge) != fmt.Sprint(we) {
				t.Errorf("zip upload %d entries differ: %v %v\n got %q\nwant %q", i, err1, err2, ge, we)
			}
			gb["content"], wb["content"] = "<zip>", "<zip>"
		}
		a, _ := json.Marshal(g[i])
		b, _ := json.Marshal(w[i])
		if !jsonEquivalent(a, b) {
			t.Errorf("side call %d\n got %s\nwant %s", i, a, b)
		}
	}
}

func TestOpsGolden(t *testing.T) {
	g := loadGoldenFile(t, "golden_ops.json")
	doc, extras := opsLoadDoc(t)
	if len(g.Scenarios) < 140 {
		t.Fatalf("only %d scenarios", len(g.Scenarios))
	}
	fakes := map[string]*opsFake{}
	var mu sync.Mutex
	setup := func(t *testing.T, a *App, sc *goldenScenario) {
		e := extras[sc.Name]
		dir := t.TempDir()
		src, banned, many := filepath.Join(dir, "src"), filepath.Join(dir, "banned"), filepath.Join(dir, "many")
		repo, app := filepath.Join(dir, "clone"), filepath.Join(dir, "install", "platform")
		opsWriteTree(t, src, doc.SrcFiles, doc.SrcMtime)
		opsWriteTree(t, banned, doc.BannedFiles, 0)
		opsWriteTree(t, many, doc.ManyFiles, 0)
		os.MkdirAll(filepath.Join(repo, ".git"), 0o755)
		os.MkdirAll(filepath.Join(app, "scripts"), 0o755)
		// update.app_dir / web.py location: /srv/openwises/platform (display only)
		a.StaticDir = filepath.Join(filepath.Dir(doc.PlatformFile), "static")
		repl := strings.NewReplacer("@SRC@", src, "@BANNED@", banned, "@MANY@", many, "@REPO@", repo)
		for k, v := range sc.Form {
			sc.Form[k] = repl.Replace(v)
		}
		env := a.Settings.Env
		a.Settings.Env = func(k string) string { return repl.Replace(env(k)) }
		data := a.Settings.DataDir
		norm := strings.NewReplacer(banned, "@BANNED@", many, "@MANY@", src, "@SRC@", repo, "@REPO@",
			app, "@APP@", filepath.Dir(filepath.Dir(a.StaticDir)), "@APP@", data, "@DATA@")
		f := &opsFake{s: e.Ops, norm: norm.Replace, app: app}
		mu.Lock()
		fakes[sc.Name] = f
		mu.Unlock()
		for k, v := range e.Ops.KV {
			if err := a.Store.KVSet(context.Background(), k, v, g.T0); err != nil {
				t.Fatal(err)
			}
		}
		client := &http.Client{Transport: f}
		OpsSetUpdateHTTP(a, client)
		OpsSetGitHubHTTP(a, client)
		OpsSetGit(a, f)
		OpsSetApplyRunner(a, f)
		OpsSetKeygen(a, f.keygen)
		n := 0
		OpsSetTokenHex(a, func(nb int) string {
			n++
			s := fmt.Sprintf("%02d%s", n, strings.Repeat("ab", nb))
			return s[:2*nb]
		})
		a.Mail = f
		IdeSetGatewayBaseURL(a, func(u string) (string, error) {
			if v, ok := doc.GatewayBase[u]; ok && v != nil {
				return *v, nil
			}
			return "", errors.New("Invalid server gateway URL")
		})
		t.Cleanup(func() { OpsForget(a); IdeForget(a) })
	}
	goldenAfter[g] = func(t *testing.T, a *App, sc *goldenScenario) {
		e := extras[sc.Name]
		mu.Lock()
		f := fakes[sc.Name]
		mu.Unlock()
		opsSameCalls(t, f.calls, sc.SideCalls)
		for k, want := range e.KVAfter {
			v, ok, err := a.Store.KVGet(context.Background(), k)
			if err != nil {
				t.Fatal(err)
			}
			if (want == nil) != !ok || (want != nil && *want != v) {
				t.Errorf("kv_after %s = %q (%v), want %v", k, v, ok, opsDeref(want))
			}
		}
		gotTree := opsTree(filepath.Join(a.Settings.DataDir, "updates"))
		if fmt.Sprint(gotTree) != fmt.Sprint(e.UpdatesTree) && (e.HasTreeField || len(gotTree) > 0) {
			t.Errorf("updates tree\n got %v\nwant %v", gotTree, e.UpdatesTree)
		}
		var pk []string
		if ents, err := os.ReadDir(filepath.Join(a.Settings.DataDir, "packages")); err == nil {
			for _, d := range ents {
				pk = append(pk, d.Name())
			}
		}
		if fmt.Sprint(pk) != fmt.Sprint(e.Packages) {
			t.Errorf("packages %v, want %v", pk, e.Packages)
		}
	}
	replayGolden(t, g, setup)
}

func opsDeref(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}
