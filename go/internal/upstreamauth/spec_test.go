package upstreamauth

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Direct ports of platform/tests/test_upstream_auth.py (the upstream_auth
// cases; the web route/template cases belong to the instanceweb slice).

type call struct {
	method, path string
	payload      string // Dumps(payload) or "None"
}

// fakeBridge is the Python test FakeBridge.
type fakeBridge struct {
	calls  []call
	prompt func(payload *Object) *Object
}

func (f *fakeBridge) Request(method, path string, payload *Object) (*Object, error) {
	p := "None"
	if payload != nil {
		p = Dumps(payload)
	}
	f.calls = append(f.calls, call{method, path, p})
	must := func(s string) *Object { v, _ := Loads(s); return v.(*Object) }
	switch {
	case path == "/api/providers":
		return must(`{"onPlugins":["factory"],"plugins":[{"pid":"example","name":"Example","methods":[
			{"type":"oauth","label":"OAuth browser"},{"type":"api","label":"API key"},
			{"type":"future","label":"New method"}]}]}`), nil
	case path == "/api/plugin-signin/prompt":
		if f.prompt != nil {
			return f.prompt(payload), nil
		}
		return must(`{"prompt":null,"inputs":{"DO_NOT_ECHO":"SECRET"}}`), nil
	case path == "/api/signin" || path == "/api/plugin-signin":
		if truthy(payload.Get("Key")) {
			return must(`{"state":"done","user":"PRIVATE_EMAIL","secret":"SECRET"}`), nil
		}
		return must(`{"id":"native-session-123","state":"waiting","url":"https://vendor.invalid/authorize?state=sample","code":"DEVICE-CODE","pasteCallback":true,"user":"PRIVATE_EMAIL","error":"SECRET"}`), nil
	case strings.HasSuffix(path, "/callback") || strings.HasSuffix(path, "/cancel"):
		return NewObject(), nil
	case strings.HasPrefix(path, "/api/signin/"):
		return must(`{"id":"native-session-123","state":"done","user":"PRIVATE_EMAIL","error":"SECRET"}`), nil
	}
	panic(path)
}

func newFlows() (*AuthFlows, *fakeBridge) {
	b := &fakeBridge{}
	return NewAuthFlows(b), b
}

func mustPrepare(t *testing.T, a *AuthFlows, owner, id string) string {
	t.Helper()
	fid, err := a.Prepare(owner, id)
	if err != nil {
		t.Fatal(err)
	}
	return fid
}

func isAuth(err error) bool { _, ok := err.(*AuthError); return ok }

func TestCatalogKeepsAllInstalledMethodsAndExcludesMovedBuiltin(t *testing.T) {
	st, _ := (&fakeBridge{}).Request("GET", "/api/providers", nil)
	rows, err := Catalog(st)
	if err != nil {
		t.Fatal(err)
	}
	var native, plugins []Method
	for _, r := range rows {
		if r.Native {
			native = append(native, r)
		} else {
			plugins = append(plugins, r)
		}
		if r.ID == "native:factory" {
			t.Error("moved builtin listed")
		}
	}
	// 19 builtins - factory + zcode's second site + copilot enterprise
	if len(native) != len(Builtins)+1 {
		t.Errorf("native rows %d", len(native))
	}
	want := []struct {
		typ string
		sup bool
	}{{"oauth", true}, {"api", true}, {"future", false}}
	if len(plugins) != 3 {
		t.Fatalf("plugins %d", len(plugins))
	}
	for i, w := range want {
		if plugins[i].Type != w.typ || plugins[i].Supported != w.sup {
			t.Errorf("plugin %d: %v %v", i, plugins[i].Type, plugins[i].Supported)
		}
	}
	found := false
	for _, r := range rows {
		found = found || r.ID == "native:claude"
	}
	if !found {
		t.Error("native:claude missing")
	}
}

func TestNativeFlowStatusCallbackAndIdentityRedaction(t *testing.T) {
	a, _ := newFlows()
	fid := mustPrepare(t, a, "admin:1", "native:claude")
	first, err := a.Advance("admin:1", fid, nil, nil)
	if err != nil || first.State != "waiting" || first.Code != "DEVICE-CODE" {
		t.Fatalf("%v %+v", err, first)
	}
	js := Dumps(first.Object())
	if strings.Contains(js, "PRIVATE_EMAIL") || strings.Contains(js, "SECRET") {
		t.Error(js)
	}
	final, err := a.Callback("admin:1", fid, "https://localhost/callback?code=MOCK_CODE")
	if err != nil || final.State != "done" || strings.Contains(Dumps(final.Object()), "MOCK_CODE") {
		t.Fatalf("%v %+v", err, final)
	}
}

func TestFlowBoundToStartingAdmin(t *testing.T) {
	for _, op := range []string{"view", "advance", "poll", "cancel", "callback"} {
		a, b := newFlows()
		fid := mustPrepare(t, a, "admin:1", "native:codex")
		count := len(b.calls)
		var err error
		switch op {
		case "view":
			_, err = a.View("admin:2", fid)
		case "advance":
			_, err = a.Advance("admin:2", fid, nil, nil)
		case "poll":
			_, err = a.Poll("admin:2", fid)
		case "cancel":
			err = a.Cancel("admin:2", fid)
		case "callback":
			_, err = a.Callback("admin:2", fid, "SECRET")
		}
		if !isAuth(err) || len(b.calls) != count {
			t.Errorf("%s: %v calls=%d", op, err, len(b.calls)-count)
		}
	}
}

func TestNativeStartIsNotAutomaticallyRetried(t *testing.T) {
	a, b := newFlows()
	fid := mustPrepare(t, a, "admin:1", "native:claude")
	if _, err := a.Advance("admin:1", fid, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Advance("admin:1", fid, nil, nil); !isAuth(err) {
		t.Fatal(err)
	}
	n := 0
	for _, c := range b.calls {
		if c.path == "/api/signin" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("signin calls %d", n)
	}
}

func TestExpiredFlowCancelAndLimitRecovery(t *testing.T) {
	a, b := newFlows()
	now := 5000.0
	a.Now = func() float64 { return now }
	fid := mustPrepare(t, a, "admin:1", "native:codex")
	if _, err := a.Advance("admin:1", fid, nil, nil); err != nil {
		t.Fatal(err)
	}
	now += 601
	if _, err := a.View("admin:1", fid); !isAuth(err) {
		t.Fatal(err)
	}
	if a.Len() != 0 {
		t.Error("expired flow kept")
	}
	if !strings.HasSuffix(b.calls[len(b.calls)-1].path, "/cancel") {
		t.Error("native session not canceled")
	}
}

func TestAPIMethodKeyNeverReturnedOrPersistedInFlow(t *testing.T) {
	a, _ := newFlows()
	fid := mustPrepare(t, a, "admin:1", "plugin:example:1")
	v, err := a.Advance("admin:1", fid, nil, nil)
	if err != nil || v.State != "key" {
		t.Fatalf("%v %+v", err, v)
	}
	key := "MOCK_SECRET_KEY"
	v, err = a.Advance("admin:1", fid, nil, &key)
	if err != nil || v.State != "done" {
		t.Fatalf("%v %+v", err, v)
	}
	if strings.Contains(a.snapshot(), key) || strings.Contains(Dumps(v.Object()), "PRIVATE_EMAIL") {
		t.Error("secret retained")
	}
}

func TestDynamicPasswordPromptValuesStayServerSide(t *testing.T) {
	a, b := newFlows()
	b.prompt = func(p *Object) *Object {
		if truthy(p.Get("Key")) {
			v, _ := Loads(`{"prompt":null,"inputs":{"password":"SECRET"}}`)
			return v.(*Object)
		}
		v, _ := Loads(`{"prompt":{"type":"password","key":"password","message":"Vendor password"}}`)
		return v.(*Object)
	}
	fid := mustPrepare(t, a, "admin:1", "plugin:example:0")
	first, err := a.Advance("admin:1", fid, nil, nil)
	if err != nil || first.Prompt == nil || first.Prompt.Type != "password" {
		t.Fatalf("%v %+v", err, first)
	}
	ans := "SECRET"
	state, err := a.Advance("admin:1", fid, &ans, nil)
	if err != nil || state.State != "waiting" {
		t.Fatalf("%v %+v", err, state)
	}
	if a.flows[fid].inputs.Len() != 0 || strings.Contains(Dumps(state.Object()), "SECRET") {
		t.Error("prompt value retained")
	}
}

func TestUnsupportedPluginMethodIsExplicitlyUnavailable(t *testing.T) {
	a, _ := newFlows()
	if _, err := a.Prepare("admin:1", "plugin:example:2"); !isAuth(err) {
		t.Fatal(err)
	}
}

func TestAuthorizeURLMustBeSafeHTTPS(t *testing.T) {
	for _, u := range []string{"javascript:alert(1)", "http://evil.invalid", "https://user:secret@vendor.invalid", "https://[bad"} {
		if SafeURL(u) != "" {
			t.Errorf("%s accepted", u)
		}
	}
}

func TestTransportCannotBeArbitraryProxyOrImport(t *testing.T) {
	b := NewNativeBridge(func() []string { return []string{"openwises-gateway"} })
	for _, mp := range [][2]string{{"POST", "/api/signin/import"}, {"GET", "https://evil.invalid"},
		{"POST", "/api/providers"}, {"POST", "/api/settings"}, {"POST", "/api/signin/short/callback"},
		{"GET", "/api/signin/../providers"}} {
		if _, err := b.Request(mp[0], mp[1], nil); !isAuth(err) {
			t.Errorf("%v: %v", mp, err)
		}
	}
}

func TestUnexpectedNativeCodeObjectIsNotRendered(t *testing.T) {
	a, _ := newFlows()
	fid := mustPrepare(t, a, "admin:1", "native:claude")
	if _, err := a.Advance("admin:1", fid, nil, nil); err != nil {
		t.Fatal(err)
	}
	last := a.flows[fid].last
	last.Set("code", Obj("access_token", "SECRET"))
	last.Set("instructions", Obj("password", "SECRET"))
	v, err := a.View("admin:1", fid)
	if err != nil || v.Code != "" || v.Instructions != "" || strings.Contains(Dumps(v.Object()), "SECRET") {
		t.Fatalf("%v %+v", err, v)
	}
}

func TestZcodeKeepsBothNativeSites(t *testing.T) {
	for _, site := range []string{"zai", "bigmodel"} {
		a, b := newFlows()
		fid := mustPrepare(t, a, "admin:1", "native:zcode:"+site)
		if _, err := a.Advance("admin:1", fid, nil, nil); err != nil {
			t.Fatal(err)
		}
		for _, c := range b.calls {
			if c.path == "/api/signin" && c.payload != `{"Agent": "zcode", "Site": "`+site+`"}` {
				t.Errorf("%s: %s", site, c.payload)
			}
		}
	}
}

func TestCopilotEnterprisePromptForwardsOnlyValidatedHost(t *testing.T) {
	a, b := newFlows()
	fid := mustPrepare(t, a, "admin:1", "native:copilot-enterprise")
	v, err := a.Advance("admin:1", fid, nil, nil)
	if err != nil || v.State != "prompt" {
		t.Fatalf("%v %+v", err, v)
	}
	for _, c := range b.calls {
		if c.path == "/api/signin" {
			t.Fatal("signin before host")
		}
	}
	for _, bad := range []string{"evil.example", "https://name.ghe.com", "name.ghe.com/path", "localhost"} {
		if _, err := a.Advance("admin:1", fid, &bad, nil); !isAuth(err) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	good := "Test.ghe.com"
	if _, err := a.Advance("admin:1", fid, &good, nil); err != nil {
		t.Fatal(err)
	}
	last := b.calls[len(b.calls)-1]
	if last.path != "/api/signin" || last.payload != `{"Agent": "copilot", "Site": "test.ghe.com"}` {
		t.Errorf("%+v", last)
	}
}

// ---------------------------------------------------------------- process

func TestStartRequiresDirectNativeCLI(t *testing.T) {
	for _, cmd := range [][]string{{"docker", "exec", "openwises-gateway"}, {"/usr/bin/sudo"}, {}, {"openwises-gateway", "x"}} {
		b := NewNativeBridge(func() []string { return cmd })
		if err := b.Start(); !isAuth(err) || err.Error() != "认证需要与网关同一用户环境的原生 CLI。" {
			t.Errorf("%v: %v", cmd, err)
		}
	}
}

func TestStartFailureClosesAndNeverRetriesSignIn(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "openwises-gateway")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexit 3\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	b := NewNativeBridge(func() []string { return []string{exe} })
	if err := b.Start(); !isAuth(err) || err.Error() != "原生认证服务启动失败；未开始账号授权。" {
		t.Fatal(err)
	}
	if b.port != 0 || b.proc != nil {
		t.Error("state not reset")
	}
	missing := NewNativeBridge(func() []string { return []string{filepath.Join(dir, "none", LegacyNativeCLIName)} })
	if err := missing.Start(); !isAuth(err) {
		t.Fatal(err)
	}
}

// A fake native CLI: checks argv/env, signs in with the ephemeral key and
// serves /api/providers only to the issued cookie.
const fakeNative = `#!/usr/bin/env python3
import os, sys, json, http.server
assert sys.argv[1:2] == ["web"] and sys.argv[4:] == ["--no-open"], sys.argv
host, port = sys.argv[3].split(":")
assert host == "127.0.0.1"
key = os.environ["OPENWISES_GATEWAY_WEB_KEY"]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path == "/_openwises-gateway/sign-in" and body == "key=" + key + "&back=%2F" and self.headers["Origin"] == "http://127.0.0.1:" + port:
            self.send_response(302); self.send_header("Set-Cookie", "openwises_gateway_web=ok; Path=/; HttpOnly"); self.send_header("Content-Length", "0"); self.end_headers()
        else:
            self.send_response(403); self.send_header("Content-Length", "0"); self.end_headers()
    def do_GET(self):
        if self.headers.get("Cookie") != "openwises_gateway_web=ok":
            self.send_response(401); self.send_header("Content-Length", "0"); self.end_headers(); return
        data = json.dumps({"onPlugins": [], "plugins": []}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
http.server.HTTPServer((host, int(port)), H).serve_forever()
`

func TestStartSignsInWithEphemeralKeyAndServesCatalog(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable for the fake native CLI")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, LegacyNativeCLIName)
	if err := os.WriteFile(exe, []byte(fakeNative), 0o700); err != nil {
		t.Fatal(err)
	}
	b := NewNativeBridge(func() []string { return []string{exe} })
	defer b.Close()
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	if b.cookie != "openwises_gateway_web=ok" {
		t.Fatalf("cookie %q", b.cookie)
	}
	if err := b.Start(); err != nil { // running: no second process
		t.Fatal(err)
	}
	ms, err := NewAuthFlows(b).Methods()
	if err != nil || len(ms) != len(Builtins)+2 {
		t.Fatalf("%v %d", err, len(ms))
	}
	p := b.proc
	b.Close()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Fatal("process not stopped")
	}
	if _, err := b.Request("GET", "/api/providers", nil); !isAuth(err) || err.Error() != "原生认证服务未启动，请先加载认证方式。" {
		t.Fatal(err)
	}
}
