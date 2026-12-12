package instanceweb

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/legacybrand"
)

// RC4: every feature off by default (the golden replays then hold RC3
// byte-for-byte); each one on, with fakes.

func rc4Scenario(t *testing.T, g *golden, name string) *goldenScenario {
	t.Helper()
	for i := range g.Scenarios {
		if g.Scenarios[i].Name == name {
			return &g.Scenarios[i]
		}
	}
	t.Fatalf("no scenario %s", name)
	return nil
}

// rc4Do replays one form scenario's request (no response comparison).
func rc4Do(t *testing.T, g *golden, sc *goldenScenario, setup func(a *App)) (*App, *httptest.ResponseRecorder) {
	t.Helper()
	a, _ := goldenApp(t, g, sc.World)
	if sc.ReqSQL != "" {
		if _, err := a.Store.DB.Exec(sc.ReqSQL); err != nil {
			t.Fatal(err)
		}
	}
	setup(a)
	f := url.Values{}
	for k, v := range sc.Form {
		f.Set(k, v)
	}
	req := httptest.NewRequest(sc.Method, "https://node.example.invalid"+sc.Path, strings.NewReader(f.Encode()))
	req.RemoteAddr = "testclient:50000"
	for k, v := range sc.Headers {
		if !strings.EqualFold(k, "content-type") {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return a, rec
}

func rc4Flash(t *testing.T, a *App, g *golden, rec *httptest.ResponseRecorder) (flash, errMsg string) {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			v, err := a.Signer.Loads(c.Value, -1, g.T0)
			if err != nil {
				t.Fatal(err)
			}
			return v.(*OMap).Str("flash"), v.(*OMap).Str("error")
		}
	}
	return "", ""
}

func TestRC4DefaultsOff(t *testing.T) {
	a := lockTestApp(t)
	if a.ideCodexModels() != nil || a.adminIDEReset() != nil {
		t.Fatal("RC4 seams must be unset by default")
	}
}

func ideScripts(t *testing.T) map[string]ideScript {
	raw, err := legacybrand.ReadFixture(filepath.Join("testdata", "golden_ide.json"))
	if err != nil {
		t.Fatal(err)
	}
	var extra struct {
		Scenarios []struct {
			Name string    `json:"name"`
			Ide  ideScript `json:"ide"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &extra); err != nil {
		t.Fatal(err)
	}
	out := map[string]ideScript{}
	for _, s := range extra.Scenarios {
		out[s.Name] = s.Ide
	}
	return out
}

func rc4CodexRun(t *testing.T, models IdeCodexModels) []map[string]any {
	g := loadGoldenFile(t, "golden_ide.json")
	sc := rc4Scenario(t, g, "codex_configured_en")
	f := &ideFake{s: ideScripts(t)[sc.Name]}
	_, rec := rc4Do(t, g, sc, func(a *App) {
		t.Cleanup(func() { IdeForget(a); UsrForget(a); IdeSetCodexModels(a, nil) })
		IdeSetHost(a, f)
		IdeSetCodexRuntime(a, f)
		UsrSetHostOps(a, f)
		a.Gateway = f
		IdeSetGatewayBaseURL(a, func(u string) (string, error) {
			if u == "https://gw.example.invalid" {
				return u + "/v1", nil
			}
			return "", errors.New("Invalid server gateway URL")
		})
		IdeSetCodexModels(a, models)
	})
	if rec.Code != 303 {
		t.Fatalf("status %d", rec.Code)
	}
	return f.calls
}

func callOf(calls []map[string]any, name string) []any {
	for _, c := range calls {
		if c["call"] == name {
			return c["args"].([]any)
		}
	}
	return nil
}

// Model authority on: the server-selected scope reaches the runtime.
func TestRC4CodexModelAuthorityFeedsPrepare(t *testing.T) {
	n := 0
	calls := rc4CodexRun(t, func(_ context.Context, uid int64) (string, []string, bool, error) {
		n++
		if uid != 10 {
			t.Errorf("uid %d", uid)
		}
		return "gpt-auth", []string{"gpt-auth", "gpt-alt"}, false, nil
	})
	args := callOf(calls, "codex_runtime.prepare_gateway")
	if args == nil {
		t.Fatalf("no prepare_gateway: %v", calls)
	}
	got, _ := json.Marshal([]any{args[2], args[3], args[7]})
	if string(got) != `["gpt-auth",["gpt-auth","gpt-alt"],false]` {
		t.Fatalf("prepare args %s", got)
	}
	if n < 2 {
		t.Fatalf("authority consulted %d times, want status + prepare", n)
	}
	if p := callOf(calls, "ide_codex.publish_snapshot"); p == nil || p[2] != "configured" {
		t.Fatalf("snapshot %v", p)
	}
}

// Model authority refusing: fail closed, the runtime is never called.
func TestRC4CodexModelAuthorityRefusalFailsClosed(t *testing.T) {
	calls := rc4CodexRun(t, func(context.Context, int64) (string, []string, bool, error) {
		return "", nil, false, errors.New("observation not strict")
	})
	if callOf(calls, "codex_runtime.prepare_gateway") != nil {
		t.Fatalf("runtime called despite refusal: %v", calls)
	}
	if p := callOf(calls, "ide_codex.publish_snapshot"); p == nil || p[2] != "connection_failed" {
		t.Fatalf("snapshot %v", p)
	}
}

// Model changing between status and prepare: fail closed.
func TestRC4CodexModelAuthorityChangeFailsClosed(t *testing.T) {
	n := 0
	calls := rc4CodexRun(t, func(context.Context, int64) (string, []string, bool, error) {
		n++
		if n == 1 {
			return "gpt-a", []string{"gpt-a"}, true, nil
		}
		return "gpt-b", []string{"gpt-b"}, true, nil
	})
	if callOf(calls, "codex_runtime.prepare_gateway") != nil {
		t.Fatalf("runtime called with a changed model: %v", calls)
	}
}

// ---- admin IDE reset: request-bound authorizer ----

func rc4AdminReq(t *testing.T, a *App, g *golden, mut func(s *OMap)) *httptestReq {
	sess := NewOMap()
	sess.Set("role", "admin")
	sess.Set("admin_id", int64(1))
	sess.Set("admin_user", "admin")
	sess.Set("admin_rev", int64(0))
	sess.Set("seen", g.T0)
	sess.Set("csrf", "c")
	if mut != nil {
		mut(sess)
	}
	cookie, err := a.Signer.Dumps(sess, g.T0)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "https://node.example.invalid/admin/users/1/ide_reset", nil)
	req.Header.Set("Cookie", "apl_session="+cookie+"; lang=zh")
	return &httptestReq{req, cookie}
}

type httptestReq struct {
	r      *http.Request
	cookie string
}

func TestRC4ResetAuthorizerValid(t *testing.T) {
	a := lockTestApp(t)
	g := loadGolden(t)
	q := rc4AdminReq(t, a, g, nil)
	auth := a.adminResetAuthorizer(q.r, "c", 1, "alice")
	for i := 0; i < 2; i++ {
		s, err := auth(context.Background(), 1, "alice", "admin")
		if err != nil {
			t.Fatal(err)
		}
		if s.AdminID != 1 || s.AdminRevision != 0 || s.CSRF != "c" || s.Cookie != q.cookie {
			t.Fatalf("session data %+v", s)
		}
	}
}

func TestRC4ResetAuthorizerRefusals(t *testing.T) {
	g := loadGolden(t)
	ctx := context.Background()
	cases := []struct {
		name   string
		mut    func(*OMap)
		csrf   string
		target int64
		uname  string
		actor  string
		after  func(t *testing.T, a *App) // applied after a first successful call
	}{
		{name: "stale session (idle timeout passes between calls)", after: func(t *testing.T, a *App) {
			a.Now = func() time.Time { return time.Unix(g.T0+adminIdleSecs+1, 0) }
		}},
		{name: "expired cookie", after: func(t *testing.T, a *App) {
			a.Now = func() time.Time { return time.Unix(g.T0+rememberAge+adminIdleSecs+10, 0) }
		}},
		{name: "csrf mismatch", csrf: "other"},
		{name: "empty csrf", csrf: "-"},
		{name: "non-admin session", mut: func(s *OMap) { s.Set("role", "user"); s.Set("uid", int64(1)) }},
		{name: "no admin id", mut: func(s *OMap) { s.Set("admin_id", int64(0)) }},
		{name: "must change password", mut: func(s *OMap) { s.Set("must_change", true) }},
		{name: "admin deleted between calls", after: func(t *testing.T, a *App) {
			if _, err := a.Store.DB.Exec("DELETE FROM admins WHERE id=1"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "admin disabled between calls", after: func(t *testing.T, a *App) {
			if _, err := a.Store.DB.Exec("UPDATE admins SET status='disabled' WHERE id=1"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "admin renamed between calls", after: func(t *testing.T, a *App) {
			if _, err := a.Store.DB.Exec("UPDATE admins SET username='admin2' WHERE id=1"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "wrong target id", target: 2},
		{name: "wrong target name", uname: "bob"},
		{name: "wrong actor", actor: "someone"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := lockTestApp(t)
			q := rc4AdminReq(t, a, g, tc.mut)
			csrf := "c"
			if tc.csrf == "-" {
				csrf = ""
			} else if tc.csrf != "" {
				csrf = tc.csrf
			}
			auth := a.adminResetAuthorizer(q.r, csrf, 1, "alice")
			target, uname, actor := int64(1), "alice", "admin"
			if tc.target != 0 {
				target = tc.target
			}
			if tc.uname != "" {
				uname = tc.uname
			}
			if tc.actor != "" {
				actor = tc.actor
			}
			if tc.after != nil {
				if _, err := auth(ctx, target, uname, actor); err != nil {
					t.Fatalf("first call refused: %v", err)
				}
				tc.after(t, a)
			}
			if s, err := auth(ctx, target, uname, actor); err == nil {
				t.Fatalf("authorized: %+v", s)
			}
		})
	}
	t.Run("cancelled context", func(t *testing.T) {
		a := lockTestApp(t)
		q := rc4AdminReq(t, a, g, nil)
		c, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := a.adminResetAuthorizer(q.r, "c", 1, "alice")(c, 1, "alice", "admin"); err == nil {
			t.Fatal("authorized with a cancelled context")
		}
	})
}

// Route: the reset seam replaces Host.AdminResetIDE and receives the
// request-bound authorizer; a refusal at callback time is the route error.
func TestRC4AdminIDEResetRoute(t *testing.T) {
	g := loadGoldenFile(t, "golden_usr.json")
	sc := rc4Scenario(t, g, "ide_reset_erin")
	type call struct {
		uid         int64
		name, actor string
		ok1, ok2    bool
	}
	var got []call
	a, rec := rc4Do(t, g, sc, func(a *App) {
		t.Cleanup(func() { UsrSetAdminIDEReset(a, nil); UsrForget(a) })
		UsrSetAdminIDEReset(a, func(ctx context.Context, uid int64, username, actor string, auth AdminResetAuthorizer) error {
			_, err1 := auth(ctx, uid, username, actor)
			// the admin is deleted while the job runs: the next callback
			// must re-validate and refuse
			a.Store.DB.Exec("UPDATE admins SET status='disabled'")
			_, err2 := auth(ctx, uid, username, actor)
			got = append(got, call{uid, username, actor, err1 == nil, err2 == nil})
			if err2 != nil {
				return IdeErr("请重新登录管理员账号。")
			}
			return nil
		})
	})
	if rec.Code != 303 || rec.Header().Get("Location") != "/admin/users/5" {
		t.Fatalf("status %d location %q", rec.Code, rec.Header().Get("Location"))
	}
	if len(got) != 1 || got[0] != (call{5, "erin", "admin", true, false}) {
		t.Fatalf("reset calls %+v", got)
	}
	_, e := rc4Flash(t, a, g, rec)
	if !strings.Contains(e, "请重新登录管理员账号。") {
		t.Fatalf("error %q", e)
	}
}

// Route with a valid session: Python's success text.
func TestRC4AdminIDEResetRouteOK(t *testing.T) {
	g := loadGoldenFile(t, "golden_usr.json")
	sc := rc4Scenario(t, g, "ide_reset_erin")
	a, rec := rc4Do(t, g, sc, func(a *App) {
		t.Cleanup(func() { UsrSetAdminIDEReset(a, nil); UsrForget(a) })
		UsrSetAdminIDEReset(a, func(ctx context.Context, uid int64, username, actor string, auth AdminResetAuthorizer) error {
			_, err := auth(ctx, uid, username, actor)
			return err
		})
	})
	f, e := rc4Flash(t, a, g, rec)
	if e != "" || !strings.Contains(f, "旧 IDE 密码已失效") {
		t.Fatalf("flash %q error %q", f, e)
	}
}
