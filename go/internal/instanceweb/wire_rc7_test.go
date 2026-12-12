package instanceweb

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRC7DefaultsOff(t *testing.T) {
	a := lockTestApp(t)
	if a.ideOwnPasswordJob() != nil || a.adminIDEService() != nil {
		t.Fatal("RC7 seams must be unset by default")
	}
}

// ---- portal own IDE password job ----

type ownPWCall struct {
	first, second OwnPasswordRequest
	err1, err2    error
	uid           int64
	name, pw      string
}

func rc7OwnPassword(t *testing.T, mutate func(a *App)) (*App, *httptest.ResponseRecorder, *ownPWCall) {
	g := loadGoldenFile(t, "golden_ide.json")
	sc := rc4Scenario(t, g, "pw_ok_zh")
	f := &ideFake{s: ideScripts(t)[sc.Name]}
	got := &ownPWCall{}
	a, rec := rc4Do(t, g, sc, func(a *App) {
		t.Cleanup(func() { IdeForget(a); UsrForget(a); IdeSetOwnPasswordJob(a, nil) })
		IdeSetHost(a, f)
		UsrSetHostOps(a, f)
		IdeSetOwnPasswordJob(a, func(ctx context.Context, uid int64, username, pw string, auth OwnPasswordAuthorizer) error {
			got.uid, got.name, got.pw = uid, username, pw
			got.first, got.err1 = auth(ctx, uid, username)
			if mutate != nil {
				mutate(a)
			}
			got.second, got.err2 = auth(ctx, uid, username)
			if got.err1 != nil || got.err2 != nil {
				return IdeErr("请先重新验证当前账号身份")
			}
			return nil
		})
	})
	if rec.Code != 303 {
		t.Fatalf("status %d", rec.Code)
	}
	if len(f.calls) != 0 {
		t.Fatalf("in-process IDE writer used with the job wired: %v", f.calls)
	}
	return a, rec, got
}

func TestRC7OwnPasswordJobValid(t *testing.T) {
	g := loadGoldenFile(t, "golden_ide.json")
	a, rec, got := rc7OwnPassword(t, nil)
	if got.err1 != nil || got.err2 != nil {
		t.Fatalf("refused: %v %v", got.err1, got.err2)
	}
	d := got.first
	if got.uid != 10 || got.name != "hank" || got.pw != "Abcdefg1" || d.UserID != 10 || d.CSRF != "hankcsrf" ||
		d.AccountPassword != "correct horse 1" || d.NewPassword != "Abcdefg1" || d.NewConfirm != "Abcdefg1" ||
		d.Cookie == "" || len(d.PasswordRevision) != 12 || got.second != got.first {
		t.Fatalf("request data %+v / %+v", got, d)
	}
	if f, e := rc4Flash(t, a, g, rec); e != "" || !strings.Contains(f, "IDE 密码已设置") {
		t.Fatalf("flash %q error %q", f, e)
	}
}

// Each change between two callbacks is refused at callback time.
func TestRC7OwnPasswordJobRefusedAtCallback(t *testing.T) {
	g := loadGoldenFile(t, "golden_ide.json")
	for name, mut := range map[string]func(a *App){
		"user suspended":   func(a *App) { a.Store.DB.Exec("UPDATE users SET status='suspended' WHERE id=10") },
		"user expired":     func(a *App) { a.Store.DB.Exec("UPDATE users SET status='expired' WHERE id=10") },
		"user deleted":     func(a *App) { a.Store.DB.Exec("UPDATE users SET status='deleted' WHERE id=10") },
		"user row removed": func(a *App) { a.Store.DB.Exec("DELETE FROM users WHERE id=10") },
		"password changed": func(a *App) {
			h, _ := HashPassword("another pass 2")
			a.Store.DB.Exec("UPDATE users SET password_hash=? WHERE id=10", h)
		},
		"user renamed": func(a *App) { a.Store.DB.Exec("UPDATE users SET username='hank2' WHERE id=10") },
		"session expired": func(a *App) {
			now := a.Now()
			a.Now = func() time.Time { return now.Add(time.Duration(rememberAge+10) * time.Second) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, rec, got := rc7OwnPassword(t, mut)
			if got.err1 != nil {
				t.Fatalf("first callback refused: %v", got.err1)
			}
			if got.err2 == nil {
				t.Fatalf("second callback authorized: %+v", got.second)
			}
			if _, e := rc4Flash(t, a, g, rec); !strings.Contains(e, "请先重新验证当前账号身份") {
				t.Fatalf("error %q", e)
			}
		})
	}
}

// The authorizer itself refuses a CSRF or account password that does not
// match the current session/user, and a wrong target.
func TestRC7OwnPasswordAuthorizerDirect(t *testing.T) {
	g := loadGoldenFile(t, "golden_ide.json")
	sc := rc4Scenario(t, g, "pw_ok_zh")
	a, _ := rc4Do(t, g, sc, func(*App) {})
	req := httptest.NewRequest("POST", "https://node.example.invalid/portal/ide/password", nil)
	for k, v := range sc.Headers {
		req.Header.Set(k, v)
	}
	ok := usrForm{"csrf": {"hankcsrf"}, "account_password": {"correct horse 1"}, "new": {"Abcdefg1"}, "new_confirm": {"Abcdefg1"}}
	if _, err := a.ownPasswordAuthorizer(req, ok)(context.Background(), 10, "hank"); err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
	for name, c := range map[string]struct {
		form usrForm
		id   int64
		user string
	}{
		"csrf mismatch":    {usrForm{"csrf": {"other"}, "account_password": {"correct horse 1"}}, 10, "hank"},
		"empty csrf":       {usrForm{"account_password": {"correct horse 1"}}, 10, "hank"},
		"account password": {usrForm{"csrf": {"hankcsrf"}, "account_password": {"nope"}}, 10, "hank"},
		"wrong id":         {ok, 11, "hank"},
		"wrong name":       {ok, 10, "ivy"},
	} {
		if _, err := a.ownPasswordAuthorizer(req, c.form)(context.Background(), c.id, c.user); err == nil {
			t.Errorf("%s: authorized", name)
		}
	}
	anon := httptest.NewRequest("POST", "https://node.example.invalid/portal/ide/password", nil)
	if _, err := a.ownPasswordAuthorizer(anon, ok)(context.Background(), 10, "hank"); err == nil {
		t.Error("no session: authorized")
	}
}

// ---- admin IDE start/stop job ----

func rc7ServiceRun(t *testing.T, scenario string, mutate func(a *App)) (*App, *httptest.ResponseRecorder, []string) {
	g := loadGoldenFile(t, "golden_usr.json")
	sc := rc4Scenario(t, g, scenario)
	var log []string
	f := &usrFake{counts: map[string]int{}}
	a, rec := rc4Do(t, g, sc, func(a *App) {
		t.Cleanup(func() { UsrSetAdminIDEService(a, nil); UsrForget(a) })
		UsrSetHostOps(a, f)
		UsrSetAdminIDEService(a, func(ctx context.Context, uid int64, username, actor, action string, auth ServiceJobAuthorizer) error {
			d, err := auth(ctx, uid, username, actor, action)
			log = append(log, action+":"+username+":"+actor+":"+boolStr(err == nil)+":"+d.Action+":"+d.CSRF)
			if _, err := auth(ctx, uid, username, actor, map[string]string{"start": "stop", "stop": "start"}[action]); err == nil {
				log = append(log, "other action authorized")
			}
			if mutate != nil {
				mutate(a)
			}
			if _, err := auth(ctx, uid, username, actor, action); err != nil {
				log = append(log, "refused")
				return IdeErr("请重新登录管理员账号。")
			}
			return nil
		})
	})
	for _, c := range f.calls {
		// The job writes the Claude configuration itself; the in-process
		// configure_gateway (unwired under the user unit) must not run first.
		if c["call"] == "ide.start_ide" || c["call"] == "ide.stop_ide" || c["call"] == "ide.configure_gateway" {
			t.Fatalf("host %s used with the job wired", c["call"])
		}
	}
	return a, rec, log
}

func boolStr(b bool) string {
	if b {
		return "ok"
	}
	return "refused"
}

func TestRC7ServiceJobStartStop(t *testing.T) {
	g := loadGoldenFile(t, "golden_usr.json")
	for _, c := range []struct{ scenario, action, flash string }{
		{"ide_stop_erin", "stop", "IDE stopped."}, {"ide_start_erin", "start", "IDE 已启动。"}} {
		a, rec, log := rc7ServiceRun(t, c.scenario, nil)
		if len(log) != 1 || log[0] != c.action+":erin:admin:ok:"+c.action+":admcsrf" {
			t.Fatalf("%s: %v", c.scenario, log)
		}
		if f, e := rc4Flash(t, a, g, rec); e != "" || !strings.Contains(f, c.flash) {
			t.Fatalf("%s: flash %q error %q", c.scenario, f, e)
		}
	}
}

func TestRC7ServiceJobRefusedAtCallback(t *testing.T) {
	g := loadGoldenFile(t, "golden_usr.json")
	for name, mut := range map[string]func(a *App){
		"admin disabled": func(a *App) { a.Store.DB.Exec("UPDATE admins SET status='disabled'") },
		"admin deleted":  func(a *App) { a.Store.DB.Exec("DELETE FROM admins") },
		"admin renamed":  func(a *App) { a.Store.DB.Exec("UPDATE admins SET username='other'") },
		"session idle": func(a *App) {
			now := a.Now()
			a.Now = func() time.Time { return now.Add(time.Duration(adminIdleSecs+5) * time.Second) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, rec, log := rc7ServiceRun(t, "ide_stop_erin", mut)
			if len(log) != 2 || !strings.HasSuffix(log[0], ":ok:stop:admcsrf") || log[1] != "refused" {
				t.Fatalf("log %v", log)
			}
			if _, e := rc4Flash(t, a, g, rec); !strings.Contains(e, "Please sign in to the administrator account again.") {
				t.Fatalf("error %q", e)
			}
		})
	}
	// CSRF mismatch and a non-admin session, directly.
	a := lockTestApp(t)
	gb := loadGolden(t)
	q := rc4AdminReq(t, a, gb, nil)
	if _, err := a.adminServiceAuthorizer(q.r, "other", 1, "alice", "stop")(context.Background(), 1, "alice", "admin", "stop"); err == nil {
		t.Fatal("csrf mismatch authorized")
	}
	u := rc4AdminReq(t, a, gb, func(s *OMap) { s.Set("role", "user") })
	if _, err := a.adminServiceAuthorizer(u.r, "c", 1, "alice", "stop")(context.Background(), 1, "alice", "admin", "stop"); err == nil {
		t.Fatal("non-admin authorized")
	}
	if _, err := a.adminServiceAuthorizer(q.r, "c", 1, "alice", "stop")(context.Background(), 1, "alice", "admin", "stop"); err != nil {
		t.Fatalf("valid refused: %v", err)
	}
}
