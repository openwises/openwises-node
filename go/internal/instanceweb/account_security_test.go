package instanceweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// One account and one password for the whole platform (owner 2026-11-12):
// the node portal links to the OpenWises account for password, recovery
// email and passkeys and never asks a buyer to contact the administrator.

var accountSecurityBanned = []string{
	"联系本站管理员", "联系管理员", "Contact this site administrator", "Contact your administrator",
	"密码恢复邮箱", "Password recovery email", `name="current_password"`, `action="/portal/profile/password"`,
	`action="/portal/recovery/bind"`, `action="/portal/forgot"`, "recovery-contact-admin",
}

func accountSecurityApp(t *testing.T, center bool) *App {
	t.Helper()
	a := portalUsersApp(t)
	a.Settings.BaseURL = "https://node.example.invalid"
	ctx := context.Background()
	// Local mail configured or not must not matter any more.
	a.Store.KVSet(ctx, "smtp_host", "smtp.example.invalid", 1)
	a.Store.KVSet(ctx, "smtp_from", "noreply@example.invalid", 1)
	if center {
		for k, v := range map[string]string{kvNodeSSOSecret: strings.Repeat("ab", 32), kvNodeSSOCenter: "https://center.test", kvNodeSSOInstance: "inst-a"} {
			if err := a.Store.KVSet(ctx, k, v, a.nowUnix()); err != nil {
				t.Fatal(err)
			}
		}
	}
	return a
}

func langGet(a *App, path, lang string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "https://node.example.invalid"+path, nil)
	req.RemoteAddr = "testclient:50000"
	req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
	if c != nil {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}

func checkNoBanned(t *testing.T, where, body string) {
	t.Helper()
	for _, b := range accountSecurityBanned {
		if strings.Contains(body, b) {
			t.Errorf("%s: still shows %q", where, b)
		}
	}
}

func TestProfileAccountSecurityLinksToMainSite(t *testing.T) {
	for _, center := range []bool{true, false} {
		a := accountSecurityApp(t, center)
		want := "https://openwises.com/account/profile"
		if center {
			want = "https://center.test/account/profile"
		}
		for lang, texts := range map[string][]string{
			"zh": {"账号安全", "密码、恢复邮箱和通行密钥在你的 OpenWises 账号里管理", "去账号安全"},
			"en": {"Account security", "Your password, recovery email and passkeys are managed in your OpenWises account.", "Go to account security"},
		} {
			rec := langGet(a, "/portal/profile", lang, userCookie(t, a, 21))
			body := rec.Body.String()
			if rec.Code != 200 {
				t.Fatalf("%s: status %d", lang, rec.Code)
			}
			for _, s := range texts {
				if !strings.Contains(body, s) {
					t.Errorf("center=%v %s: missing %q", center, lang, s)
				}
			}
			if !strings.Contains(body, `id="account-security-link" href="`+want+`"`) {
				t.Errorf("center=%v %s: account security link is not %s", center, lang, want)
			}
			if strings.Contains(body, `href="/portal/passkeys"`) {
				t.Errorf("%s: node passkeys still linked", lang)
			}
			checkNoBanned(t, "profile/"+lang, body)
		}
	}
}

func TestProfileNodePasswordChangeGone(t *testing.T) {
	a := accountSecurityApp(t, true)
	before, _ := a.Store.Row(context.Background(), "SELECT password_hash FROM users WHERE id=21")
	rec := postForm(a, "/portal/profile/password", url.Values{"csrf": {"c"}, "current_password": {"Synthetic-pass-1"},
		"new_password": {"Another-pass-22"}, "confirm_password": {"Another-pass-22"}}, userCookie(t, a, 21))
	if rec.Code != 303 || rec.Header().Get("Location") != "/portal/profile" {
		t.Fatalf("status %d %q", rec.Code, rec.Header().Get("Location"))
	}
	after, _ := a.Store.Row(context.Background(), "SELECT password_hash FROM users WHERE id=21")
	if pyStr(before["password_hash"]) != pyStr(after["password_hash"]) {
		t.Fatal("node password changed from the profile")
	}
}

func TestNodeResetPagesGoToMainSite(t *testing.T) {
	for _, center := range []bool{true, false} {
		a := accountSecurityApp(t, center)
		want := "https://openwises.com/account/forgot"
		if center {
			want = "https://center.test/account/forgot"
		}
		for _, p := range []string{"/portal/forgot", "/help/admin-password"} {
			rec := langGet(a, p, "zh", nil)
			if rec.Code != 303 || rec.Header().Get("Location") != want {
				t.Errorf("center=%v %s: %d %q, want %s", center, p, rec.Code, rec.Header().Get("Location"), want)
			}
		}
		// registration is on the main site too (node_signin.go)
		if rec := langGet(a, "/portal/register", "zh", nil); rec.Code != 303 || rec.Header().Get("Location") != strings.TrimSuffix(want, "/account/forgot")+"/account/register" {
			t.Errorf("register: %d %q", rec.Code, rec.Header().Get("Location"))
		}
	}
}

// No node-side reset, recovery-email, password-change or passkey pages,
// for buyers or the node admin.
func TestNodeVerificationRoutesGone(t *testing.T) {
	a := accountSecurityApp(t, true)
	for _, p := range []string{"/portal/passkeys", "/portal/recovery/reset", "/portal/recovery/verify", "/reset/abcdef",
		"/admin/recovery/settings", "/help/admin-password/reset", "/help/admin-password/verify"} {
		if rec := langGet(a, p, "zh", userCookie(t, a, 21)); rec.Code != 404 {
			t.Errorf("GET %s: %d, want 404", p, rec.Code)
		}
	}
	sent := 0
	a.Mail = &AcctMailer{App: a, SMTP: func(context.Context, AcctSMTPConfig, AcctMail) error { sent++; return nil }}
	for _, p := range []string{"/portal/forgot", "/portal/recovery/bind", "/portal/recovery/reset", "/portal/passkeys/login-options",
		"/portal/passkeys/register-options", "/help/admin-password/request", "/admin/recovery/settings/bind", "/reset/abcdef"} {
		req := httptest.NewRequest("POST", "https://node.example.invalid"+p, strings.NewReader("csrf=c"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://node.example.invalid")
		req.AddCookie(userCookie(t, a, 21))
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != 404 && rec.Code != 405 {
			t.Errorf("POST %s: %d, want 404/405", p, rec.Code)
		}
	}
	if sent != 0 {
		t.Fatalf("node sent %d mails", sent)
	}
	// no passkey sign-in button on the login page
	if body := langGet(a, "/portal/login", "zh", nil).Body.String(); strings.Contains(body, `id="passkey-login"`) {
		t.Error("passkey sign-in still offered")
	}
}
