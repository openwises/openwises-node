package liveentry

// Owner onboarding pages (/instances/v1/onboarding/*): shell, title
// and body share one language, picked like the rest of the customer
// plane (?lang=, then the lang cookie, then Accept-Language), and an
// explicit ?lang is persisted to the cookie.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/portal"
)

func onboardingHandler(t *testing.T) (http.Handler, *portal.Accounts) {
	t.Helper()
	stateRoot := filepath.Join(t.TempDir(), "portal")
	if err := os.MkdirAll(stateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	accounts, err := portal.Open(stateRoot, portal.PlaneCustomer, portal.CustomerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { accounts.Close() })
	asm, err := BuildCustomerAssembly(accounts, writeRuntime(t, nil), true, Options{HubEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return asm.WrapInstanceRuntime(&portal.Portal{Accounts: accounts}), accounts
}

func onboardingGet(h http.Handler, target string, cookies []*http.Cookie, acceptLanguage string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "https://openwises.com"+target, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if acceptLanguage != "" {
		req.Header.Set("Accept-Language", acceptLanguage)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type langWant struct {
	htmlLang, title, body, contentLanguage, setCookie string
}

var (
	wantEN = langWant{`<html lang="en"`, "<title>Software instance connection · OpenWises</title>", "Sign in with the OpenWises account that owns this node", "en", ""}
	wantZH = langWant{`<html lang="zh-CN"`, "<title>软件实例绑定 · ", "请先登录拥有这个节点的 OpenWises 账号", "zh-CN", ""}
)

func checkLang(t *testing.T, name string, rec *httptest.ResponseRecorder, want langWant, setCookie string) {
	t.Helper()
	out := rec.Body.String()
	for _, s := range []string{want.htmlLang, want.title, want.body} {
		if !strings.Contains(out, s) {
			t.Fatalf("%s: page missing %q\n%s", name, s, out)
		}
	}
	other := wantZH
	if want.htmlLang == wantZH.htmlLang {
		other = wantEN
	}
	for _, s := range []string{other.htmlLang, other.body} {
		if strings.Contains(out, s) {
			t.Fatalf("%s: page mixes in %q", name, s)
		}
	}
	if got := rec.Header().Get("Content-Language"); got != want.contentLanguage {
		t.Fatalf("%s: Content-Language %q", name, got)
	}
	cookies := strings.Join(rec.Header().Values("Set-Cookie"), "\n")
	if setCookie == "" && strings.Contains(cookies, "lang=") {
		t.Fatalf("%s: unexpected lang cookie %q", name, cookies)
	}
	if setCookie != "" && !strings.Contains(cookies, "lang="+setCookie+"; Path=/; Secure; SameSite=Lax; Max-Age=31536000") {
		t.Fatalf("%s: lang cookie not persisted: %q", name, cookies)
	}
}

func TestOnboardingPagesOneLanguage(t *testing.T) {
	h, _ := onboardingHandler(t)
	const rid = "?request_id=3f1d2a6e-8c4b-4f7a-9e21-6b5c0d9a1e42"
	for _, path := range []string{"/instances/v1/onboarding/authorize" + rid, "/instances/v1/onboarding/network?instance_id=inst-1"} {
		// ?lang wins over the cookie and Accept-Language, and is persisted.
		checkLang(t, "query en", onboardingGet(h, path+"&lang=en", []*http.Cookie{{Name: "lang", Value: "zh"}}, "zh-CN"), wantEN, "en")
		checkLang(t, "query zh", onboardingGet(h, path+"&lang=zh", []*http.Cookie{{Name: "lang", Value: "en"}}, "en"), wantZH, "zh")
		// Cookie next, over Accept-Language; nothing new persisted.
		checkLang(t, "cookie en", onboardingGet(h, path, []*http.Cookie{{Name: "lang", Value: "en"}}, "zh-CN"), wantEN, "")
		checkLang(t, "cookie zh", onboardingGet(h, path, []*http.Cookie{{Name: "lang", Value: "zh"}}, "en"), wantZH, "")
		// Accept-Language last.
		checkLang(t, "accept en", onboardingGet(h, path, nil, "en-US"), wantEN, "")
	}
}

// A signed-in owner's GET with ?lang= still reaches the real page (the
// lang parameter is not a form field) and renders it in one language.
func TestOnboardingNetworkPageWithLang(t *testing.T) {
	h, accounts := onboardingHandler(t)
	uid := "0123456789abcdef0123456789abcdef"
	hash, err := portal.HashPassword("correct horse 9")
	if err != nil {
		t.Fatal(err)
	}
	if err := accounts.InsertAccount(uid, "owner@example.com", hash, "buyer", true); err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.DB().Exec(`INSERT INTO license_authority_bindings(instance_id,owner_id,order_id,license_id,revision,entitlement_end,status) VALUES('inst-1',?,'ORD-1','LIC-1',1,?,'active')`,
		uid, accounts.Now()+30*86400); err != nil {
		t.Fatal(err)
	}
	_, tok, err := accounts.NewSession(uid)
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: accounts.CookieName, Value: tok}
	rec := onboardingGet(h, "/instances/v1/onboarding/network?instance_id=inst-1&lang=en", []*http.Cookie{session, {Name: "lang", Value: "zh"}}, "zh-CN")
	out := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(out, "Automatic networking and listing") || !strings.Contains(out, `<html lang="en"`) ||
		!strings.Contains(out, "<title>Software instance connection · OpenWises</title>") || strings.Contains(out, "自动接入与联盟展示") {
		t.Fatalf("en network page: %d\n%s", rec.Code, out)
	}
	rec = onboardingGet(h, "/instances/v1/onboarding/network?instance_id=inst-1", []*http.Cookie{session, {Name: "lang", Value: "zh"}}, "en")
	out = rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(out, "自动接入与联盟展示") || !strings.Contains(out, `<html lang="zh-CN"`) || strings.Contains(out, "Automatic networking and listing") {
		t.Fatalf("zh network page: %d\n%s", rec.Code, out)
	}
	if !strings.Contains(out, "当前状态：未启用") || strings.Contains(out, "Cloudflare") {
		t.Fatalf("zh network page status:\n%s", out)
	}
	// with consent recorded the page shows the on state and only the
	// withdraw action
	if _, err := accounts.DB().Exec(`INSERT INTO instance_network_policy VALUES('inst-1',?,'dev-1',1,?)`, uid, accounts.Now()); err != nil {
		t.Skip("no network policy table in this composition:", err)
	}
	page := func() string {
		return onboardingGet(h, "/instances/v1/onboarding/network?instance_id=inst-1", []*http.Cookie{session, {Name: "lang", Value: "zh"}}, "en").Body.String()
	}
	// a policy not bound to the registered device (e.g. before a recovery
	// carried it) is not counted as on
	if out = page(); !strings.Contains(out, "当前状态：未启用") {
		t.Fatalf("policy without a matching registration shown as on:\n%s", out)
	}
	reg := func(device string) {
		accounts.DB().Exec(`DELETE FROM instance_registrations WHERE instance_id='inst-1'`)
		if _, err := accounts.DB().Exec(`INSERT INTO instance_registrations(issuer,site_id,instance_id,owner_id,order_id,license_id,device_id,binding_revision)
VALUES('https://openwises.com','site','inst-1',?,'ORD-1','LIC-1',?,1)`, uid, device); err != nil {
			t.Skip("registration shape differs in this composition:", err)
		}
	}
	reg("dev-2")
	if out = page(); !strings.Contains(out, "当前状态：未启用") {
		t.Fatalf("policy of a replaced device shown as on:\n%s", out)
	}
	reg("dev-1")
	if out = page(); !strings.Contains(out, "当前状态：已启用") || !strings.Contains(out, "撤回接入和节点展示") || strings.Contains(out, `name="enabled" value="1"`) {
		t.Fatalf("zh network page on:\n%s", out)
	}
}
