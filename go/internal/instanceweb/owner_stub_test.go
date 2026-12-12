package instanceweb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The test-only stub provider runs connect -> account -> remove end to end
// (API and owner page) without the gateway; off without the flag.
func TestOwnerStubProvider(t *testing.T) {
	a := publicOffersApp(t)
	if NewOwnerAPI(a, "", "1.0.17").stub != nil {
		t.Fatal("stub on without the flag")
	}
	t.Setenv(ownerStubEnv, "1")
	gwaSeatMu.Lock()
	gwaSeatSrc[a] = &gwaSeatSource{run: func(context.Context) (string, error) {
		t.Error("the stub must not read the gateway")
		return "[]", nil
	}}
	gwaSeatMu.Unlock()
	t.Cleanup(func() { gwaWireSeats(a, nil) })
	key := filepath.Join(t.TempDir(), "owner-api.key")
	good := "0123456789abcdef0123456789abcdef0123456789a"
	if err := os.WriteFile(key, []byte(good+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	api := NewOwnerAPI(a, key, "1.0.17")
	api.PagePort = "8768"
	call := func(method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr, r.Host = "127.0.0.1:5555", "127.0.0.1:8768"
		if strings.HasPrefix(path, "/owner/v1/") {
			r.Header.Set("Authorization", "Bearer "+good)
		} else if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}
	var st map[string]any
	w := call("POST", "/owner/v1/upstream/auth/start", `{"family":"claude"}`)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &st) != nil {
		t.Fatalf("start %d %s", w.Code, w.Body)
	}
	au, _ := url.Parse(st["authorize_url"].(string))
	if au.Host != "127.0.0.1:8768" || au.Path != "/owner/stub-authorize" {
		t.Fatalf("authorize url %v", au)
	}
	pg := call("GET", au.RequestURI(), "")
	m := regexp.MustCompile(`<code id="stub-code">([A-Z0-9-]+)</code>`).FindStringSubmatch(pg.Body.String())
	if pg.Code != 200 || m == nil {
		t.Fatalf("stub page %d %s", pg.Code, pg.Body)
	}
	if w := call("POST", "/owner/v1/upstream/auth/finish", `{"flow":"`+st["flow"].(string)+`","code":"WRONG"}`); w.Code != 400 {
		t.Fatalf("wrong code %d", w.Code)
	}
	var fin struct{ Account ownerAccount }
	w = call("POST", "/owner/v1/upstream/auth/finish", `{"flow":"`+st["flow"].(string)+`","code":"`+m[1]+`"}`)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &fin) != nil || fin.Account.Family != "claude" || fin.Account.Status != "ok" {
		t.Fatalf("finish %d %s", w.Code, w.Body)
	}
	if w := call("GET", "/owner/v1/upstream", ""); !strings.Contains(w.Body.String(), fin.Account.Ref) {
		t.Fatalf("list %s", w.Body)
	}
	// owner page: remove through the page with its CSRF token
	var s map[string]any
	_ = json.Unmarshal(call("POST", "/owner/v1/session", "").Body.Bytes(), &s)
	su, _ := url.Parse(s["url"].(string))
	tk := call("GET", su.RequestURI(), "")
	var ck *http.Cookie
	for _, c := range tk.Result().Cookies() {
		if c.Name == ownerPageCookie {
			ck = c
		}
	}
	if tk.Code != 303 || ck == nil {
		t.Fatalf("ticket %d", tk.Code)
	}
	page := call("GET", "/owner/", "", ck).Body.String()
	cm := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if cm == nil || !strings.Contains(page, fin.Account.Ref) {
		t.Fatalf("page lacks the account or csrf")
	}
	// connect through the page, as Desktop's browser does
	st2 := call("POST", "/owner/start", url.Values{"csrf": {cm[1]}, "family": {"codex"}}.Encode(), ck).Body.String()
	fm := regexp.MustCompile(`name="flow" value="([^"]+)"`).FindStringSubmatch(st2)
	lm := regexp.MustCompile(`href="(http://127\.0\.0\.1:8768/owner/stub-authorize\?flow=[A-Za-z0-9_]+)"`).FindStringSubmatch(st2)
	if fm == nil || lm == nil {
		t.Fatalf("page start: %s", st2)
	}
	lu, _ := url.Parse(lm[1])
	code2 := regexp.MustCompile(`<code id="stub-code">([A-Z0-9-]+)</code>`).FindStringSubmatch(call("GET", lu.RequestURI(), "").Body.String())
	if code2 == nil {
		t.Fatal("page flow code")
	}
	if fin2 := call("POST", "/owner/finish", url.Values{"csrf": {cm[1]}, "flow": {fm[1]}, "code": {code2[1]}}.Encode(), ck).Body.String(); !strings.Contains(fin2, "Connected.") {
		t.Fatalf("page finish: %s", fin2)
	}
	call("POST", "/owner/remove", url.Values{"csrf": {cm[1]}, "ref": {fin.Account.Ref}}.Encode(), ck)
	if w := call("GET", "/owner/v1/upstream", ""); strings.Contains(w.Body.String(), fin.Account.Ref) {
		t.Fatalf("not removed: %s", w.Body)
	}
	if w := call("DELETE", "/owner/v1/upstream/"+fin.Account.Ref, ""); w.Code != 404 {
		t.Fatalf("second remove %d", w.Code)
	}
}
