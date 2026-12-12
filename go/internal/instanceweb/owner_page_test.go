package instanceweb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOwnerLocalPage(t *testing.T) {
	a := publicOffersApp(t)
	var calls []string
	gwaSeatMu.Lock()
	gwaSeatSrc[a] = &gwaSeatSource{run: func(context.Context) (string, error) {
		return `[{"agent":"claude","user":"lucy@example.com","plan":"max_5x"}]`, nil
	}, cli: func(args []string) (string, error) { calls = append(calls, strings.Join(args, " ")); return "", nil }}
	gwaSeatMu.Unlock()
	t.Cleanup(func() { gwaWireSeats(a, nil) })
	gwaSetAuth(a, gwaAuth{start: func() error { return nil }, close: func() {}, flows: &ownerFakeFlows{}})
	key := filepath.Join(t.TempDir(), "owner-api.key")
	good := "0123456789abcdef0123456789abcdef0123456789a"
	if err := os.WriteFile(key, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	api := NewOwnerAPI(a, key, "1.0.16")
	do := func(method, target, host, auth string, form url.Values, cookie *http.Cookie, hdr ...string) *httptest.ResponseRecorder {
		var r *http.Request
		if form != nil {
			r = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			r = httptest.NewRequest(method, target, nil)
		}
		r.Host, r.RemoteAddr = host, "127.0.0.1:4000"
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}
	// no session: the page asks to open it from Desktop again
	if w := do("GET", "/owner/", "127.0.0.1:18768", "", nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "OpenWises Desktop") {
		t.Fatalf("no session: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/owner/v1/session", "127.0.0.1:18768", "", nil, nil); w.Code != 401 {
		t.Fatalf("session without key: %d", w.Code)
	}
	w := do("POST", "/owner/v1/session", "127.0.0.1:18768", good, nil, nil)
	var s struct{ URL string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil || !strings.HasPrefix(s.URL, "http://127.0.0.1:18768/owner/?t=") {
		t.Fatalf("session: %d %s", w.Code, w.Body)
	}
	u, _ := url.Parse(s.URL)
	// another Host (DNS rebinding) is refused
	if w := do("GET", u.RequestURI(), "evil.example:18768", "", nil, nil); w.Code != 403 {
		t.Fatalf("foreign host: %d", w.Code)
	}
	w = do("GET", u.RequestURI(), "127.0.0.1:18768", "", nil, nil)
	if w.Code != 303 {
		t.Fatalf("ticket: %d", w.Code)
	}
	var ck *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == ownerPageCookie {
			ck = c
		}
	}
	if ck == nil || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie: %+v", ck)
	}
	if w := do("GET", u.RequestURI(), "127.0.0.1:18768", "", nil, nil); w.Code == 303 {
		t.Fatal("ticket used twice")
	}
	page := do("GET", "/owner/", "127.0.0.1:18768", "", nil, ck).Body.String()
	if !strings.Contains(page, "lu***@example.com") || strings.Contains(page, good) || !strings.Contains(page, `name="csrf"`) {
		t.Fatalf("page: %s", page)
	}
	i := strings.Index(page, `name="csrf" value="`)
	csrf := page[i+len(`name="csrf" value="`):]
	csrf = csrf[:strings.Index(csrf, `"`)]
	// a POST without the page token is refused
	if w := do("POST", "/owner/start", "127.0.0.1:18768", "", url.Values{"family": {"claude"}}, ck); w.Code != 403 {
		t.Fatalf("csrf: %d", w.Code)
	}
	w = do("POST", "/owner/start", "127.0.0.1:18768", "", url.Values{"family": {"claude"}, "csrf": {csrf}}, ck, "Origin", "http://127.0.0.1:18768")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "https://claude.example/oauth") {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	ref := upstreamRef("claude", "lucy@example.com")
	w = do("POST", "/owner/remove", "127.0.0.1:18768", "", url.Values{"ref": {ref}, "csrf": {csrf}}, ck)
	if w.Code != 200 || len(calls) != 1 || calls[0] != "accounts remove claude lucy@example.com" {
		t.Fatalf("remove: %d %v", w.Code, calls)
	}
	// the API remove (Desktop) as well
	if w := do("DELETE", "/owner/v1/upstream/"+ref, "127.0.0.1:18768", good, nil, nil); w.Code != 200 || len(calls) != 2 {
		t.Fatalf("api remove: %d %v", w.Code, calls)
	}
	if w := do("DELETE", "/owner/v1/upstream/000000000000", "127.0.0.1:18768", good, nil, nil); w.Code != 404 {
		t.Fatalf("unknown ref: %d", w.Code)
	}
	if w := do("GET", "/owner/?lang=de", "127.0.0.1:18768", "", nil, ck); !strings.Contains(w.Body.String(), "Knotenverwaltung") {
		t.Fatal("German page")
	}
}
