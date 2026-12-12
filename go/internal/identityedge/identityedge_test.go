package identityedge

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Golden cases mirror the Python boundary sources at main a23e646
// (identity_live_entry.py, tenant_cookie_boundary.py,
// migration_origin_boundary.py): status, body and key headers are
// asserted exactly.

func TestAdminBoundaryAllowList(t *testing.T) {
	cases := []struct {
		path    string
		allowed bool
	}{
		{"/color-mode.js", true},   // admin self-route, 91bcfe1/4d92e27
		{"/site-tokens.css", true}, // shared assets the admin shell links (visual check 2026-11-20)
		{"/site-chrome.js", true},
		{"/site-chrome.css", false},
		{"/account/login", true},
		{"/account/security", true},
		{"/admin", true},
		{"/admin/business", true},
		{"/admin/business/bindings", true}, // approve / clear / revoke (owner 2026-11-11)
		{"/admin/business/x", false},
		{"/admin/directory", true},
		{"/admin/affiliates", true},
		{"/admin/payouts", true},
		{"/admin/payouts/mark-paid", true},
		{"/admin/payouts/queue", true},
		{"/admin/payouts/seats", true},
		{"/admin/payouts/export.csv", true},
		{"/admin/payouts/x", false},
		{"/admin/messages/send", true},
		{"/admin/node-alerts", true},
		{"/admin/free-review", true},
		{"/admin/free-review/decide", true},
		{"/admin/api-access", true},
		{"/admin/api-access/set", true},
		{"/admin/node-alerts/", false},
		{"/admin/node-alerts/extra", false},
		{"/admin/node-alerts-extra", false},
		{"/admin/free-review/", false},
		{"/admin/free-review/decide/extra", false},
		{"/admin/api-access/", false},
		{"/admin/api-access/set/extra", false},
		{"/api/passkey/register/begin", true},
		{"/api/passkey/login/complete", true},
		{"/account/oauth/google", true},
		{"/account/oauth/github/callback", true},
		{"/account.js", true},
		{"/admin/", false},
		{"/admin/unknown", false},
		{"/admin/settings", false},
		{"/network/", false},
		{"/", false},
		{"/account/billing", false},
		{"/api/passkey/login", false},
		{"/admin/", false},
		{"/oauth/forum/other", false},
	}
	for _, tc := range cases {
		called := false
		h := AdminBoundary(func(w http.ResponseWriter, r *http.Request) error {
			called = true
			w.WriteHeader(http.StatusOK)
			return nil
		})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if tc.allowed {
			if !called || rec.Code != http.StatusOK {
				t.Errorf("%s: want served, got called=%v code=%d", tc.path, called, rec.Code)
			}
		} else {
			protocol := strings.HasPrefix(tc.path, "/oauth/") || strings.HasPrefix(tc.path, "/api/")
			if protocol {
				if called || rec.Code != http.StatusForbidden || rec.Body.String() != "Administrator operation is not connected" {
					t.Errorf("%s: protocol GET wants 403, got called=%v code=%d", tc.path, called, rec.Code)
				}
			} else if called || rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin" ||
				rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s: want GET 302 /admin with no body, got called=%v code=%d body=%q",
					tc.path, called, rec.Code, rec.Body.String())
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, nil))
			if called || rec.Code != http.StatusForbidden ||
				rec.Body.String() != "Administrator operation is not connected" ||
				rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s: want POST boundary 403, got called=%v code=%d body=%q",
					tc.path, called, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestAdminBoundaryRuntimeError503(t *testing.T) {
	h := AdminBoundary(func(w http.ResponseWriter, r *http.Request) error {
		return ErrUnavailable
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/account/login", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != "Customer business channel unavailable" {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	h2 := AdminBoundary(func(w http.ResponseWriter, r *http.Request) error {
		return errors.New("boom")
	})
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/account/login", nil))
	if rec2.Code != http.StatusInternalServerError {
		t.Fatalf("generic error: got %d", rec2.Code)
	}
}

func TestAdminForumBoundaryRequiresOptInAndExactPaths(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, path := range []string{
			"/oauth/forum/authorize", "/oauth/forum/token", "/oauth/forum/identity", "/oauth/forum/revoke",
			"/oauth/forum/authorize/", "/oauth/forum/status", "/oauth/forum/other", "/oauth/authorize", "/oauth/token", "/oauth/forum/identity/extra",
		} {
			called := false
			h := AdminBoundaryWithForumSSO(func(w http.ResponseWriter, _ *http.Request) error {
				called = true
				w.WriteHeader(http.StatusOK)
				return nil
			}, enabled)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			want := enabled && (path == "/oauth/forum/authorize" || path == "/oauth/forum/token" || path == "/oauth/forum/identity" || path == "/oauth/forum/revoke")
			if called != want || (want && rec.Code != http.StatusOK) || (!want && rec.Code != http.StatusForbidden) {
				t.Errorf("enabled=%v path=%s: called=%v status=%d", enabled, path, called, rec.Code)
			}
		}
	}
}

func TestCustomerBoundary(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h := CustomerBoundary(inner)
	for _, p := range []string{"/admin", "/admin/business", "/setup"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusForbidden || rec.Body.String() != "Use the independent administrator entry" {
			t.Errorf("%s: got %d %q", p, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/account/login", nil))
	if rec.Code != 200 {
		t.Errorf("customer page: got %d", rec.Code)
	}
}

func TestConfiguredOrigin(t *testing.T) {
	if v, err := ConfiguredOrigin("", "admin"); err != nil || v != "https://dash.openwises.com" {
		t.Errorf("admin default: %q %v", v, err)
	}
	if v, err := ConfiguredOrigin("", "customer"); err != nil || v != "https://openwises.com" {
		t.Errorf("customer default: %q %v", v, err)
	}
	if v, err := ConfiguredOrigin("https://EXAMPLE.com:443/", "customer"); err != nil || v != "https://example.com" {
		t.Errorf("normalize: %q %v", v, err)
	}
	for _, bad := range []string{
		"http://openwises.com", "https://user@openwises.com", "https://openwises.com/path",
		"https://openwises.com?q=1", "https://openwises.com:8443", "https://openwises.com/#f",
	} {
		if _, err := ConfiguredOrigin(bad, "customer"); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestCookieBoundaryHostAndRewrite(t *testing.T) {
	var seen *http.Request
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r
		http.SetCookie(w, &http.Cookie{Name: "openwises_session", Value: "tok1234567890abcd", MaxAge: 43200})
		w.WriteHeader(200)
	})
	h, err := CookieBoundary(inner, "https://openwises.com")
	if err != nil {
		t.Fatal(err)
	}
	// Wrong host -> 421 Invalid authority.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://evil.example/", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != 421 || rec.Body.String() != "Invalid authority" {
		t.Fatalf("host: got %d %q", rec.Code, rec.Body.String())
	}
	// Secure cookie is presented under the legacy name; a plain legacy
	// cookie is dropped; unrelated cookies survive.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://openwises.com/", nil)
	req.Header.Set("Cookie", "__Host-openwises_session=abcdefghijklmnop; openwises_session=zzzzzzzzzzzzzzzz; theme=dark")
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("got %d", rec.Code)
	}
	got, err := seen.Cookie("openwises_session")
	if err != nil || got.Value != "abcdefghijklmnop" {
		t.Fatalf("inner session cookie: %v %q", err, got)
	}
	if !strings.Contains(seen.Header.Get("Cookie"), "theme=dark") {
		t.Fatalf("unrelated cookie lost: %q", seen.Header.Get("Cookie"))
	}
	// Outbound legacy Set-Cookie is rewritten to the secure name.
	sc := rec.Header().Get("Set-Cookie")
	if !strings.HasPrefix(sc, "__Host-openwises_session=tok1234567890abcd") ||
		!strings.Contains(sc, "Path=/") || !strings.Contains(sc, "HttpOnly") ||
		!strings.Contains(sc, "Secure") || !strings.Contains(sc, "SameSite=Lax") ||
		!strings.Contains(sc, "Max-Age=43200") {
		t.Fatalf("rewritten Set-Cookie: %q", sc)
	}
	// Oversized cookie header -> 400.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://openwises.com/", nil)
	req.Header.Set("Cookie", "a="+strings.Repeat("x", 9000))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || rec.Body.String() != "Invalid cookies" {
		t.Fatalf("oversize: got %d %q", rec.Code, rec.Body.String())
	}
	// Two secure cookies -> no session is presented.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://openwises.com/", nil)
	req.Header.Set("Cookie", "__Host-openwises_session=abcdefghijklmnop; __Host-openwises_session=qrstuvwxyz123456")
	h.ServeHTTP(rec, req)
	if _, err := seen.Cookie("openwises_session"); err == nil {
		t.Fatal("duplicate secure cookies must not yield a session")
	}
}

func TestMigrationBoundary(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h, err := MigrationBoundary(inner, "https://openwises.com", "https://legacy.example.com")
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, url string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, url, nil))
		return rec
	}
	// Machine path on the browser host -> 421 pinned authority.
	if rec := do("POST", "https://openwises.com/instance/v1/token"); rec.Code != 421 ||
		rec.Body.String() != "Use the pinned protocol authority" {
		t.Errorf("machine on browser host: %d %q", rec.Code, rec.Body.String())
	}
	// Machine path on the legacy host is served (cookie boundary of
	// the legacy origin applies inside).
	if rec := do("POST", "https://legacy.example.com/instance/v1/token"); rec.Code != 200 {
		t.Errorf("machine on legacy host: %d", rec.Code)
	}
	// Legacy /network redirects with a validated lang suffix.
	rec := do("GET", "https://legacy.example.com/network/?lang=en")
	if rec.Code != 303 || rec.Header().Get("Location") != "https://openwises.com/network/?lang=en" {
		t.Errorf("network redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = do("GET", "https://legacy.example.com/network/?lang=fr")
	if rec.Header().Get("Location") != "https://openwises.com/network/" {
		t.Errorf("network redirect bad lang: %q", rec.Header().Get("Location"))
	}
	// Referral codes are uppercased.
	rec = do("GET", "https://legacy.example.com/r/abcd1234")
	if rec.Code != 303 || rec.Header().Get("Location") != "https://openwises.com/r/ABCD1234" {
		t.Errorf("referral redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// Owner confirmation requires exactly one canonical UUID value.
	rec = do("GET", "https://legacy.example.com/instances/v1/onboarding/authorize?request_id=2be85f9e-7a96-4a7e-b39f-6e53241d52a2")
	if rec.Code != 303 || !strings.HasPrefix(rec.Header().Get("Location"), "https://openwises.com/instances/v1/onboarding/authorize?request_id=") {
		t.Errorf("owner redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// An optional ?lang=zh|en is carried over; anything else is refused.
	rec = do("GET", "https://legacy.example.com/instances/v1/onboarding/authorize?request_id=2be85f9e-7a96-4a7e-b39f-6e53241d52a2&lang=en")
	if rec.Code != 303 || rec.Header().Get("Location") != "https://openwises.com/instances/v1/onboarding/authorize?lang=en&request_id=2be85f9e-7a96-4a7e-b39f-6e53241d52a2" {
		t.Errorf("owner redirect with lang: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	for _, q := range []string{"&lang=fr", "&lang=en&lang=zh", "&x=1"} {
		rec = do("GET", "https://legacy.example.com/instances/v1/onboarding/authorize?request_id=2be85f9e-7a96-4a7e-b39f-6e53241d52a2"+q)
		if rec.Code != 400 {
			t.Errorf("owner redirect %s: %d", q, rec.Code)
		}
	}
	rec = do("GET", "https://legacy.example.com/instances/v1/onboarding/authorize?request_id=NOT-A-UUID")
	if rec.Code != 400 || rec.Body.String() != "Invalid confirmation request" {
		t.Errorf("owner bad uuid: %d %q", rec.Code, rec.Body.String())
	}
	// Account pages redirect; anything else on the legacy host is 403.
	rec = do("GET", "https://legacy.example.com/account/login")
	if rec.Code != 303 || rec.Header().Get("Location") != "https://openwises.com/account/login" {
		t.Errorf("login redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = do("GET", "https://legacy.example.com/account")
	if rec.Code != 403 || rec.Body.String() != "Use the current customer identity entry" {
		t.Errorf("legacy other: %d %q", rec.Code, rec.Body.String())
	}
	// Unknown host -> 421.
	rec = do("GET", "https://other.example.com/network/")
	if rec.Code != 421 || rec.Body.String() != "Invalid authority" {
		t.Errorf("unknown host: %d %q", rec.Code, rec.Body.String())
	}
	// Equal origins reduce to the cookie boundary.
	h2, err := MigrationBoundary(inner, "https://openwises.com", "https://openwises.com")
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, httptest.NewRequest("GET", "https://openwises.com/network/", nil))
	if rec.Code != 200 {
		t.Errorf("equal origins: %d", rec.Code)
	}
}
