package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The language cookie of the old name travels once as ?lang= on the redirect.
func TestLegacyHostRedirectCarriesLang(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	const oldHost = "nxx127ff8b939398947ea43459e32ea6690.openwises.com"
	const newHost = "ows127ff8b939398947ea43459e32ea6690.openwises.com"
	h := newLegacyHostRedirect(ok, "https://"+newHost)
	for _, tc := range []struct{ cookie, path, loc string }{
		{"zh", "/", "https://" + newHost + "/?lang=zh"},
		{"en", "/portal/login?next=%2Fa", "https://" + newHost + "/portal/login?lang=en&next=%2Fa"},
		{"zh", "/?lang=en", "https://" + newHost + "/?lang=en"},
		{"fr", "/", "https://" + newHost + "/"},
	} {
		req := httptest.NewRequest("GET", "http://x"+tc.path, nil)
		req.Host = oldHost
		req.AddCookie(&http.Cookie{Name: "lang", Value: tc.cookie})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 301 || rec.Header().Get("Location") != tc.loc {
			t.Errorf("%s %s: %d %s", tc.cookie, tc.path, rec.Code, rec.Header().Get("Location"))
		}
	}
}
