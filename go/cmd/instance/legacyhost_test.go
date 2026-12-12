package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLegacyHostRedirect(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	const oldHost = "nxx127ff8b939398947ea43459e32ea6690.openwises.com"
	const newHost = "ows127ff8b939398947ea43459e32ea6690.openwises.com"
	// A node that still has the pre-rename name redirects nothing.
	if h := newLegacyHostRedirect(ok, "https://"+oldHost); h == nil {
		t.Fatal("nil")
	} else {
		req := httptest.NewRequest("GET", "https://"+oldHost+"/portal/login", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 204 {
			t.Fatalf("legacy-named node redirected: %d", rec.Code)
		}
	}
	h := newLegacyHostRedirect(ok, "https://"+newHost)
	for _, tc := range []struct {
		method, host, path string
		code               int
		loc                string
	}{
		{"GET", oldHost, "/portal/login?next=%2Fa", 301, "https://" + newHost + "/portal/login?next=%2Fa"},
		{"HEAD", oldHost, "/", 301, "https://" + newHost + "/"},
		{"POST", oldHost, "/desktop/v1/token", 308, "https://" + newHost + "/desktop/v1/token"},
		{"GET", newHost, "/", 204, ""},
		{"GET", "ide-0123456789abcdef01234567.openwises.com", "/", 204, ""},
		{"GET", "127.0.0.1:8765", "/", 204, ""},
	} {
		req := httptest.NewRequest(tc.method, "http://x"+tc.path, nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.code || rec.Header().Get("Location") != tc.loc {
			t.Fatalf("%s %s%s: %d %q", tc.method, tc.host, tc.path, rec.Code, rec.Header().Get("Location"))
		}
	}
}
