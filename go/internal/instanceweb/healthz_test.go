package instanceweb

import (
	"net/http/httptest"
	"testing"
)

// /healthz is readable cross-origin and never cached (website 购买前检测,
// Desktop route timing); OPTIONS answers the preflight with 204.
func TestHealthzCORS(t *testing.T) {
	a := publicOffersApp(t)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 || rec.Header().Get("Access-Control-Allow-Origin") != "*" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET: %d %v", rec.Code, rec.Header())
	}
	rec = httptest.NewRecorder()
	req := httptest.NewRequest("OPTIONS", "/healthz", nil)
	req.Header.Set("Origin", "https://openwises.com")
	req.Header.Set("Access-Control-Request-Method", "GET")
	a.ServeHTTP(rec, req)
	if rec.Code != 204 || rec.Header().Get("Access-Control-Allow-Origin") != "*" || rec.Header().Get("Access-Control-Allow-Methods") == "" {
		t.Fatalf("OPTIONS: %d %v", rec.Code, rec.Header())
	}
}
