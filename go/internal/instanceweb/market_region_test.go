package instanceweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The key page carries the region notice; a reveal from an unsupported
// region is refused without using up the one-time link.
func TestMarketKeyRegion(t *testing.T) {
	a, g := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("a")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("ba"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	grantAPIAll(t, a)
	var key string
	for _, s := range g.keys {
		key = s
	}
	link := marketURL(seat, "reveal", now+300, strings.Repeat("2b", 16), marketSecret)
	if body := marketGet(a, link).Body.String(); !strings.Contains(body, `class="mk-region"`) || !strings.Contains(body, "Anthropic") {
		t.Fatal("no region notice on the key page")
	}
	post := func(country string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "https://node.example.invalid"+MarketKeyPath+"?"+strings.SplitN(link, "?", 2)[1], nil)
		u := req.URL.Query()
		req = httptest.NewRequest("POST", "https://node.example.invalid"+MarketKeyPath, strings.NewReader(u.Encode()))
		req.RemoteAddr = "testclient:50000"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cf-Ipcountry", country)
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec
	}
	if rec := post("CN"); rec.Code != http.StatusUnavailableForLegalReasons || strings.Contains(rec.Body.String(), key) {
		t.Fatalf("CN reveal: %d", rec.Code)
	}
	rec := post("VN")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), key) || !strings.Contains(rec.Body.String(), `class="mk-region"`) {
		t.Fatalf("VN reveal after a refused one: %d", rec.Code)
	}
}
