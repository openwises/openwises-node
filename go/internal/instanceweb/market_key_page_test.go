package instanceweb

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// The key page sits in the site chrome and explains, in plain words, how to
// use the key (owner 2026-11-14); a used link offers the way back.
func TestMarketKeyPageGuide(t *testing.T) {
	a, g := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("9")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b9"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	grantAPIAll(t, a)
	var key string
	for _, s := range g.keys {
		key = s
	}
	link := marketURL(seat, "reveal", now+300, strings.Repeat("1a", 16), marketSecret)
	if body := marketGet(a, link).Body.String(); strings.Count(body, `data-ow-chrome="header"`) != 1 || strings.Count(body, `data-ow-chrome="footer"`) != 1 {
		t.Fatal("form page without the site chrome")
	}
	rec := marketPost(a, link, nil)
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("reveal: %d", rec.Code)
	}
	for _, want := range []string{
		`data-ow-chrome="header"`, `data-ow-chrome="footer"`,
		`<code id="market-key">` + key + `</code>`, `data-copy="market-key"`,
		`Open workspace`, `href="/portal"`, `/desktop/"`, `VS Code`,
		marketWorkspaceAPI + `/responses`, `Bearer ` + key, `base_url="` + marketWorkspaceAPI, `calls from outside the workspace are refused`,
		`Regenerate`, `/account/subscriptions"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(body, `data-ow-chrome="header"`) != 1 {
		t.Error("more than one header")
	}
	used := marketPost(a, link, nil)
	if used.Code != http.StatusForbidden || strings.Contains(used.Body.String(), key) ||
		!strings.Contains(used.Body.String(), `/account/subscriptions"`) || !strings.Contains(used.Body.String(), `data-ow-chrome="header"`) {
		t.Fatalf("used link page: %d", used.Code)
	}
}
