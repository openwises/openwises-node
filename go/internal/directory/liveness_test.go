package directory

import (
	"strings"
	"testing"
)

// TestLivenessCards covers the heartbeat display rules on /network/
// (owner 2026-11-11): online / offline with last-seen day / never
// online pills, grey offline cards without the whole-card link,
// offline nodes kept out of the featured picks and the 只看可用
// filter, and the 2-day window boundary.
func TestLivenessCards(t *testing.T) {
	now := int64(1762800000) // 2025-11-10T18:40:00Z
	fa := newFakeAccounts(t, now)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	uid := "owner-uid"
	city := "Hanoi"
	featured := true
	total := int64(4)
	for _, n := range []struct{ site, domain string }{
		{"site-on", "on.example.com"}, {SiteIDFor("inst-old"), "old.example.com"}, {"site-never", "never.example.com"},
	} {
		if err := d.Deployed(n.site, uid, n.domain, "VN"); err != nil {
			t.Fatal(err)
		}
		if err := d.UpdateListing(n.domain, ListingUpdate{City: &city, CityEn: &city, Featured: &featured, SeatsTotal: &total}); err != nil {
			t.Fatal(err)
		}
	}
	seedHeartbeats(t, fa, map[string]string{"inst-on": "site-on"}, map[string][]int64{
		"inst-on":  {now - NodeOnlineWindow}, // exactly at the window: online
		"inst-old": {now - 2*86400 - 1},
	})
	live := d.Liveness()
	if !live["on.example.com"].Online || live["old.example.com"].Online || live["old.example.com"].LastSeen != now-2*86400-1 {
		t.Fatalf("liveness = %+v", live)
	}
	if _, ok := live["never.example.com"]; ok {
		t.Fatal("never-online node has a heartbeat")
	}
	for _, c := range []struct {
		lang string
		want []string
	}{
		{"zh", []string{`data-state="available"`, `<span>在线</span>`, `<span>离线</span>`, `title="最近心跳：2025-11-08`, `<span>从未上线</span>`}},
		{"en", []string{`<span>Online</span>`, `<span>Offline</span>`, `title="Last heartbeat: 2025-11-08`, `<span>Never online</span>`}},
	} {
		out, err := d.Render(c.lang, RenderOpts{})
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: missing %q", c.lang, w)
			}
		}
		strip := out[strings.Index(out, `id="featured-track"`):]
		strip = strip[:strings.Index(strip, `<form class="directory-search"`)]
		if !strings.Contains(strip, `data-domain="on.example.com"`) || strings.Contains(strip, "old.example.com") || strings.Contains(strip, "never.example.com") {
			t.Errorf("%s: featured picks must be online only", c.lang)
		}
		if strings.Contains(strip, "feat-btn") {
			t.Errorf("%s: one online pick renders no arrows", c.lang)
		}
		if strings.Count(out, `class="node-card nc node-offline`) != 2 { // 2 offline cards
			t.Errorf("%s: node-offline count %d", c.lang, strings.Count(out, `class="node-card nc node-offline`))
		}
		// Every card (offline ones too) links to its detail page only,
		// never straight to the node host (owner 2026-11-11).
		for _, host := range []string{"on.example.com", "old.example.com", "never.example.com"} {
			if !strings.Contains(out, `<a class="node-visit-link" href="/network/node/`+host+`?lang=`+c.lang+`"`) {
				t.Errorf("%s: %s card lacks its detail link", c.lang, host)
			}
		}
		if strings.Contains(out, `href="https://`) || strings.Contains(out, `/network/visit/`) {
			t.Errorf("%s: a card links straight to a node host", c.lang)
		}
	}
	out, err := d.Render("zh", RenderOpts{Filters: map[string]bool{"avail": true}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "on.example.com") || strings.Contains(out, "old.example.com") || strings.Contains(out, "never.example.com") {
		t.Error("只看可用 must keep online nodes only")
	}
}
