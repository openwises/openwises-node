package instanceweb

import (
	"context"
	"strings"
	"testing"
)

const moveHex = "04174881186178c608578f7222feaf33"

func TestHostMovedFrom(t *testing.T) {
	for _, c := range []struct {
		old, new string
		want     bool
	}{
		{"https://nxx" + moveHex + ".openwises.com", "https://ows" + moveHex + ".openwises.com", true},
		{"https://nvn" + moveHex + ".openwises.com/", "https://ows" + moveHex + ".openwises.com", true},
		{"https://nxx" + moveHex + ".openwises.com", "https://ows" + moveHex[1:] + "0.openwises.com", false},
		{"http://nxx" + moveHex + ".openwises.com", "https://ows" + moveHex + ".openwises.com", false},
		{"https://nxx" + moveHex + ".openwises.com:444", "https://ows" + moveHex + ".openwises.com", false},
		{"https://ows" + moveHex + ".openwises.com", "https://nxx" + moveHex + ".openwises.com", false},
		{"https://example.com", "https://ows" + moveHex + ".openwises.com", false},
	} {
		if got := HostMovedFrom(c.old, c.new); got != c.want {
			t.Errorf("%s -> %s = %v", c.old, c.new, got)
		}
	}
	mv := MoveOrigin("https://ows" + moveHex + ".openwises.com")
	if got := mv("https://nxx" + moveHex + ".openwises.com/v1"); got != "https://ows"+moveHex+".openwises.com/v1" {
		t.Errorf("move %q", got)
	}
	for _, s := range []string{"", "https://example.com", "https://nxx1" + moveHex[1:] + ".openwises.com"} {
		if got := mv(s); got != s {
			t.Errorf("unrelated %q -> %q", s, got)
		}
	}
}

func desktopAllowed(t *testing.T, a *App) bool {
	t.Helper()
	dc, err := a.deskContext(true)
	if err != nil {
		t.Fatal(err)
	}
	st, err := dc.store.SiteSettings()
	if err != nil {
		t.Fatal(err)
	}
	return st.Allowed
}

// After the move the desktop site policy follows the node (audited once);
// an origin that already has its own row keeps it.
func TestHostMoveCarriesDesktopPolicy(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	a.Settings.BaseURL = "https://nxx" + moveHex + ".openwises.com"
	dc, err := a.deskContext(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := dc.store.SetSiteAllowed(true, 1); err != nil {
		t.Fatal(err)
	}
	a.Settings.BaseURL = "https://ows" + moveHex + ".openwises.com"
	CarryHostMove(context.Background(), a)
	if !desktopAllowed(t, a) {
		t.Fatal("policy not carried")
	}
	CarryHostMove(context.Background(), a)
	if n := countRows(t, a, "SELECT count(*) FROM audit_log WHERE action='desktop.site_policy_carried'"); n != 1 {
		t.Fatalf("carried audit %d", n)
	}
	// an unrelated new origin starts off
	a.Settings.BaseURL = "https://other.example"
	if desktopAllowed(t, a) {
		t.Fatal("unrelated origin allowed")
	}
}

func TestHostMoveKeepsExistingPolicy(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	a.Settings.BaseURL = "https://ows" + moveHex + ".openwises.com"
	if desktopAllowed(t, a) { // default off row for the new origin exists
		t.Fatal("default allowed")
	}
	a.Settings.BaseURL = "https://nxx" + moveHex + ".openwises.com"
	dc, err := a.deskContext(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := dc.store.SetSiteAllowed(true, 1); err != nil {
		t.Fatal(err)
	}
	a.Settings.BaseURL = "https://ows" + moveHex + ".openwises.com"
	CarryHostMove(context.Background(), a)
	if desktopAllowed(t, a) {
		t.Fatal("existing row overwritten")
	}
}

// The IDE Codex profile is saved for one gateway URL; after a move it is
// carried to the new origin (audited once) and nothing else changes.
func TestHostMoveCarriesCodexProfile(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	ctx := context.Background()
	oldO, newO := "https://nxx"+moveHex+".openwises.com", "https://ows"+moveHex+".openwises.com"
	save := func(gw string) {
		blob, err := a.Store.Encrypt(`{"schema": 1, "enabled": true, "model": "gpt-5.1-codex", "responses_verified": true, "gateway_url": "` + gw + `"}`)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Store.DB.Exec("INSERT INTO kv_store(key,value,updated_at) VALUES('ide_codex_profile',?,1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", blob); err != nil {
			t.Fatal(err)
		}
	}
	get := func() string {
		raw, _, err := a.Store.KVGet(ctx, "ide_codex_profile")
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	save(oldO + "/v1")
	a.Settings.BaseURL, a.Settings.GatewayPublicURL = newO, newO
	CarryHostMove(ctx, a)
	CarryHostMove(ctx, a)
	if got := get(); got != `{"schema": 1, "enabled": true, "model": "gpt-5.1-codex", "responses_verified": true, "gateway_url": "`+newO+`/v1"}` {
		t.Fatalf("profile %s", got)
	}
	if n := countRows(t, a, "SELECT count(*) FROM audit_log WHERE actor='system:hostname-move' AND action='ide.codex.preferences'"); n != 1 {
		t.Fatalf("audit %d", n)
	}
	// a profile for some other gateway is left alone
	save("https://gw.example/v1")
	CarryHostMove(ctx, a)
	if got := get(); !strings.Contains(got, "https://gw.example/v1") {
		t.Fatalf("other profile changed %s", got)
	}
}
