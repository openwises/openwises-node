package identity

import (
	"strings"
	"testing"
)

// Renamed desktop client (owner 2026-11-11): the openwises pair is accepted
// next to the original one, stored as the original client, and redirected
// to the callback the client asked for.
func TestRenamedDesktopClientPairs(t *testing.T) {
	env := newStoreTestEnv(t, false)
	if err := env.store.Initialize(); err != nil {
		t.Fatal(err)
	}
	params := env.parameters(false)
	params["client_id"], params["redirect_uri"] = RenamedClientID, RenamedCallback
	parsed, err := AuthorizationParameters(params, nil)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ClientID != ClientID || parsed.RedirectURI != RenamedCallback {
		t.Fatalf("parsed %q %q", parsed.ClientID, parsed.RedirectURI)
	}
	if got := CallbackURLFor(parsed.RedirectURI, "https://a.example", "s", "c"); got != "com.openwises.desktop:/connect?site=https%3A%2F%2Fa.example&state=s&code=c" {
		t.Fatal(got)
	}
	for _, mixed := range [][2]string{{RenamedClientID, Callback}, {ClientID, RenamedCallback}, {RenamedClientID, ""}} {
		p := env.parameters(false)
		p["client_id"], p["redirect_uri"] = mixed[0], mixed[1]
		if _, err := AuthorizationParameters(p, nil); err == nil {
			t.Fatalf("mixed pair %v accepted", mixed)
		}
	}
	if _, err := AuthorizationParameters(params, InstanceProfile); err == nil {
		t.Fatal("renamed desktop pair accepted by the instance profile")
	}
	issued, err := env.store.Issue(int64(1), params, nextConsent())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.Exchange(issued.Code, strings.Repeat("a", 43), RenamedClientID, Callback, env.proof()); err == nil {
		t.Fatal("renamed client with the original callback exchanged")
	}
	grant, err := env.store.Exchange(issued.Code, strings.Repeat("a", 43), RenamedClientID, RenamedCallback, env.proof())
	if err != nil {
		t.Fatal(err)
	}
	if got := env.queryInt(t, "SELECT COUNT(*) FROM desktop_devices WHERE client_id='"+ClientID+"'"); got != 1 {
		t.Fatalf("devices stored under the original client id: %d", got)
	}
	next, err := env.store.Refresh(grant.RefreshToken, RenamedClientID, env.proof())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.Refresh(next.RefreshToken, ClientID, env.proof()); err != nil {
		t.Fatal("original client id must keep working for one release:", err)
	}
}
