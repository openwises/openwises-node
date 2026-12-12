package identity

import (
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

func TestBrandWireRenamedClients(t *testing.T) {
	jkt := B64(make([]byte, 32))
	for _, tc := range []struct {
		profile          *ProtocolProfile
		client, callback string
		ok               bool
	}{
		{DesktopProfile, ClientID, Callback, true},
		{DesktopProfile, RenamedClientID, RenamedCallback, true},
		{DesktopProfile, RenamedClientID, Callback, false},
		{InstanceProfile, InstanceClientID, "com." + legacybrand.Word + ".instance:/connect", true},
		{InstanceProfile, RenamedInstanceClientID, RenamedInstanceCallback, true},
		{InstanceProfile, RenamedInstanceClientID, "com." + legacybrand.Word + ".instance:/connect", false},
		{InstanceProfile, RenamedClientID, RenamedCallback, false},
	} {
		p, err := AuthorizationParameters(map[string]any{
			"client_id": tc.client, "redirect_uri": tc.callback, "code_challenge_method": "S256",
			"code_challenge": jkt, "dpop_jkt": jkt, "state": strings.Repeat("s", 32),
			"scope": tc.profile.DefaultScopes[0],
		}, tc.profile)
		if (err == nil) != tc.ok {
			t.Fatalf("%s %s: err=%v", tc.client, tc.callback, err)
		}
		if err == nil && (p.ClientID != tc.profile.ClientID || p.RedirectURI != tc.callback) {
			t.Fatalf("%s: stored client %s redirect %s", tc.client, p.ClientID, p.RedirectURI)
		}
	}
	if !IsClientID(InstanceProfile, RenamedInstanceClientID) || !IsClientID(InstanceProfile, InstanceClientID) ||
		IsClientID(InstanceProfile, RenamedClientID) {
		t.Fatal("IsClientID")
	}
}

func TestBrandWireNonceLabels(t *testing.T) {
	n, err := NewNonces([]byte(strings.Repeat("k", 32)), "site")
	if err != nil {
		t.Fatal(err)
	}
	thumb := B64(make([]byte, 32))
	nonce, err := n.Issue(thumb, 1000)
	if err != nil || !n.Valid(nonce, thumb, 1000) {
		t.Fatalf("new nonce: %v", err)
	}
	raw, _ := Unb64(nonce)
	legacy := B64(append(append([]byte{}, raw[:24]...), n.macWith(legacyNonceLabel, raw[:24], thumb)...))
	if !n.Valid(legacy, thumb, 1000) {
		t.Fatal("legacy-label nonce refused")
	}
	other := B64(append(append([]byte{}, raw[:24]...), n.macWith("x", raw[:24], thumb)...))
	if n.Valid(other, thumb, 1000) {
		t.Fatal("foreign-label nonce accepted")
	}
}
