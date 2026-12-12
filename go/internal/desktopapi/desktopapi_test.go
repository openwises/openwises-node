package desktopapi

import (
	"net/url"
	"strings"
	"testing"
)

func TestValidRedirect(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:53682/callback", "http://127.0.0.1:1024/callback", "http://127.0.0.1:65535/callback", "openwises://oauth"} {
		if !ValidRedirect(ok) {
			t.Fatalf("refused %s", ok)
		}
	}
	for _, bad := range []string{"http://localhost:53682/callback", "http://[::1]:53682/callback", "https://127.0.0.1:53682/callback",
		"http://127.0.0.1:80/callback", "http://127.0.0.1:65536/callback", "http://127.0.0.1:053682/callback", "http://127.0.0.1:5368/callback?x=1",
		"http://127.0.0.1:53682/callback/", "http://127.0.0.1:53682/other", "http://127.0.0.1/callback", "http://127.0.0.1:53682@evil.example/callback",
		"openwises://oauth/x", "openwises://evil", "", "http://127.0.0.1:+5368/callback"} {
		if ValidRedirect(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
	if RedirectOrigin("http://127.0.0.1:53682/callback") != "http://127.0.0.1:53682" || RedirectOrigin(AppRedirect) != "openwises:" {
		t.Fatal("redirect origin")
	}
}

func TestParseScope(t *testing.T) {
	if got := strings.Join(ParseScope(""), " "); got != "subscriptions:read workspaces:read nodes:read web:handoff" {
		t.Fatalf("default %q", got)
	}
	if got := strings.Join(ParseScope("nodes:read subscriptions:read nodes:read"), " "); got != "subscriptions:read nodes:read" {
		t.Fatalf("canonical %q", got)
	}
	if ParseScope("nodes:read admin") != nil {
		t.Fatal("unknown scope accepted")
	}
}

func authQuery() url.Values {
	return url.Values{"response_type": {"code"}, "client_id": {ClientID}, "redirect_uri": {"http://127.0.0.1:53682/callback"},
		"scope": {"subscriptions:read workspaces:read nodes:read"}, "state": {"state-0123456789abcdef"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}}
}

func TestParseAuthorize(t *testing.T) {
	req, _, err := ParseAuthorize(authQuery())
	if err != nil || req.Scope != "subscriptions:read workspaces:read nodes:read" || req.Challenge == "" {
		t.Fatalf("valid: %v %v", req, err)
	}
	cases := []struct {
		key, val     string
		redirectable bool
		want         *Error
	}{
		{"client_id", "other", false, ErrInvalidClient},
		{"redirect_uri", "https://evil.example/cb", false, ErrInvalidRedirect},
		{"state", "short", false, ErrInvalidRequest},
		{"response_type", "token", true, ErrUnsupportedResp},
		{"code_challenge_method", "plain", true, ErrInvalidRequest},
		{"code_challenge", "abc", true, ErrInvalidRequest},
		{"scope", "subscriptions:write", true, ErrInvalidScope},
	}
	for _, c := range cases {
		q := authQuery()
		q.Set(c.key, c.val)
		_, red, err := ParseAuthorize(q)
		if err != c.want || red != c.redirectable {
			t.Fatalf("%s=%s: %v %v", c.key, c.val, err, red)
		}
	}
	q := authQuery()
	q.Add("state", "state-0123456789abcdeX")
	if _, _, err := ParseAuthorize(q); err != ErrInvalidRequest {
		t.Fatal("repeated parameter accepted")
	}
	if u := ErrorRedirect("openwises://oauth", "s", ErrAccessDenied, "zh"); u != "openwises://oauth?error=access_denied&state=s" {
		t.Fatalf("deny redirect %s", u)
	}
	// RFC 7636 appendix B vector.
	if challengeOf("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatal("S256")
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter()
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("k", 3, 120); !ok {
			t.Fatal("under limit refused")
		}
	}
	if ok, retry := l.Allow("k", 3, 150); ok || retry != 30 {
		t.Fatalf("over limit %v %d", ok, retry)
	}
	if ok, _ := l.Allow("k", 3, 180); !ok {
		t.Fatal("next window refused")
	}
	if ok, _ := l.Allow("other", 3, 150); !ok {
		t.Fatal("keys share a bucket")
	}
}

func TestKeyHandoffShapes(t *testing.T) {
	if got := strings.Join(ParseScope(""), " "); got != "subscriptions:read workspaces:read nodes:read web:handoff" {
		t.Fatalf("default must not include the relay scope: %q", got)
	}
	if got := strings.Join(ParseScope("keys:handoff nodes:read"), " "); got != "nodes:read keys:handoff" {
		t.Fatalf("relay scope %q", got)
	}
	key := "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
	if !ValidX25519(key) || ValidX25519("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") || ValidX25519(key+"A") || ValidX25519("") {
		t.Fatal("x25519 shape")
	}
	env := &Envelope{PublicKey: key, Nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Ciphertext: strings.Repeat("q", 64)}
	if !env.Valid() {
		t.Fatal("valid envelope refused")
	}
	env.Nonce = "AAAA"
	if env.Valid() || (*Envelope)(nil).Valid() {
		t.Fatal("bad envelope accepted")
	}
	if CleanDevice(" a\x01b<script> ") != "abscript" || len([]rune(CleanDevice(strings.Repeat("设", 80)))) != 60 {
		t.Fatal("device label")
	}
	if !ValidHandoffID("kh_0123456789abcdef0123456789abcdef") || ValidHandoffID("ar_0123456789abcdef0123456789abcdef") {
		t.Fatal("id shape")
	}
}

func TestWebHandoffScopeUpgrade(t *testing.T) {
	for in, want := range map[string]string{
		"subscriptions:read workspaces:read nodes:read":                           "subscriptions:read workspaces:read nodes:read web:handoff nodes:install nodes:manage",
		"subscriptions:read workspaces:read nodes:read keys:handoff":              "subscriptions:read workspaces:read nodes:read keys:handoff web:handoff nodes:install nodes:manage",
		"subscriptions:read workspaces:read nodes:read web:handoff":               "subscriptions:read workspaces:read nodes:read web:handoff nodes:install nodes:manage",
		"subscriptions:read workspaces:read nodes:read web:handoff nodes:install": "subscriptions:read workspaces:read nodes:read web:handoff nodes:install nodes:manage",
		"subscriptions:read":     "subscriptions:read",
		"nodes:read web:handoff": "nodes:read web:handoff",
	} {
		if got, _ := upgradeScope(in); got != want {
			t.Fatalf("%q -> %q want %q", in, got, want)
		}
	}
	if !ValidWebTarget("forum") || !ValidWebTarget("site") || ValidWebTarget("") || ValidWebTarget("account") {
		t.Fatal("targets")
	}
}
