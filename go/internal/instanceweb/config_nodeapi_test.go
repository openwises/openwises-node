package instanceweb

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNodeAPIGatewayURL(t *testing.T) {
	load := func(env map[string]string) (*Settings, error) {
		return LoadSettings(func(k string) string { return env[k] }, t.TempDir())
	}
	base := "https://NXX1.openwises.com/"
	cases := []struct {
		name, gw, proxy, wantGW, wantProxy string
	}{
		{"no relay keeps the internal URL", "http://127.0.0.1:3425", "", "http://127.0.0.1:3425", ""},
		{"relay advertises the node origin", "http://127.0.0.1:3425", "http://127.0.0.1:3427", "https://nxx1.openwises.com", "http://127.0.0.1:3427"},
		{"relay with the default gateway", "", "http://127.0.0.1:3427/", "https://nxx1.openwises.com", "http://127.0.0.1:3427"},
		{"explicit https gateway wins", "https://gw.example.com/", "http://172.17.0.1:3426", "https://gw.example.com", "http://172.17.0.1:3426"},
	}
	for _, c := range cases {
		s, err := load(map[string]string{"PLATFORM_BASE_URL": base, "PLATFORM_GATEWAY_URL": c.gw, "PLATFORM_API_PROXY_URL": c.proxy})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if s.GatewayPublicURL != c.wantGW || s.APIProxyURL != c.wantProxy {
			t.Errorf("%s: gateway %q proxy %q", c.name, s.GatewayPublicURL, s.APIProxyURL)
		}
	}
	// a base URL that is not https cannot be advertised
	s, err := load(map[string]string{"PLATFORM_BASE_URL": "http://127.0.0.1:8100", "PLATFORM_API_PROXY_URL": "http://127.0.0.1:3427"})
	if err != nil || s.GatewayPublicURL != "http://127.0.0.1:3425" {
		t.Fatalf("http base: %v %q", err, s.GatewayPublicURL)
	}
	for _, bad := range []string{"https://gw.example.com", "http://localhost:3427", "http://203.0.113.5:3427"} {
		if _, err := load(map[string]string{"PLATFORM_BASE_URL": base, "PLATFORM_API_PROXY_URL": bad}); err == nil {
			t.Errorf("PLATFORM_API_PROXY_URL=%q accepted", bad)
		}
	}
}

// TestNodeAPIMarketAnnouncement: with the relay configured, a node whose
// PLATFORM_GATEWAY_URL is the loopback gateway announces its own https
// origin to the agent (market.json), so the main site can sell its seats.
func TestNodeAPIMarketAnnouncement(t *testing.T) {
	s, err := LoadSettings(func(k string) string {
		return map[string]string{"PLATFORM_BASE_URL": "https://nxx1.openwises.com",
			"PLATFORM_GATEWAY_URL": "http://127.0.0.1:3425", "PLATFORM_API_PROXY_URL": "http://127.0.0.1:3427",
			"PLATFORM_IDE_ENABLED": "1"}[k]
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	a := &App{Settings: s, PlatformCheckout: PlatformCheckoutAuto, PlatformOrdersDir: dir}
	if err := a.writeMarketAnnouncement(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, platformMarketName))
	if err != nil {
		t.Fatal(err)
	}
	if want := `"https://nxx1.openwises.com"`; !strings.Contains(string(b), want) {
		t.Fatalf("market.json %s, want %s", b, want)
	}
}

func TestWorkspaceGatewayURL(t *testing.T) {
	load := func(env map[string]string) (*Settings, error) {
		env["PLATFORM_BASE_URL"] = "https://nxx1.openwises.com"
		return LoadSettings(func(k string) string { return env[k] }, t.TempDir())
	}
	for _, c := range []struct{ proxy, ws, want string }{
		{"", "", ""},
		{"http://127.0.0.1:3427", "", "http://127.0.0.1:3427"},
		{"http://127.0.0.1:3427", "public", ""},
		{"", "http://172.17.0.1:3426/v1", "http://172.17.0.1:3426"},
		{"http://127.0.0.1:3427", "http://127.0.0.1:3426", "http://127.0.0.1:3426"},
	} {
		s, err := load(map[string]string{"PLATFORM_API_PROXY_URL": c.proxy, "PLATFORM_WORKSPACE_GATEWAY_URL": c.ws})
		if err != nil || s.WorkspaceGatewayURL != c.want {
			t.Errorf("%+v: %v %q", c, err, s.WorkspaceGatewayURL)
		}
	}
	for _, bad := range []string{"https://gw.example.com", "http://localhost:3426", "http://203.0.113.5:1"} {
		if _, err := load(map[string]string{"PLATFORM_WORKSPACE_GATEWAY_URL": bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
