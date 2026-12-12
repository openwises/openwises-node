package instanceweb

import (
	"context"
	"testing"
)

// The unwired defaults fail closed with the messages Python shows when the
// host components are missing; the /portal page keeps slice-1's
// unwiredCodex until gateway_base_url is wired.
func TestIdeUnwiredDefaults(t *testing.T) {
	g := loadGoldenFile(t, "golden_ide.json")
	a, _ := goldenApp(t, g, "ide")
	t.Cleanup(func() { IdeForget(a) })
	ctx := context.Background()

	if _, ok := a.Codex.(unwiredCodex); !ok {
		t.Fatalf("default App.Codex %T", a.Codex)
	}
	if st := a.ideCodexStatus(ctx, 10, nil, false, false); st.Code != "connection_failed" || st.ExpiresAt != nil {
		t.Fatalf("unwired status %+v", st)
	}
	if err := a.ideSetOwnPassword(ctx, 10, "hank", "Abcdefg1"); err == nil || err.Error() != "sudo not found" || !ideIsKind(err, "IdeError") {
		t.Fatalf("set_own_password default: %v", err)
	}
	if ok, err := a.ideConfigureGateway(ctx, 10, "hank"); ok || err == nil || err.Error() != "Claude runtime layout could not be safely resolved" {
		t.Fatalf("configure_gateway default: %v %v", ok, err)
	}
	if err := a.ideDeps().host.ScheduleExtensionInstall(ctx, 10, "hank"); err == nil || ideIsKind(err, "IdeError") {
		t.Fatalf("schedule_install default: %v", err)
	}
	if err := a.ideSubmitOwnPubkey(ctx, 10, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x", "hank"); err == nil ||
		err.Error() != "公钥格式正确，但安装到服务器失败，请联系管理员" {
		t.Fatalf("submit_own_pubkey default: %v", err)
	}
	row, err := a.Store.Row(ctx, "SELECT detail FROM audit_log WHERE action='ssh.pubkey_install_failed' ORDER BY id DESC LIMIT 1")
	if err != nil || row == nil || pyStr(row["detail"]) != "system account provisioning is unavailable" {
		t.Fatalf("install failure audit %v %v", row, err)
	}

	// gateway_base_url wired, Codex runtime not: prepare ends in
	// connection_failed and /portal uses this port.
	IdeSetGatewayBaseURL(a, func(string) (string, error) { return "https://gw.example.invalid/v1", nil })
	if _, ok := a.Codex.(ideCodexPublic); !ok {
		t.Fatalf("wired App.Codex %T", a.Codex)
	}
	a.Gateway = fakeGateway{}
	if st := a.ideCodexStatus(ctx, 10, nil, false, false); st.Code != "connection_failed" {
		t.Fatalf("status with failing usage %+v", st) // fakeGateway knows only kid1
	}
	if st := a.ideCodexStatus(ctx, 10, []UsageRow{}, true, false); st.Code != "setup_ready" || !st.CanPrepare {
		t.Fatalf("status with supplied usage %+v", st)
	}
	if pub := a.Codex.Public(ctx, 10, []UsageRow{}, false, "en"); pub["code"] != "setup_ready" {
		t.Fatalf("portal codex state %v", pub)
	}
	IdeSetGatewayBaseURL(a, nil)
	if _, ok := a.Codex.(unwiredCodex); !ok {
		t.Fatalf("reset App.Codex %T", a.Codex)
	}
}

func TestIdeFnmatch(t *testing.T) {
	for _, c := range []struct {
		name, pat string
		want      bool
	}{
		{"gpt-5-codex", "gpt-5*", true}, {"gpt-5-codex", "GPT-5*", false}, {"gpt-4o", "gpt-?o", true},
		{"gpt-5-codex", "claude-*", false}, {"a", "[!b]", true}, {"b", "[!b]", false}, {"[", "[", true},
		{"a-b", "a[x-z-]b", true}, {"ayb", "a[x-z]b", true}, {"a.b", "a?b", true}, {"a\nb", "a*b", true},
		{"o3", "o[0-9]", true}, {"o3-mini", "o[0-9]", false}, {"x^", "x[\\^]", true}, {"x", "[]", false},
		{"x\\", "x[\\]", true}, {"]", "[]]", true}, {"a", "[a-]", true}, {"-", "[a-]", true},
	} {
		if got := ideFnmatch(c.name, c.pat); got != c.want {
			t.Errorf("fnmatchcase(%q, %q) = %v, want %v", c.name, c.pat, got, c.want)
		}
	}
}

func TestIdeURLSplit(t *testing.T) {
	for _, c := range []struct {
		in                  string
		scheme, host, query string
		user, pass, err     bool
	}{
		{in: "https://gw.example.invalid", scheme: "https", host: "gw.example.invalid"},
		{in: "HTTPS://GW.Example:8443/v1?x=1", scheme: "https", host: "gw.example", query: "x=1"},
		{in: "https://u:p@gw.example", scheme: "https", host: "gw.example", user: true, pass: true},
		{in: "https://@gw.example", scheme: "https", host: "gw.example"},
		{in: "https://[::1]:443", scheme: "https", host: "::1"},
		{in: "https://[::1", err: true},
		{in: "https://[nothost]", err: true},
		{in: "gw.example", host: ""},
	} {
		p, err := ideURLSplit(c.in)
		if (err != nil) != c.err {
			t.Errorf("%q: err %v", c.in, err)
			continue
		}
		if err == nil && (p.scheme != c.scheme || p.hostname != c.host || p.query != c.query || p.username != c.user || p.password != c.pass) {
			t.Errorf("%q: %+v", c.in, p)
		}
	}
}
