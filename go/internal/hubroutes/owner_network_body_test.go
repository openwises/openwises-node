package hubroutes

import (
	"strings"
	"testing"
)

func TestOwnerNetworkBody(t *testing.T) {
	zh := func(z, _ string) string { return z }
	en := func(_, e string) string { return e }
	off := ownerNetworkBody(zh, "tok", "inst-1", false)
	on := ownerNetworkBody(zh, "tok", "inst-1", true)
	for name, out := range map[string]string{"off": off, "on": on, "en-on": ownerNetworkBody(en, "tok", "inst-1", true)} {
		for _, jargon := range []string{"Cloudflare", "Tunnel", "Web 服务", "Web service", "运营域名"} {
			if strings.Contains(out, jargon) {
				t.Errorf("%s: jargon %q", name, jargon)
			}
		}
		if strings.Count(out, "<h1>") != 1 || !strings.Contains(out, `class="panel ow-net"`) {
			t.Errorf("%s: layout", name)
		}
	}
	if !strings.Contains(off, `<span class="ow-net-dot" aria-hidden="true"></span>当前状态：未启用`) ||
		strings.Count(off, `name="enabled" value="1"`) != 1 || strings.Contains(off, `value="0"`) ||
		strings.Contains(off, `<details class="ow-net-withdraw">`) ||
		!strings.Contains(off, "启用后，你的节点网页会通过 OpenWises 安全通道对外开放，并在全球节点列表中展示。SSH 和电脑上的其他服务不会公开。") {
		t.Fatalf("off page:\n%s", off)
	}
	// on: state shown, the only action is withdraw, behind a confirm step
	if !strings.Contains(on, `<span class="ow-net-dot on" aria-hidden="true"></span>当前状态：已启用`) ||
		!strings.Contains(on, `<span class="ow-net-state">✓ 已启用</span>`) ||
		strings.Contains(on, `value="1"`) || strings.Count(on, `name="enabled" value="0"`) != 1 {
		t.Fatalf("on page:\n%s", on)
	}
	sum := strings.Index(on, "<summary>撤回接入和节点展示</summary>")
	form := strings.Index(on, `name="enabled" value="0"`)
	if sum < 0 || form < sum || !strings.Contains(on, "确定撤回吗？") || !strings.Contains(on, `class="ow-net-danger">确定撤回</button>`) ||
		!strings.Contains(on, `<input type="hidden" name="csrf" value="tok">`) {
		t.Fatalf("withdraw must sit behind the confirm step:\n%s", on)
	}
	// phones: actions stacked full width; dark mode keeps the red tint
	if !strings.Contains(off, "@media(max-width:600px){.ow-net .ow-net-actions{flex-direction:column") ||
		!strings.Contains(off, `html[data-openwises-color-scheme="dark"] .ow-net .ow-net-withdraw>summary{color:#ffccd3`) {
		t.Fatal("responsive/dark rules missing")
	}
}
