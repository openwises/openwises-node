package instanceweb

import (
	"context"
	"strings"
	"testing"
)

// The 概览 page was rebuilt (owner 2026-11-13); the Python status goldens
// show the old panels. TestOverviewPanels covers the new page.
func init() {
	goldenSuperseded["golden_adm.json"] = append(goldenSuperseded["golden_adm.json"], "adm_status_*")
}

type overviewStats struct{ admUnwiredStats }

func (overviewStats) Healthy(context.Context) bool { return true }
func (overviewStats) Providers(context.Context) (string, error) {
	return "  Claude Code  claude  api.anthropic.com  1 account(s) signed in  18 of 18 models\n  Codex        codex   chatgpt.com        1 account(s) signed in  8 of 8 models\n", nil
}

func TestParseProviders(t *testing.T) {
	rows, ok := parseProviders("  Claude Code  claude  api.anthropic.com  1 account(s) signed in  18 of 18 models\n  Codex  codex  chatgpt.com  0 account(s) signed in  8 of 8 models")
	if !ok || len(rows) != 2 || rows[0].Name != "Claude Code" || rows[0].Accounts != "1" || rows[0].Models != "18 / 18" || !rows[0].SignedIn || rows[1].SignedIn {
		t.Fatalf("%+v %v", rows, ok)
	}
	if _, ok := parseProviders("something else entirely"); ok {
		t.Fatal("parsed nonsense")
	}
}

// 上游账号 lists the gateway's accounts and providers as tables;
// 额度与用量 shows each user's real allowance per AI and window; the node
// card has no empty Hook rows and plain words for email.
func TestOverviewPanels(t *testing.T) {
	a, ck := simpleAdmin(t)
	AdmSetGatewayStats(a, overviewStats{})
	gwaSeatMu.Lock()
	gwaSeatSrc[a] = &gwaSeatSource{run: func(context.Context) (string, error) {
		return `[{"agent":"claude","user":"owner@example.com","plan":"max","active":true,"on":true},{"agent":"codex","user":"owner@example.com","plan":"pro","active":true,"on":true}]`, nil
	}}
	gwaSeatMu.Unlock()
	t.Cleanup(func() { gwaWireSeats(a, nil) })
	ctx := context.Background()
	// users 21 and 22 are on plan 1; give the plan a Claude allowance
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE plans SET models='claude/*' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if err := a.Store.KVSet(ctx, "upstream_capacity_usd", `{"claude-max-5x":{"h5":"20","week":"300"}}`, a.nowUnix()); err != nil {
		t.Fatal(err)
	}
	for lang, want := range map[string][]string{
		"zh": {"上游账号 (2)", "Claude · ow***@example.com", "Codex · ow***@example.com", "Claude Code", "18 / 18", "额度与用量", "5 小时", "7 天", "30 天", "节点地址", "未设置，本节点不单独发邮件"},
		"en": {"Upstream accounts (2)", "Allowances and usage", "5 hours", "7 days", "30 days", "Node address"},
	} {
		body := adminPage(t, a, ck, "/admin/status", lang)
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: missing %q", lang, w)
			}
		}
		for _, gone := range []string{"<pre>", "暂无上游", "网关地址", "Hook 命令", "this 30-day cycle"} {
			if strings.Contains(body, gone) {
				t.Errorf("%s: still shows %q", lang, gone)
			}
		}
	}
	body := adminPage(t, a, ck, "/admin/status", "zh")
	lim := body[strings.Index(body, `id="overview-limits"`):]
	if !strings.Contains(lim, "<code>ssoa</code>") || !strings.Contains(lim, "Claude") || !strings.Contains(lim, "$0.00 <span class=\"muted\">/ $") {
		t.Errorf("limits panel: %s", lim[:min(len(lim), 1500)])
	}
}
