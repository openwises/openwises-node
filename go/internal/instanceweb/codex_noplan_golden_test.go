package instanceweb

import "testing"

// The Codex "not in plan" wording is plain (owner 2026-11-14):
// 「本套餐不含 Codex」 instead of 「套餐未包含」.
func init() {
	// codex_model_denied carries the old wording inside its signed flash cookie.
	goldenSuperseded["golden_ide.json"] = append(goldenSuperseded["golden_ide.json"], "codex_model_denied")
	goldenDivergences["golden_ide.json"] = append(goldenDivergences["golden_ide.json"],
		[2]string{`"label":"套餐未包含"`, `"label":"本套餐不含 Codex"`},
		[2]string{`当前套餐不包含 Codex，请查看本站套餐或联系管理方。`, `本套餐不含 Codex。需要 Codex 时，请换一个包含 Codex 的套餐。`},
		[2]string{`"label":"Not in plan"`, `"label":"Not in this plan"`},
		[2]string{`Your current plan does not include Codex. Check this site's plans or contact its administrator.`, `This plan does not include Codex. To use Codex, choose a plan that includes it.`})
}

func TestCodexNotInPlanWording(t *testing.T) {
	m := ideCodexMessages["no_plan"]
	if m[0] != "本套餐不含 Codex" || m[1] != "Not in this plan" {
		t.Fatalf("%q", m)
	}
}
