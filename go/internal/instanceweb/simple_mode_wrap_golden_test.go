package instanceweb

// The invite-only switch label wraps instead of widening the page (site
// check 2026-11-14: sideways scroll at 768 on /admin/settings/login).
func init() {
	for _, f := range []string{"golden_adm.json", "golden_ops.json"} {
		goldenDivergences[f] = append(goldenDivergences[f], [2]string{`<button class="btn btn-secondary">Use invite-only`, `<button class="btn btn-secondary" style="white-space:normal;max-width:100%;height:auto;text-align:left">Use invite-only`},
			[2]string{`<button class="btn btn-secondary">使用邀请开通`, `<button class="btn btn-secondary" style="white-space:normal;max-width:100%;height:auto;text-align:left">使用邀请开通`})
	}
}
