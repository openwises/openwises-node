package directory

import "strings"

// precheck.go — 「购买前检测」 (Kris 2026-11-23) on the node page and the
// checkout confirm step: /network/precheck.js times six /healthz
// fetches from the browser and holds 购买 until it is done or skipped.
// Rendered hidden; the script shows it (no script: nothing is held).

// PrecheckJSPath serves the script (portal).
const PrecheckJSPath = "/network/precheck.js"

// PrecheckHTML is the check box for target; gate is the CSS selector of
// the buttons the script holds until the check ends. -15x: target is the
// centre probe path (/n/<no>/probe, data-probe; the script resolves the
// node URL at run time, no host in the page); a bare host (legacy node
// without a number) still renders data-domain.
func PrecheckHTML(target string, en bool, gate string) string {
	title, skip, hint, lang := "购买前检测", "跳过", "用桌面端检测更准，可自动选最快线路 ↗", "zh"
	if en {
		title, skip, hint, lang = "Pre-purchase check", "Skip", "The desktop app measures more accurately and picks the fastest route automatically ↗", "en"
	}
	return `<style>.precheck{font-size:14px}.precheck p{margin:4px 0}.precheck-skip{font:inherit;background:none;border:0;padding:0 4px;min-height:0;width:auto;color:var(--openwises-link,#0871b2);cursor:pointer;box-shadow:none}.precheck[data-precheck-level=good] [data-precheck-status]{color:var(--openwises-good);font-weight:600}.precheck[data-precheck-level=fair] [data-precheck-status]{color:var(--openwises-fair);font-weight:600}.precheck[data-precheck-level=bad] [data-precheck-status]{color:var(--openwises-slow);font-weight:600}.precheck-line{color:var(--openwises-muted-soft,#67718a)}.precheck-wait{cursor:progress}.precheck.is-running [data-precheck-status]::before{content:\"\";display:inline-block;width:10px;height:10px;margin-right:6px;border:2px solid var(--openwises-border);border-top-color:var(--openwises-link);border-radius:50%;vertical-align:-1px;animation:ow-spin .8s linear infinite}@keyframes ow-spin{to{transform:rotate(360deg)}}.precheck-details summary{cursor:pointer;color:var(--openwises-muted);font-size:13px}.precheck-hint a{color:var(--openwises-link,#0871b2)}</style>` +
		`<div class="precheck ow-card ow-card--panel" data-precheck ` + precheckTarget(target) + ` data-lang="` + lang + `" data-gate="` + esc(gate) + `" aria-live="polite" hidden>` +
		`<p><b data-precheck-title>` + title + `</b> · <span data-precheck-status></span> <button type="button" class="precheck-skip ow-link" data-precheck-skip>` + skip + `</button></p>` +
		`<details class="precheck-details" data-precheck-details hidden><summary>` + map[bool]string{true: "Details", false: "详情"}[en] + `</summary><p class="precheck-line" data-precheck-line hidden></p><p data-precheck-reason hidden></p></details>` +
		`<p class="precheck-hint"><a href="/desktop/" target="_blank" rel="noopener">` + hint + `</a></p></div>` +
		`<script src="` + PrecheckJSPath + `?v=20261129c" defer></script>`
}

// PrecheckFor is PrecheckHTML in any page language (the script carries
// the texts of every visible language) and with an advisory gate
// ("none": Buy is never held, Kris 2026-11-29).
func PrecheckFor(target, lang, gate string) string {
	out := PrecheckHTML(target, lang == "en", gate)
	if lang != "zh" && lang != "en" && lang != "" {
		out = strings.Replace(out, `data-lang="en"`, `data-lang="`+esc(lang)+`"`, 1)
	}
	return out
}

func precheckTarget(target string) string {
	if strings.HasPrefix(target, "/") {
		return `data-probe="` + esc(target) + `"`
	}
	return `data-domain="` + esc(target) + `"`
}
