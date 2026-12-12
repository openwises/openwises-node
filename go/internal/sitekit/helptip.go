package sitekit

import (
	"html"
	"strconv"
	"strings"
	"sync/atomic"

	"openwises/platform/internal/i18n"
)

// HelpTip is the site-wide 「?」 tip: a small circled ?
// next to a label; hover, keyboard focus or a tap shows a short explanation.
// Accessible: the button is labelled and points at the tip with
// aria-describedby. Pure CSS (no script); include HelpTipStyle once per page.
// The Desktop app mirrors the same look.
func HelpTip(lang, text string) string {
	id := "owtip" + strconv.FormatInt(tipSeq.Add(1), 36)
	label := "说明"
	if lang != "zh" && lang != "" {
		label = i18n.T(lang, "Explain")
	}
	return `<span class="ow-tip"><button type="button" class="ow-tip-btn" aria-label="` + label + `" aria-describedby="` + id + `">?</button><span class="ow-tip-text" role="tooltip" id="` +
		id + `">` + html.EscapeString(text) + `</span></span>`
}

var tipSeq atomic.Int64

// HelpTipStyle is the one look of the tip (tokens only).
const HelpTipStyle = `<style>.ow-tip{position:relative;display:inline-flex;vertical-align:middle;margin-left:4px}
.ow-tip .ow-tip-btn{display:inline-flex!important;box-shadow:none!important;align-items:center;justify-content:center;width:18px;height:18px;min-height:0;padding:0;border:1px solid var(--openwises-line,#d8e0e7);border-radius:50%;background:transparent!important;color:var(--openwises-muted,#355970)!important;font-size:12px!important;line-height:1;font-weight:600;cursor:help;width:18px!important;height:18px!important;min-height:0!important;padding:0!important}
.ow-tip-text{position:absolute;left:50%;bottom:calc(100% + 8px);transform:translateX(-50%);z-index:40;width:max-content;max-width:min(280px,80vw);padding:8px 12px;border-radius:8px;background:var(--openwises-ink-strong,#12384e);color:#fff;font-size:13px;line-height:1.5;font-weight:400;white-space:normal;text-align:left;display:none;pointer-events:none}
.ow-tip:hover .ow-tip-text,.ow-tip-btn:focus+.ow-tip-text,.ow-tip:focus-within .ow-tip-text{display:block}
@media(max-width:560px){.ow-tip-text{left:auto;right:-8px;transform:none}}</style>`

// HelpTipMore is HelpTip with 「了解更多 ↗」 to the full explanation
// (site-wide rule 2026-11-29: explanations live behind the ? icon, one or
// two short blocks plus a link; no inline help paragraphs).
func HelpTipMore(lang, text, href string) string {
	more := "了解更多"
	if lang != "zh" && lang != "" {
		more = i18n.T(lang, "Learn more")
	}
	link := ` <a class="ow-tip-more" href="` + html.EscapeString(href) + `" target="_blank" rel="noopener">` + more + ` ↗</a>`
	return strings.Replace(HelpTip(lang, text), `</span></span>`, link+`</span></span>`, 1)
}
