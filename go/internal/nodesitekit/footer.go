// Package sitekit ports website/'s shared site furniture: the common
// footer, product branding copy rules, the language negotiation policy and
// the locale string tables. See GO-CUTOVER-GAP-20261104.md.
package sitekit

import _ "embed"

// Footer destinations are pinned by website/test_site_footer.py: these are
// the only hrefs allowed in the shared footer, in this order.
const (
	HomeURL  = "https://openwises.com"
	MailURL  = "mailto:hello@openwises.com"
	AdminURL = "https://dash.openwises.com/"
	// PrivacyURL was added 2026-11-06 with the /privacy page; the
	// Python-era pin list above predates it.
	PrivacyURL = "https://openwises.com/privacy"
)

//go:embed site-footer.css
var footerCSS string

// Stylesheet returns the shared footer stylesheet. Three production copies
// (website/, shared/ui/, platform/app/static/) are byte-identical; this
// embed is taken from the website copy and pinned by md5 in tests.
func Stylesheet() string { return footerCSS }

// Render reproduces website/site_footer.py render() byte for byte. Any
// language other than "en" renders the Chinese variant, matching the
// Python conditional.
func Render(language string) string {
	home := "Home"
	support := "Support"
	contactLead := "Custom & self-hosted solutions — "
	contact := "Contact us"
	admin := "Admin sign in"
	privacy := "Privacy"
	if language != "en" {
		home = "首页"
		support = "技术支持"
		contactLead = "更多客制化、私有化部署，以及全套解决方案，"
		contact = "请联系官方"
		admin = "管理登录"
		privacy = "隐私政策"
	}
	return `<footer class="ow-site-footer"><a class="ow-footer-home" href="` + HomeURL + `" target="_blank" rel="noopener noreferrer">` +
		home +
		`</a><p class="ow-footer-contact"><a href="` + MailURL + `">` + support + `</a> & ` +
		contactLead +
		`<a href="` + MailURL + `"><strong>` + contact + `</strong></a>` +
		`</p><a class="ow-footer-admin" href="` + AdminURL + `" target="_blank" rel="noopener noreferrer">` +
		admin +
		`</a><a class="ow-footer-privacy" href="` + PrivacyURL + `">` +
		privacy +
		`</a><span class="ow-theme-slot"></span></footer>`
}
