package sitekit

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"html"
	"strings"

	"openwises/platform/internal/i18n"
)

// chrome.go — the one header and footer of every OpenWises page (owner
// 2026-11-12: 全站统一页脚/页头). Centre Go pages, the static website
// (rendered into website/*.html by cmd/sitechrome) and every node page
// render the chrome from here; the stylesheet and script come from
// shared/ui/chrome/ (copied into chrome/ by scripts/build_site_chrome.py).
// deploy/site-check/site-check.mjs asserts in a real browser that every
// page carries the same header and footer DOM signature.

//go:embed chrome/site-chrome.css
var chromeCSS string

//go:embed chrome/site-chrome.js
var chromeJS string

//go:embed chrome/design-system.css
var designCSS string

// DesignCSS is the shared design system (tokens + components, light and
// dark): shared/ui/chrome/design-system.css, rules in docs/design-system.md.
func DesignCSS() string { return designCSS }

// DesignHead inlines the design system. Centre pages put it right after
// ChromeHead so it is the last stylesheet and its tokens win.
func DesignHead() string { return `<style data-ow-ds="css">` + designCSS + `</style>` }

// ChromeCSS is the shared header/footer stylesheet.
func ChromeCSS() string { return chromeCSS }

// ChromeJS is the shared header script (appearance button, language label).
func ChromeJS() string { return chromeJS }

// ChromeVersion is the cache key of the static /site-chrome.* files: the
// same sha256(css+js)[:10] that scripts/build_site_chrome.py writes into
// the static pages.
func ChromeVersion() string {
	sum := sha256.Sum256([]byte(chromeCSS + chromeJS))
	return hex.EncodeToString(sum[:])[:10]
}

// ChromeHead is the inline <style> plus the external chrome <script> for a
// Go-rendered page. The script is loaded from /site-chrome.js (same bytes as
// the embedded copy) because the centre CSP has no unsafe-inline for
// scripts: an inline copy never runs, leaving the theme slot empty. Put it
// last in <head> so the chrome rules win over page stylesheets.
func ChromeHead() string {
	return `<style data-ow-chrome="css">` + chromeCSS + `</style><script data-ow-chrome="js" src="/site-chrome.js?v=` + ChromeVersion() + `"></script>`
}

// Chrome describes where a page sits; the markup is the same everywhere.
type Chrome struct {
	// Lang is the page language: "zh" (or "") renders Chinese, "en"
	// English, and every other visible language of i18n/languages.json
	// renders the English text translated through i18n.T.
	Lang string
	// Center is the main site origin for links ("" on the main site
	// itself: same-origin paths).
	Center string
	// LangURL returns the link that switches the page to code (any
	// visible language code); nil uses "?lang=<code>".
	LangURL func(code string) string
	// Account is trusted HTML for the account slot (a signed-in menu);
	// "" renders the sign-in and register links.
	Account string
	// LoginURL and RegisterURL override the default account links
	// (defaults: <Center>/account/login and <Center>/account/register).
	LoginURL, RegisterURL string
}

func (c Chrome) en() bool { return !zhLang(c.Lang) }

func zhLang(lang string) bool { return lang == "" || lang == "zh" || strings.HasPrefix(lang, "zh-") }

// ctr is the escaped centre origin for an href.
func (c Chrome) ctr() string { return html.EscapeString(c.Center) }

func (c Chrome) t(zh, en string) string {
	if c.en() {
		return i18n.T(c.Lang, en)
	}
	return zh
}

// code is the language code the chrome marks as current.
func (c Chrome) code() string {
	if !c.en() {
		return "zh"
	}
	if i18n.Translated(c.Lang) {
		return c.Lang
	}
	return "en"
}

func (c Chrome) langURL(code string) string {
	if c.LangURL != nil {
		return c.LangURL(code)
	}
	return "?lang=" + code
}

// Tagline is the brand line under the wordmark (HTML-escaped; owner
// 2026-11-13: 全球海外 & 国内 AI 分享撮合平台).
func Tagline(lang string) string {
	if lang == "en" {
		return "Overseas &amp; China AI sharing marketplace"
	}
	if i18n.Translated(lang) {
		return html.EscapeString(i18n.T(lang, "Overseas & China AI sharing marketplace"))
	}
	return "全球海外 &amp; 国内 AI 分享撮合平台"
}

// Fixed header destinations.
const (
	NavNetworkZH = "全球节点列表"
	NavNetworkEN = "Global Nodes List"
	NavDesktopZH = "桌面端"
	NavDesktopEN = "Desktop app"
	NavForumZH   = "论坛"
	NavForumEN   = "Forum"
)

// langLinks lists every visible language (i18n/languages.json, menu
// order) by its own name; the current one is marked.
func (c Chrome) langLinks() string {
	cur := c.code()
	var b strings.Builder
	for _, l := range i18n.Visible() {
		b.WriteString(`<a lang="` + i18n.HTMLLang(l.Code) + `" data-lang="` + l.Code + `" href="` + html.EscapeString(c.langURL(l.Code)) +
			`" aria-current="` + map[bool]string{true: "true", false: "false"}[cur == l.Code] + `">` + html.EscapeString(l.Native) + `</a>`)
	}
	return b.String()
}

// LangLabel is the language menu's summary: 中文 for Chinese, else the
// upper-case code (EN, VI, FR, …).
func LangLabel(code string) string {
	if zhLang(code) {
		return "中文"
	}
	return strings.ToUpper(code)
}

// AccountLinks is the signed-out account slot: 登录 and 注册.
func AccountLinks(lang, loginURL, registerURL string) string {
	c := Chrome{Lang: lang}
	return `<a href="` + html.EscapeString(loginURL) + `">` + c.t("登录", "Sign in") + `</a>` +
		`<a href="` + html.EscapeString(registerURL) + `">` + c.t("注册", "Create account") + `</a>`
}

// Header renders the site header.
func (c Chrome) Header() string {
	account := c.Account
	if account == "" {
		login, register := c.LoginURL, c.RegisterURL
		if login == "" {
			login = c.Center + "/account/login"
		}
		if register == "" {
			register = c.Center + "/account/register"
		}
		account = AccountLinks(c.Lang, login, register)
	}
	return c.Notice() + `<header class="ow-chrome" data-ow-chrome="header">` +
		`<a class="owc-brand" href="` + c.ctr() + `/" aria-label="OpenWises"><span class="owc-icon" aria-hidden="true">W</span>` +
		`<span class="owc-text"><span class="owc-word">OpenWises</span><span class="owc-sub">` + Tagline(c.Lang) + `</span></span></a>` +
		// One compact row on a phone (2026-11-28): site-chrome.js mounts
		// the ☰ button and folds the nav into it (no JS = nav as before).
		`<nav class="owc-nav" id="owc-nav" aria-label="` + c.t("网站导航", "Site") + `">` +
		`<a data-ow-nav="network" href="` + c.ctr() + `/network/">` + c.t(NavNetworkZH, NavNetworkEN) + `</a>` +
		`<a data-ow-nav="desktop" href="` + c.ctr() + `/desktop/">` + c.t(NavDesktopZH, NavDesktopEN) + `</a>` +
		`<a data-ow-nav="forum" href="https://forum.openwises.com/">` + c.t(NavForumZH, NavForumEN) + `</a>` +
		`<span class="owc-account" data-ow-nav="account">` + account + `</span>` +
		`<details class="owc-lang" data-ow-nav="lang"><summary aria-label="` + c.t("语言", "Language") + `">` + LangLabel(c.code()) +
		`</summary><span class="site-language-list">` + c.langLinks() + `</span></details>` +
		githubLink("header") +
		`<span class="owc-theme" data-ow-nav="theme"></span>` +
		`</nav></header>`
}

// Footer renders the site footer: home, network, desktop, help, privacy and the
// language menu — the same compact dropdown as the header (current language
// + ▾, -15c1), opening upwards. Nothing else (no admin sign-in, no
// contact line).
func (c Chrome) Footer() string {
	return `<footer class="ow-chrome" data-ow-chrome="footer">` +
		`<nav class="owc-footer-links" aria-label="` + c.t("页脚", "Footer") + `">` +
		`<a href="` + c.ctr() + `/">` + c.t("首页", "Home") + `</a>` +
		`<a href="` + c.ctr() + `/network/">` + c.t(NavNetworkZH, NavNetworkEN) + `</a>` +
		`<a href="` + c.ctr() + `/desktop/">` + c.t(NavDesktopZH, NavDesktopEN) + `</a>` +
		`<a href="` + c.ctr() + `/help">` + c.t("帮助中心", "Help") + `</a>` +
		`<a href="` + c.ctr() + `/terms">` + c.t("使用条款", "Terms") + `</a>` +
		`<a href="` + c.ctr() + `/privacy">` + c.t("隐私政策", "Privacy") + `</a>` +
		githubLink("footer") +
		`</nav><details class="owc-lang owc-footer-lang" data-ow-nav="lang"><summary aria-label="` + c.t("语言", "Language") + `">` + LangLabel(c.code()) +
		`</summary><span class="site-language-list">` + c.langLinks() + `</span></details></footer>`
}

// Page is a minimal complete document in the site chrome, for plain Go
// pages that have no template of their own (error pages, IDE notices).
// title and body are trusted HTML; extraHead goes before the chrome head.
func (c Chrome) Page(title, extraHead, body string) string {
	return `<!doctype html><html lang="` + i18n.HTMLLang(c.code()) + `"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<meta name="robots" content="noindex"><title>` + title + `</title>` +
		`<style>body{margin:0;background:#f6f8f9;color:#12384e;font:15px/1.6 system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif}` +
		`html:is([data-ow-color-scheme=dark],[data-openwises-color-scheme=dark],[data-wpi-color-scheme=dark]) body{background:#0f1c2a;color:#e8f0f8}` +
		`.ow-plain{box-sizing:border-box;width:calc(100% - 32px);max-width:640px;margin:40px auto;min-height:40vh}.ow-plain h1{font-size:22px}</style>` +
		extraHead + ChromeHead() + `</head><body>` + c.Header() + `<main class="ow-plain">` + body + `</main>` + c.Footer() + `</body></html>`
}

// StaticChrome is the chrome of the static website pages: Chinese source
// text (website/site-language.js translates it in place) and ?lang= links
// that website/site-language.js also handles on click.
func StaticChrome() Chrome { return Chrome{Lang: "zh"} }
