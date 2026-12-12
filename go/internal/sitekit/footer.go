// Package sitekit ports website/'s shared site furniture: the common
// header and footer (chrome.go), product branding copy rules, the language
// negotiation policy and the locale string tables. See
// GO-CUTOVER-GAP-20261104.md.
package sitekit

import _ "embed"

// Footer destinations on the main site (owner 2026-11-12: home, network,
// desktop, privacy and the language links; no admin sign-in, no contact
// line).
const (
	HomeURL    = "https://openwises.com"
	PrivacyURL = "https://openwises.com/privacy"
	// HelpURL is the help centre (2026-11-13).
	HelpURL = "https://openwises.com/help"
)

//go:embed site-footer.css
var footerCSS string

// Stylesheet returns the legacy footer stylesheet: a byte copy of
// website/site-footer.css, still linked by older pages. The chrome footer
// is styled by ChromeCSS.
func Stylesheet() string { return footerCSS }

// Render returns the shared footer of a main-site page (same-origin
// links) in language (Chrome.Lang rules).
func Render(language string) string { return Chrome{Lang: language}.Footer() }
