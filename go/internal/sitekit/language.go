package sitekit

import (
	"net/http"
	"strconv"
	"strings"

	"openwises/platform/internal/i18n"
)

// RequestLanguage is the customer plane's page-language rule: a GET
// ?lang=<code> first (any visible language of i18n/languages.json), then
// the "lang" cookie, then Accept-Language (NegotiateLanguage). explicit
// is the ?lang value when it decided the language ("" otherwise);
// callers persist it to the cookie. Page code that only knows zh and en
// renders i18n.Base(lang) and translates the rest (i18n.Writer).
func RequestLanguage(r *http.Request) (lang, explicit string) {
	if r.Method == http.MethodGet {
		if q := i18n.Normalize(r.URL.Query().Get("lang")); q != "" && q == r.URL.Query().Get("lang") {
			return q, q
		}
	}
	cookie := ""
	if c, err := r.Cookie("lang"); err == nil {
		cookie = c.Value
	}
	return NegotiateLanguage(cookie, r.Header.Get("Accept-Language")), ""
}

// LanguageCookie is the Set-Cookie value persisting an explicit
// ?lang choice (the customer plane's one-year preference cookie).
func LanguageCookie(lang string) string {
	return "lang=" + lang + "; Path=/; Secure; SameSite=Lax; Max-Age=31536000"
}

// NegotiateLanguage is the customer plane's choice without ?lang: an
// explicit cookie preference (any visible language) wins; otherwise the
// browser's Accept-Language is negotiated among the visible languages
// (zh only for Simplified Chinese tags); else English. cookieValue is the
// raw "lang" cookie value, "" when absent.
func NegotiateLanguage(cookieValue, acceptLanguage string) string {
	if c := i18n.Normalize(cookieValue); c != "" && c == cookieValue {
		return c
	}
	if l := i18n.NegotiateAccept(acceptLanguage); l != "" {
		return l
	}
	return "en"
}

// NegotiateBaseLanguage is the zh/en-only negotiation the administrator
// plane keeps (it renders only zh and en): it ports website/
// language_policy.py get_lang (itself generated from platform/app/
// i18n.py:get_lang): an explicit zh/en cookie wins; otherwise
// Accept-Language is negotiated among zh and en; else English.
func NegotiateBaseLanguage(cookieValue, acceptLanguage string) string {
	if cookieValue == "zh" || cookieValue == "en" {
		return cookieValue
	}
	header := acceptLanguage
	if len(header) > 4096 {
		header = header[:4096]
	}
	found := false
	bestNegQ := 0.0
	bestIndex := 0
	bestLang := ""
	for index, item := range strings.Split(header, ",") {
		parts := strings.Split(item, ";")
		tag := strings.ToLower(strings.TrimSpace(parts[0]))
		quality := 1.0
		valid := true
		for _, parameter := range parts[1:] {
			key, value, hasSep := strings.Cut(strings.TrimSpace(parameter), "=")
			if hasSep && strings.ToLower(key) == "q" {
				q, err := strconv.ParseFloat(value, 64)
				if err != nil {
					valid = false
					break
				}
				quality = q
			}
		}
		if !valid || !(quality > 0 && quality <= 1) {
			continue
		}
		var lang string
		switch {
		case tag == "en" || strings.HasPrefix(tag, "en-"):
			lang = "en"
		case isSupportedZhTag(tag):
			lang = "zh"
		default:
			continue
		}
		negQ := -quality
		if !found || negQ < bestNegQ || (negQ == bestNegQ && index < bestIndex) {
			found, bestNegQ, bestIndex, bestLang = true, negQ, index, lang
		}
	}
	if !found {
		return "en"
	}
	return bestLang
}

func isSupportedZhTag(tag string) bool {
	switch tag {
	case "zh", "zh-cn", "zh-sg", "zh-hans", "zh-hans-cn", "zh-hans-sg":
		return true
	}
	return false
}
