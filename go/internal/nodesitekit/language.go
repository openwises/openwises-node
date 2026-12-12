package sitekit

import (
	"strconv"
	"strings"
)

// NegotiateLanguage ports website/language_policy.py get_lang (itself
// generated from platform/app/i18n.py:get_lang): an explicit cookie
// preference wins; otherwise the browser's Accept-Language is negotiated
// among the languages this deployment actually renders; else English.
// cookieValue is the raw "lang" cookie value, "" when absent.
func NegotiateLanguage(cookieValue, acceptLanguage string) string {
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
