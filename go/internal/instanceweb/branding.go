package instanceweb

import "strings"

// Port of platform/app/branding.py as live on the pilot node (2026-11-08 snapshot
// 8e9c927), product name renamed 2026-11-09 (owner): 「AI智慧平台」 (was 「AI智慧平台」), source word OpenWises. Never apply
// to user data.
// Owner 2026-11-13: the product name is the literal "OpenWises" in every
// language; the old Chinese name is rewritten to it.
const (
	productZH = "OpenWises"
	bareZH    = "AI智慧平台"
)

// chineseBrandSpacing rewrites any old Chinese product name to OpenWises.
func chineseBrandSpacing(text string) string {
	return strings.NewReplacer("「"+bareZH+"」", productZH, bareZH, productZH).Replace(text)
}

func wordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '@' || c == '/'
}

// ChineseProductText mirrors branding.chinese_product_text.
func ChineseProductText(text string) string {
	protected := false
	for _, n := range []string{productSourceWord + " Mail", productSourceWord + "Mail"} {
		if strings.Contains(text, n) {
			protected = true
		}
	}
	if !protected {
		text = strings.ReplaceAll(text, "AI 网关平台", productZH)
		text = strings.ReplaceAll(text, "AI网关平台", productZH)
		// (?<![A-Za-z0-9_@/])OpenWises(?![A-Za-z0-9_@./-])
		const name = productSourceWord
		var b strings.Builder
		for i := 0; i < len(text); {
			if strings.HasPrefix(text[i:], name) {
				end := i + len(name)
				if (i == 0 || !wordByte(text[i-1])) &&
					(end >= len(text) || !(wordByte(text[end]) || text[end] == '.' || text[end] == '-')) {
					b.WriteString(productZH)
					i = end
					continue
				}
			}
			b.WriteByte(text[i])
			i++
		}
		text = b.String()
	}
	return chineseBrandSpacing(text)
}
