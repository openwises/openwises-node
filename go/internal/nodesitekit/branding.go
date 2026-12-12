package sitekit

import "strings"

// Static product copy, ported from website/branding.py. Never apply these
// functions to user data or whole HTML documents.
// Owner 2026-11-13: the product name is the literal "OpenWises" in every
// language; the old Chinese name 「AI智慧平台」 is rewritten to it.
const (
	ProductZH = "OpenWises"
	ProductEN = "OpenWises"
)

const bareBrand = "AI智慧平台"

// ProductName mirrors branding.product_name: English only for lang "en".
func ProductName(lang string) string {
	if lang == "en" {
		return ProductEN
	}
	return ProductZH
}

// ChineseBrandSpacing rewrites any old Chinese product name to the
// literal OpenWises (owner 2026-11-13). Spacing around it is left as is.
func ChineseBrandSpacing(text string) string {
	return strings.NewReplacer("「"+bareBrand+"」", ProductZH, bareBrand, ProductZH).Replace(text)
}

var protectedProductNames = []string{"OpenWises Mail", "OpenWisesMail"}

func isOpenWisesLeadByte(c byte) bool {
	// [A-Za-z0-9_@/]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '@' || c == '/'
}

func isOpenWisesTrailByte(c byte) bool {
	// [A-Za-z0-9_@./-]
	return isOpenWisesLeadByte(c) || c == '.' || c == '-'
}

// replaceStandaloneOpenWises mirrors the Python regex
// (?<![A-Za-z0-9_@/])OpenWises(?![A-Za-z0-9_@./-]) with a manual scan.
// Class checks are byte-based: every class member is ASCII, and a
// multi-byte rune adjacent to the match is never a class member, exactly
// as in Python.
func replaceStandaloneOpenWises(text string) string {
	const name = "OpenWises"
	var b strings.Builder
	for i := 0; i < len(text); {
		if strings.HasPrefix(text[i:], name) {
			prevOK := i == 0 || !isOpenWisesLeadByte(text[i-1])
			end := i + len(name)
			nextOK := end >= len(text) || !isOpenWisesTrailByte(text[end])
			if prevOK && nextOK {
				b.WriteString(ProductZH)
				i = end
				continue
			}
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

// ChineseProductText mirrors branding.chinese_product_text.
func ChineseProductText(text string) string {
	protected := false
	for _, name := range protectedProductNames {
		if strings.Contains(text, name) {
			protected = true
			break
		}
	}
	if !protected {
		text = strings.ReplaceAll(text, "AI 网关平台", ProductZH)
		text = strings.ReplaceAll(text, "AI网关平台", ProductZH)
		text = replaceStandaloneOpenWises(text)
	}
	return ChineseBrandSpacing(text)
}
