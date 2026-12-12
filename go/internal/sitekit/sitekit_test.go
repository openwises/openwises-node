package sitekit

import (
	"crypto/md5"
	"encoding/hex"
	"testing"
)

func TestStylesheetPinned(t *testing.T) {
	sum := md5.Sum([]byte(Stylesheet()))
	if got := hex.EncodeToString(sum[:]); got != "69d5941329008ed34fec330b6f44d02f" {
		t.Errorf("stylesheet md5 %s, want 69d5941329008ed34fec330b6f44d02f (byte copy of website/site-footer.css)", got)
	}
}

func TestProductName(t *testing.T) {
	if ProductName("en") != "OpenWises" {
		t.Error("en product name")
	}
	if ProductName("zh") != "OpenWises" || ProductName("fr") != "OpenWises" {
		t.Error("the product name is the literal OpenWises in every language")
	}
}

func TestChineseBrandSpacing(t *testing.T) {
	cases := map[string]string{
		"平台 AI智慧平台 团队":       "平台 OpenWises 团队",
		"平台「AI智慧平台」 团队":      "平台OpenWises 团队",
		"hello AI智慧平台 world": "hello OpenWises world",
		"AI智慧平台":             "OpenWises",
		"无关文本":               "无关文本",
	}
	for in, want := range cases {
		if got := ChineseBrandSpacing(in); got != want {
			t.Errorf("ChineseBrandSpacing(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestChineseProductText(t *testing.T) {
	cases := map[string]string{
		"AI 网关平台":           "OpenWises",
		"AI网关平台":            "OpenWises",
		"邮箱 OpenWises 好":    "邮箱 OpenWises 好",
		"OpenWises Mail 介绍": "OpenWises Mail 介绍",
		"访问 xOpenWises 站点":  "访问 xOpenWises 站点",
		"见 OpenWises/文档":    "见 OpenWises/文档",
	}
	for in, want := range cases {
		if got := ChineseProductText(in); got != want {
			t.Errorf("ChineseProductText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNegotiateLanguage(t *testing.T) {
	cases := []struct {
		cookie, header, want string
	}{
		{"zh", "en-US", "zh"}, // explicit preference wins
		{"en", "zh-CN", "en"}, // explicit preference wins
		{"fr", "zh-CN", "fr"}, // -15l: every visible language is a valid cookie
		{"lo", "zh-CN", "zh"}, // hidden language cookie ignored
		{"xx", "zh-CN", "zh"}, // unsupported cookie ignored
		{"", "en-US,en;q=0.9", "en"},
		{"", "zh-CN,zh;q=0.9", "zh"},
		{"", "fr-FR,fr;q=0.9", "fr"},
		{"", "pt-BR,pt;q=0.9", "en"}, // nothing supported -> English
		{"", "en;q=0.5,zh;q=0.9", "zh"},
		{"", "zh;q=0.9,en;q=0.9", "zh"}, // tie -> earliest
		{"", "zh;q=2,en", "en"},         // out-of-range q skipped
		{"", "zh;q=abc,en", "en"},       // unparsable q skipped
		{"", "zh-Hans-CN", "zh"},
		{"", "zh-TW", "en"}, // not in the rendered-language whitelist
		{"", "", "en"},
		{"", "EN-us", "en"},
	}
	for _, c := range cases {
		if got := NegotiateLanguage(c.cookie, c.header); got != c.want {
			t.Errorf("NegotiateLanguage(%q, %q) = %q, want %q", c.cookie, c.header, got, c.want)
		}
	}
}

// The administrator plane keeps the zh/en-only negotiation.
func TestNegotiateBaseLanguage(t *testing.T) {
	for _, c := range [][3]string{{"fr", "zh-CN", "zh"}, {"", "fr-FR,fr;q=0.9", "en"}, {"", "fr,zh;q=0.5", "zh"}, {"en", "zh", "en"}} {
		if got := NegotiateBaseLanguage(c[0], c[1]); got != c[2] {
			t.Errorf("NegotiateBaseLanguage(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestLocalizer(t *testing.T) {
	l, err := NewLocalizer()
	if err != nil {
		t.Fatal(err)
	}
	const zhKey = "GitHub需要已验证的主邮箱。"
	const enVal = "GitHub requires a verified primary email."
	if got := l.T("en", zhKey); got != enVal {
		t.Errorf("T(en) = %q, want %q", got, enVal)
	}
	if got := l.T("zh", enVal); got != zhKey {
		t.Errorf("T(zh) = %q, want %q", got, zhKey)
	}
	if got := l.T("en", "未收录的字符串"); got != "未收录的字符串" {
		t.Errorf("T passthrough = %q", got)
	}
	if len(l.en) == 0 || len(l.zh) == 0 {
		t.Error("localizer tables must not be empty")
	}
}
