package instanceweb

import (
	"context"
	"strings"
)

// 1.0.17 (coordinator 11-23): node e-mails in the 8 site languages. The
// English template is the key into langdata/ui8.json; zh keeps its own text
// path; {name} placeholders are filled after translation.

// mailf translates an English mail template for code and fills {k} with v.
func mailf(code, en string, kv ...string) string {
	s := l8(code, en, en)
	for i := 0; i+1 < len(kv); i += 2 {
		s = strings.ReplaceAll(s, "{"+kv[i]+"}", kv[i+1])
	}
	return s
}

// mailLang is the language for mail to u: the account's own site language
// (ui_lang:<uid>) when it is one of the six over English, else users.lang.
func (a *App) mailLang(ctx context.Context, u map[string]any) string {
	if uid, ok := toInt64(u["id"]); ok {
		if ul := a.UILang(ctx, uid); ul != "" && ul != "zh" && ul != "en" {
			return ul
		}
	}
	return usrULang(u)
}

// siteLangPage maps a site language to the page language users.lang keeps.
func siteLangPage(code string) string {
	if code == "zh" {
		return "zh"
	}
	return "en"
}
