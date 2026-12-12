package instanceweb

// 8-language node pages (node 1.0.16, every surface speaks
// Desktop's languages, i18n/languages.json; terms from i18n/glossary.json).
// The node pages were written as zh/en pairs: `l8 "English" "中文"` keeps
// that pair and adds the other six languages from langdata/ui8.json, keyed
// by the English text. The language is the user's exact site language
// (ui_lang, from the openwises.com sign-in) and falls back to the zh/en
// page language, then English.

import (
	"encoding/json"
	"sync"
)

var (
	ui8Once sync.Once
	ui8     map[string]map[string]string
)

func ui8Table() map[string]map[string]string {
	ui8Once.Do(func() {
		var d struct {
			Strings map[string]map[string]string `json:"strings"`
		}
		if raw, err := langFS.ReadFile("langdata/ui8.json"); err == nil {
			_ = json.Unmarshal(raw, &d)
		}
		ui8 = d.Strings
		if ui8 == nil {
			ui8 = map[string]map[string]string{}
		}
	})
	return ui8
}

// l8 returns the text for lang: zh -> zh, en (or unknown) -> en, the
// other site languages from the table (English when missing).
func l8(lang, en, zh string) string {
	switch lang {
	case "zh":
		return zh
	case "", "en":
		return en
	}
	if t, ok := ui8Table()[en][lang]; ok && t != "" {
		return t
	}
	return en
}

// siteLangNames: each site language in its own words (help-panel tabs).
var siteLangNames = map[string]string{
	"en": "English", "zh": "中文", "vi": "Tiếng Việt", "fr": "Français",
	"de": "Deutsch", "es": "Español", "id": "Bahasa Indonesia", "th": "ไทย",
}
