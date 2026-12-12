package ide

import "testing"

func TestCodeServerLocale(t *testing.T) {
	for lang, want := range map[string]string{"zh": "zh-cn", "zh-CN": "zh-cn", "": "zh-cn", "en": "en", "fr": "en", " ZH ": "zh-cn"} {
		if got := codeServerLocale(lang); got != want {
			t.Errorf("%q: %s", lang, got)
		}
	}
}
