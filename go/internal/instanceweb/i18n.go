package instanceweb

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"openwises/platform/internal/i18n"
	"strconv"
	"strings"
)

// Language registry and translations, ported from platform/app/i18n.py.
//
// Data-driven: langdata/languages.json is the registry (order = topbar
// switcher order; the first entry is the /lang/{code} fallback and the
// source language whose keys are the template strings), and
// langdata/<code>.json holds one translation table per non-source
// language. Both are exported from the Python module by
// go/fixtures/generate_instanceweb_golden.py, so the Python dictionaries
// stay the single source until Python is retired.
//
// Lookup t(key, lang): source language -> branded key (Python returns
// chinese_product_text(key)); any other language -> its table, then the
// English table (missing translations fall back to English), then the
// key itself. For the two shipped languages this is exactly Python's
// behaviour; the English fallback only matters once a third language is
// registered.

//go:embed langdata/*.json
var langFS embed.FS

// Language is one registry entry.
type Language struct {
	Code  string `json:"code"`
	Label string `json:"label"` // short label: the menu summary ("中文", "EN")
	// Name is the entry inside the language menu ("中文", "English");
	// empty falls back to Label.
	Name string `json:"name,omitempty"`
	// Accept-Language negotiation: exact tags (lower-case) and tag
	// prefixes (e.g. "en-") that select this language.
	Tags     []string `json:"tags"`
	Prefixes []string `json:"prefixes"`
}

// Translator holds the registry and tables.
type Translator struct {
	Languages []Language
	tables    map[string]map[string]string
	aliases   map[string]string
	fallback  string // default when nothing negotiates ("en")
}

type registryFile struct {
	Languages []Language        `json:"languages"`
	Aliases   map[string]string `json:"aliases"`
	Default   string            `json:"default"`
}

// LoadTranslator reads the embedded registry and tables.
func LoadTranslator() (*Translator, error) {
	raw, err := langFS.ReadFile("langdata/languages.json")
	if err != nil {
		return nil, err
	}
	var reg registryFile
	if err := json.Unmarshal(raw, &reg); err != nil {
		return nil, fmt.Errorf("languages.json: %w", err)
	}
	if len(reg.Languages) == 0 {
		return nil, fmt.Errorf("languages.json: empty registry")
	}
	t := &Translator{Languages: reg.Languages, tables: map[string]map[string]string{},
		aliases: reg.Aliases, fallback: reg.Default}
	for _, l := range reg.Languages[1:] {
		raw, err := langFS.ReadFile("langdata/" + l.Code + ".json")
		if err != nil {
			return nil, fmt.Errorf("translations for %s: %w", l.Code, err)
		}
		table := map[string]string{}
		if err := json.Unmarshal(raw, &table); err != nil {
			return nil, fmt.Errorf("%s.json: %w", l.Code, err)
		}
		t.tables[l.Code] = table
	}
	return t, nil
}

func (t *Translator) source() string { return t.Languages[0].Code }

// Known reports whether code is registered.
func (t *Translator) Known(code string) bool {
	for _, l := range t.Languages {
		if l.Code == code {
			return true
		}
	}
	return false
}

// T mirrors i18n.t.
func (t *Translator) T(key, lang string) string {
	if key == "" {
		return key
	}
	if a, ok := t.aliases[key]; ok {
		key = a
	}
	if lang == t.source() || !t.Known(lang) && lang != "en" {
		// Python: any lang other than "en" renders the source text.
		return ChineseProductText(key)
	}
	if v, ok := t.tables[lang][key]; ok {
		return v
	}
	if v, ok := t.tables["en"][key]; ok {
		return v
	}
	return key
}

// Tr mirrors web.tr: translate then str.format(**params) when params are
// given (format errors leave the translated template unchanged).
func (t *Translator) Tr(lang, key string, params map[string]string) string {
	msg := t.T(key, lang)
	if len(params) == 0 {
		return msg
	}
	out, ok := pyFormatNamed(msg, params)
	if !ok {
		return msg
	}
	return out
}

// pyFormatNamed supports the {name} subset of str.format used by
// I18nErrorMixin messages; "{{"/"}}" escapes are honoured.
func pyFormatNamed(s string, params map[string]string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '{' {
			if i+1 < len(s) && s[i+1] == '{' {
				b.WriteByte('{')
				i++
				continue
			}
			j := strings.IndexByte(s[i:], '}')
			if j < 0 {
				return "", false
			}
			v, ok := params[s[i+1:i+j]]
			if !ok {
				return "", false
			}
			b.WriteString(v)
			i += j
			continue
		}
		if c == '}' {
			if i+1 < len(s) && s[i+1] == '}' {
				b.WriteByte('}')
				i++
				continue
			}
			return "", false
		}
		b.WriteByte(c)
	}
	return b.String(), true
}

// GetLang mirrors i18n.get_lang: an explicit registered "lang" cookie
// wins; otherwise the best-quality supported Accept-Language tag (ties
// broken by order); otherwise the registry default ("en").
func (t *Translator) GetLang(r *http.Request) string {
	// ?lang=zh|en wins, like the centre (it is also kept as the cookie,
	// App.ServeHTTP), so a link or redirect can carry the language.
	if q := r.URL.Query().Get("lang"); q != "" && t.Known(q) {
		return q
	}
	if c, err := r.Cookie("lang"); err == nil {
		if t.Known(c.Value) {
			return c.Value
		}
		// 1.0.33: the shared openwises.com cookie may name another site
		// language (vi fr de es id th): the node's zh/en text is English.
		if SiteLanguage(c.Value) && t.Known("en") {
			return "en"
		}
	}
	// 1.0.35: explicit choice (cookies above), then the
	// browser's Accept-Language among the 8 site languages, then English.
	if l := i18n.NegotiateAccept(r.Header.Get("Accept-Language")); l != "" {
		if t.Known(l) {
			return l
		}
		if SiteLanguage(l) && t.Known("en") {
			return "en"
		}
	}
	header := r.Header.Get("Accept-Language")
	if len(header) > 4096 {
		header = header[:4096]
	}
	best, bestQ, found := "", 0.0, false
	for _, item := range strings.Split(header, ",") {
		parts := strings.Split(strings.TrimSpace(item), ";")
		tag := strings.ToLower(strings.TrimSpace(parts[0]))
		q := 1.0
		bad := false
		for _, p := range parts[1:] {
			k, v, sep := strings.Cut(strings.TrimSpace(p), "=")
			if sep && strings.ToLower(k) == "q" {
				f, err := parsePyFloat(v)
				if err != nil {
					bad = true
					break
				}
				q = f
			}
		}
		if bad || !(q > 0 && q <= 1) {
			continue
		}
		lang := t.negotiate(tag)
		if lang == "" {
			continue
		}
		// min((-q, index, lang)): highest q, earliest index wins.
		if !found || q > bestQ {
			best, bestQ, found = lang, q, true
		}
	}
	if found {
		return best
	}
	return t.fallback
}

func (t *Translator) negotiate(tag string) string {
	for _, l := range t.Languages {
		for _, x := range l.Tags {
			if tag == x {
				return l.Code
			}
		}
		for _, p := range l.Prefixes {
			if strings.HasPrefix(tag, p) {
				return l.Code
			}
		}
	}
	return ""
}

// parsePyFloat accepts what Python float() accepts for q-values
// (surrounding whitespace, underscores between digits, inf/nan words).
func parsePyFloat(s string) (float64, error) {
	s = strings.TrimSpace(s)
	low := strings.ToLower(strings.TrimLeft(s, "+-"))
	switch low {
	case "inf", "infinity", "nan":
		return strconv.ParseFloat(s, 64)
	}
	if strings.Contains(s, "_") {
		if strings.HasPrefix(s, "_") || strings.HasSuffix(s, "_") || strings.Contains(s, "__") {
			return 0, fmt.Errorf("bad float")
		}
		s = strings.ReplaceAll(s, "_", "")
	}
	if strings.ContainsAny(s, "xXpP") || s == "" {
		return 0, fmt.Errorf("bad float")
	}
	return strconv.ParseFloat(s, 64)
}
