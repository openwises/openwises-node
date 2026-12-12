// Package i18n is the centre's language registry and catalog lookup
// (release -15l: every customer surface speaks Desktop's language
// set, English is the fallback).
//
// languages.json and catalog/*.json are copies of i18n/languages.json and
// i18n/catalog/*.json at the repository root (go:embed cannot leave the
// package); TestRepositoryCopies fails when they differ.
//
// The page code renders zh or en exactly as before. For every other
// visible language the English page is rendered and translated: T looks
// one English string up, TranslateHTML translates a whole English
// document text node by text node (html.go), and Writer does that for an
// HTTP response.
package i18n

import (
	"embed"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed languages.json catalog/*.json
var files embed.FS

// Language is one entry of languages.json.
type Language struct {
	Code    string `json:"code"`
	Native  string `json:"native"`
	Order   int    `json:"order"`
	Visible bool   `json:"visible"`
}

type registry struct {
	Version   int        `json:"version"`
	Fallback  string     `json:"fallback"`
	Languages []Language `json:"languages"`
}

var (
	regOnce sync.Once
	reg     registry
)

func load() registry {
	regOnce.Do(func() {
		raw, err := files.ReadFile("languages.json")
		if err == nil {
			err = json.Unmarshal(raw, &reg)
		}
		if err != nil || len(reg.Languages) == 0 {
			reg = registry{Version: 1, Fallback: "en", Languages: []Language{
				{Code: "en", Native: "English", Order: 1, Visible: true},
				{Code: "zh", Native: "中文", Order: 2, Visible: true},
			}}
		}
		sort.SliceStable(reg.Languages, func(i, j int) bool { return reg.Languages[i].Order < reg.Languages[j].Order })
	})
	return reg
}

// Fallback is the language every missing text falls back to ("en").
func Fallback() string { return load().Fallback }

// Visible lists the languages a visitor can pick, in menu order.
func Visible() []Language {
	var out []Language
	for _, l := range load().Languages {
		if l.Visible {
			out = append(out, l)
		}
	}
	return out
}

// Codes lists the visible language codes in menu order.
func Codes() []string {
	var out []string
	for _, l := range Visible() {
		out = append(out, l.Code)
	}
	return out
}

// Native is the language's own name ("" when unknown).
func Native(code string) string {
	for _, l := range load().Languages {
		if l.Code == code {
			return l.Native
		}
	}
	return ""
}

// Normalize returns code when it is a visible language, else "".
func Normalize(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	for _, l := range load().Languages {
		if l.Code == code && l.Visible {
			return code
		}
	}
	return ""
}

// Base is the language the page code renders: "zh" for Chinese, "en"
// for English and every translated language.
func Base(code string) string {
	if code == "zh" {
		return "zh"
	}
	return "en"
}

// Translated reports whether code is rendered as English and then
// translated (a visible language other than zh and en).
func Translated(code string) bool {
	return code != "zh" && code != "en" && Normalize(code) != ""
}

// HTMLLang is the <html lang> / Content-Language value of a code.
func HTMLLang(code string) string {
	switch code {
	case "zh":
		return "zh-CN"
	case "":
		return "en"
	}
	return code
}

// TagLanguage maps one Accept-Language / navigator tag to a visible
// code ("" when none): zh only for Simplified Chinese tags (as before),
// every other language by its primary subtag.
func TagLanguage(tag string) string {
	tag = strings.ToLower(strings.TrimSpace(tag))
	switch tag {
	case "zh", "zh-cn", "zh-sg", "zh-hans", "zh-hans-cn", "zh-hans-sg":
		return "zh"
	}
	primary, _, _ := strings.Cut(tag, "-")
	if primary == "zh" {
		return ""
	}
	return Normalize(primary)
}

// NegotiateAccept picks the best visible language of an Accept-Language
// header (highest q, first wins on ties), "" when none matches.
func NegotiateAccept(header string) string {
	if len(header) > 4096 {
		header = header[:4096]
	}
	found, bestQ, best := false, 0.0, ""
	for _, item := range strings.Split(header, ",") {
		parts := strings.Split(item, ";")
		quality, valid := 1.0, true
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
		lang := TagLanguage(parts[0])
		if lang == "" {
			continue
		}
		if !found || quality > bestQ {
			found, bestQ, best = true, quality, lang
		}
	}
	return best
}

// ---------------------------------------------------------------- catalogs

type catalog struct {
	// strict: whole strings only (exact or whitespace-normalised, an arrow or
	// punctuation affix around a whole entry); never part by part or by
	// {n} pattern, so a label is fully translated or fully English (admin
	// pages, batch 6).
	strict   bool
	exact    map[string]string
	norm     map[string]string
	patterns []pattern
}

type pattern struct {
	re     *regexp.Regexp
	prefix string // literal text before the first placeholder
	to     string
	slots  []int // placeholder numbers in capture order
	spans  bool  // the literal text holds a separator ("; ", " · ", " / ", " | ")
}

var (
	catMu    sync.Mutex
	catalog_ = map[string]*catalog{}
)

var spaceRe = regexp.MustCompile(`\s+`)

var slotRe = regexp.MustCompile(`\{([0-9]+)\}`)

func collapse(s string) string {
	s = strings.TrimSpace(s)
	if !strings.ContainsAny(s, "\t\n\r\v\f") && !strings.Contains(s, "  ") {
		return s
	}
	return spaceRe.ReplaceAllString(s, " ")
}

// Catalog returns the raw English → translation table of lang (nil for
// zh, en and unknown codes). The map must not be modified.
func Catalog(lang string) map[string]string {
	if c := get(lang); c != nil {
		return c.exact
	}
	return nil
}

func get(lang string) *catalog {
	if !Translated(lang) {
		return nil
	}
	catMu.Lock()
	defer catMu.Unlock()
	if c, ok := catalog_[lang]; ok {
		return c
	}
	c := &catalog{exact: map[string]string{}, norm: map[string]string{}}
	if raw, err := files.ReadFile("catalog/" + lang + ".json"); err == nil {
		_ = json.Unmarshal(raw, &c.exact)
	}
	for en, to := range c.exact {
		if to == "" {
			delete(c.exact, en)
			continue
		}
		c.norm[collapse(en)] = to
		if slotRe.MatchString(en) {
			if p, ok := compilePattern(en, to); ok {
				c.patterns = append(c.patterns, p)
			}
		}
	}
	// Longest literal first: the most specific pattern wins.
	sort.Slice(c.patterns, func(i, j int) bool {
		li, lj := len(slotRe.ReplaceAllString(c.patterns[i].re.String(), "")), len(slotRe.ReplaceAllString(c.patterns[j].re.String(), ""))
		if li != lj {
			return li > lj
		}
		return c.patterns[i].re.String() < c.patterns[j].re.String()
	})
	catalog_[lang] = c
	return c
}

func compilePattern(en, to string) (pattern, bool) {
	en = collapse(en)
	locs := slotRe.FindAllStringSubmatchIndex(en, -1)
	var b strings.Builder
	b.WriteString(`^`)
	last := 0
	var slots []int
	for _, l := range locs {
		b.WriteString(regexp.QuoteMeta(en[last:l[0]]))
		b.WriteString(`(.+?)`)
		n, _ := strconv.Atoi(en[l[2]:l[3]])
		slots = append(slots, n)
		last = l[1]
	}
	b.WriteString(regexp.QuoteMeta(en[last:]))
	b.WriteString(`$`)
	literal := slotRe.ReplaceAllString(en, "")
	if strings.TrimSpace(literal) == "" {
		return pattern{}, false // a bare placeholder would match anything
	}
	re, err := regexp.Compile(b.String())
	if err != nil {
		return pattern{}, false
	}
	spans := false
	for _, sep := range []string{"; ", " · ", " / ", " | "} {
		if strings.Contains(literal, sep) {
			spans = true
		}
	}
	return pattern{re: re, prefix: en[:locs[0][0]], to: to, slots: slots, spans: spans}, true
}

// T translates one English UI string into lang; English (unchanged) when
// lang is zh/en/unknown or the catalog has no translation.
func T(lang, english string) string {
	c := get(lang)
	if c == nil {
		return english
	}
	if out, ok := c.lookup(english, 0); ok {
		return out
	}
	return english
}

// Tf is T for a string with {name} placeholders: the English template is
// translated first, then each {name} is replaced by vars[name].
func Tf(lang, english string, vars map[string]string) string {
	out := T(lang, english)
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{"+k+"}", v)
	}
	return out
}

// Has reports whether lang's catalog translates english (exactly, or
// through a pattern / the affix rules).
func Has(lang, english string) bool {
	c := get(lang)
	if c == nil {
		return false
	}
	_, ok := c.lookup(english, 0)
	return ok
}

var affixes = []struct{ prefix, suffix string }{
	{"", " →"}, {"", " ↗"}, {"← ", ""}, {"", "→"}, {"", "↗"},
	{"", ":"}, {"", "："}, {"", " ·"}, {"· ", ""}, {"", "…"}, {"", "."},
	{"(", ")"}, {"（", "）"}, {"「", "」"}, {"\"", "\""},
}

// lookup translates s: exact, whitespace-normalized, then without a
// leading/trailing arrow or punctuation, then part by part around " · ",
// then by pattern. ok=false when nothing matched.
func (c *catalog) lookup(s string, depth int) (string, bool) {
	if out, ok := c.exact[s]; ok {
		return out, true
	}
	k := collapse(s)
	if k == "" {
		return s, false
	}
	if out, ok := c.norm[k]; ok {
		return out, true
	}
	if depth > 3 {
		return s, false
	}
	if c.strict {
		for _, a := range affixes {
			if len(k) > len(a.prefix)+len(a.suffix) && strings.HasPrefix(k, a.prefix) && strings.HasSuffix(k, a.suffix) {
				core := k[len(a.prefix) : len(k)-len(a.suffix)]
				if out, ok := c.lookup(core, depth+1); ok {
					return a.prefix + out + a.suffix, true
				}
			}
		}
		// A whole-string {n} pattern whose slots hold only numbers or
		// data ("3 nodes (with 5 paid seats now) …") is still a whole
		// entry: nothing in it stays half English.
		if out, ok := c.dataPattern(k); ok {
			return out, true
		}
		return s, false
	}
	// A {n} pattern whose own text spans a separator or ends the sentence
	// (「{0}, with sudo; {1}; can reach openwises.com. …」) is tried on the
	// whole string first, before the affix and part-by-part rules split it
	// (ds2 review: those came out half English).
	if out, ok := c.pattern(k, depth, true); ok {
		return out, true
	}
	for _, a := range affixes {
		if len(k) > len(a.prefix)+len(a.suffix) && strings.HasPrefix(k, a.prefix) && strings.HasSuffix(k, a.suffix) {
			core := k[len(a.prefix) : len(k)-len(a.suffix)]
			if out, ok := c.lookup(core, depth+1); ok {
				return a.prefix + out + a.suffix, true
			}
		}
	}
	for _, sep := range []string{" · ", " | ", " / ", " — ", " - ", "; "} {
		if !strings.Contains(k, sep) {
			continue
		}
		parts := strings.Split(k, sep)
		any := false
		for i, p := range parts {
			if out, ok := c.lookup(p, depth+1); ok {
				parts[i], any = out, true
			}
		}
		if any {
			return strings.Join(parts, sep), true
		}
	}
	if out, ok := c.pattern(k, depth, false); ok {
		return out, true
	}
	return s, false
}

// pattern translates k with the first matching {n} pattern; spanning=true
// only tries patterns whose literal text holds a separator ("; ", " · ", …).
func (c *catalog) pattern(k string, depth int, spanning bool) (string, bool) {
	for _, p := range c.patterns {
		if spanning && !p.spans {
			continue
		}
		if p.prefix != "" && !strings.HasPrefix(k, p.prefix) {
			continue
		}
		m := p.re.FindStringSubmatch(k)
		if m == nil {
			continue
		}
		out := p.to
		for i, n := range p.slots {
			v := m[i+1]
			if tv, ok := c.lookup(v, depth+1); ok {
				v = tv
			}
			out = strings.ReplaceAll(out, "{"+strconv.Itoa(n)+"}", v)
		}
		return out, true
	}
	return "", false
}

// dataSlot is a pattern slot value that is data, not words: digits,
// money, times, #numbers, percent and the separators between them.
var dataSlot = regexp.MustCompile(`^([0-9#%$€£¥.,:/+\- ]*[0-9][0-9#%$€£¥.,:/+\- A-Z]*|[\w.+-]+@[\w.-]+)$`)

// dataPattern is pattern() for strict catalogs: only when every slot is
// data, so the result is the catalog sentence with the numbers put back.
func (c *catalog) dataPattern(k string) (string, bool) {
	for _, p := range c.patterns {
		if p.prefix != "" && !strings.HasPrefix(k, p.prefix) {
			continue
		}
		m := p.re.FindStringSubmatch(k)
		if m == nil {
			continue
		}
		ok := true
		for i := range p.slots {
			if !dataSlot.MatchString(m[i+1]) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		out := p.to
		for i, n := range p.slots {
			out = strings.ReplaceAll(out, "{"+strconv.Itoa(n)+"}", m[i+1])
		}
		return out, true
	}
	return "", false
}
