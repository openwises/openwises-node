package sitekit

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed ui_strings.en.json
var uiStringsEN []byte

// Localizer ports website/locale_ui.py's translation maps: the English
// table maps Chinese source strings to English; the Chinese lookup is its
// reverse, built only from keys that carry no markup ("<") and are not
// JSON blobs ("{"). The JSON document is decoded in order so duplicate
// values resolve exactly as Python's dict comprehension does (last wins).
// The request-context plumbing of locale_ui (contextvars) is not ported;
// callers pass the negotiated language explicitly.
type Localizer struct {
	en map[string]string
	zh map[string]string
}

// NewLocalizer loads the embedded ui_strings.en.json table.
func NewLocalizer() (*Localizer, error) {
	dec := json.NewDecoder(strings.NewReader(string(uiStringsEN)))
	if _, err := dec.Token(); err != nil { // opening '{'
		return nil, err
	}
	l := &Localizer{en: map[string]string{}, zh: map[string]string{}}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := kt.(string)
		var val string
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		l.en[key] = val
		if !strings.Contains(key, "<") && !strings.HasPrefix(key, "{") {
			l.zh[val] = key
		}
	}
	return l, nil
}

// T mirrors locale_ui.t for an explicit language: English looks the
// Chinese source string up; Chinese maps an English string back to its
// source. Unknown strings pass through unchanged.
func (l *Localizer) T(language, value string) string {
	if language == "en" {
		if v, ok := l.en[value]; ok {
			return v
		}
		return value
	}
	if v, ok := l.zh[value]; ok {
		return v
	}
	return value
}
