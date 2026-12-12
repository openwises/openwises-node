package owui

import (
	"hash/fnv"
	"html"
	"strconv"
	"strings"
	"unicode"
)

// ds.go — Go partials of the 2026-12-11 design system
// (shared/ui/chrome/design-system.css, docs/design-system.md): initial
// avatar, status pill, summary card and sparkline. Visual only.

// Initials is up to two letters for an initial avatar: the first letters of
// the first two words of name, else of the e-mail's local part (split at
// . _ - +). Non-Latin names give their first character.
func Initials(name, email string) string {
	src := strings.TrimSpace(name)
	if src == "" {
		src = email
		if at := strings.IndexByte(src, '@'); at >= 0 {
			src = src[:at]
		}
	}
	words := strings.FieldsFunc(src, func(r rune) bool {
		return unicode.IsSpace(r) || r == '.' || r == '_' || r == '-' || r == '+'
	})
	var out []rune
	for _, w := range words {
		for _, r := range w {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				out = append(out, unicode.ToUpper(r))
				break
			}
		}
		if len(out) == 2 || (len(out) == 1 && r0wide(out[0])) {
			break
		}
	}
	if len(out) == 0 {
		return "?"
	}
	return string(out)
}

// r0wide: a CJK (or other wide) initial stands alone.
func r0wide(r rune) bool { return r > 0x2E80 }

// AvatarHue is a stable 1..6 colour slot for key (the e-mail or id).
func AvatarHue(key string) int {
	h := fnv.New32a()
	h.Write([]byte(strings.ToLower(key)))
	return int(h.Sum32()%6) + 1
}

// Avatar is a decorative circular initial avatar (aria-hidden: the name or
// e-mail next to it is the accessible text).
func Avatar(name, email string) string {
	return `<span class="ds-avatar" data-hue="` + strconv.Itoa(AvatarHue(email+name)) + `" aria-hidden="true">` + html.EscapeString(Initials(name, email)) + `</span>`
}

// Pill tones. Strong is the one dark pill for the state that needs action.
const (
	PillNeutral = ""
	PillGood    = "good"
	PillWarn    = "warn"
	PillBad     = "bad"
	PillInfo    = "info"
	PillStrong  = "strong"
)

// Pill is a status pill with a leading dot; text is plain text.
func Pill(tone, text string) string {
	cls := "ds-pill"
	if tone != "" {
		cls += " ds-pill--" + tone
	}
	return `<span class="` + cls + `">` + html.EscapeString(text) + `</span>`
}

// Stat is one summary card: label, big value, optional note (all plain
// text) and optional trusted extra HTML (a Sparkline).
func Stat(label, value, note, extra string) string {
	var b strings.Builder
	b.WriteString(`<div class="ds-stat"><span>`)
	b.WriteString(html.EscapeString(label))
	b.WriteString(`</span><strong class="ds-stat-v">`)
	b.WriteString(html.EscapeString(value))
	b.WriteString(`</strong>`)
	if note != "" {
		b.WriteString(`<small class="ds-stat-note">` + html.EscapeString(note) + `</small>`)
	}
	b.WriteString(extra)
	b.WriteString(`</div>`)
	return b.String()
}

// Sparkline is a 120x32 trend line of values (oldest first) with a dot on
// the last point; "" when there are fewer than two points.
func Sparkline(values []float64) string {
	if len(values) < 2 {
		return ""
	}
	lo, hi := values[0], values[0]
	for _, v := range values {
		lo, hi = min(lo, v), max(hi, v)
	}
	span := hi - lo
	if span == 0 {
		span = 1
	}
	const w, h, pad = 120.0, 32.0, 4.0
	var pts []string
	var lx, ly float64
	for i, v := range values {
		lx = pad + (w-2*pad)*float64(i)/float64(len(values)-1)
		ly = h - pad - (h-2*pad)*(v-lo)/span
		pts = append(pts, strconv.FormatFloat(lx, 'f', 1, 64)+","+strconv.FormatFloat(ly, 'f', 1, 64))
	}
	return `<svg class="ds-spark" viewBox="0 0 120 32" aria-hidden="true"><polyline points="` + strings.Join(pts, " ") +
		`"/><circle cx="` + strconv.FormatFloat(lx, 'f', 1, 64) + `" cy="` + strconv.FormatFloat(ly, 'f', 1, 64) + `" r="3"/></svg>`
}
