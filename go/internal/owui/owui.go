// Package owui is the OpenWises design system's Go side (2026-11-29, Kris:
// one card, one layout): the shared formatters (latency, seats, dates,
// last seen), the inline SVG icon set and the small markup partials of the
// .ow-card anatomy. The CSS lives in shared/ui/site-components.css
// (.ow-card, .ow-chip, .ow-status, .ow-badge, .ow-btn, .ow-link, .ow-facts).
// No emoji anywhere: icons are inline SVG.
package owui

import (
	"html"
	"strconv"
	"strings"
	"time"
)

func zh(lang string) bool { return lang != "en" && !strings.HasPrefix(lang, "en") }

// Latency is 「230 毫秒」 / 「1.0 秒」 (zh) or "230 ms" / "1.0 s".
func Latency(ms int64, lang string) string {
	if ms < 1000 {
		if zh(lang) {
			return strconv.FormatInt(ms, 10) + " 毫秒"
		}
		return strconv.FormatInt(ms, 10) + " ms"
	}
	s := strconv.FormatFloat(float64(ms)/1000, 'f', 1, 64)
	if zh(lang) {
		return s + " 秒"
	}
	return s + " s"
}

// LatencyBand is good (< 300 ms), fair (< 1500 ms) or slow.
func LatencyBand(ms int64) string {
	switch {
	case ms < 300:
		return "good"
	case ms < 1500:
		return "fair"
	}
	return "slow"
}

// Ago is 「刚刚」 / 「n 分钟前」 / 「n 小时前」 / 「n 天前」 or "just now" /
// "n min ago" / "n h ago" / "n days ago" (ts and now in Unix seconds).
func Ago(ts, now int64, lang string) string {
	d := now - ts
	if d < 0 {
		d = 0
	}
	n := func(v int64, zhUnit, en1, enN string) string {
		if zh(lang) {
			return strconv.FormatInt(v, 10) + " " + zhUnit + "前"
		}
		if v == 1 {
			return "1 " + en1 + " ago"
		}
		return strconv.FormatInt(v, 10) + " " + enN + " ago"
	}
	switch {
	case d < 60:
		if zh(lang) {
			return "刚刚"
		}
		return "just now"
	case d < 3600:
		return n(d/60, "分钟", "min", "min")
	case d < 86400:
		return n(d/3600, "小时", "hour", "hours")
	}
	return n(d/86400, "天", "day", "days")
}

// Date is the UTC calendar date 2026-11-04.
func Date(ts int64) string { return time.Unix(ts, 0).UTC().Format("2006-01-02") }

// SeatsLeft is 「剩 N 席」 / "N seats left" ("1 seat left").
func SeatsLeft(n int64, lang string) string {
	if zh(lang) {
		return "剩 " + strconv.FormatInt(n, 10) + " 席"
	}
	if n == 1 {
		return "1 seat left"
	}
	return strconv.FormatInt(n, 10) + " seats left"
}

// SeatsTotal is 「共 N 席」 / "N seats".
func SeatsTotal(n int64, lang string) string {
	if zh(lang) {
		return "共 " + strconv.FormatInt(n, 10) + " 席"
	}
	if n == 1 {
		return "1 seat"
	}
	return strconv.FormatInt(n, 10) + " seats"
}

// Icon is one inline SVG of the set (class ow-icon; aria-hidden).
func Icon(name string) string {
	paths := map[string]string{
		"heart": `<path d="M20.8 4.6a5.5 5.5 0 0 0-7.8 0L12 5.7l-1-1.1a5.5 5.5 0 0 0-7.8 7.8l1 1.1L12 21l7.8-7.5 1-1.1a5.5 5.5 0 0 0 0-7.8z"/>`,
		"eye":   `<path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/>`,
		"home":  `<path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/>`,
		"star":  `<path d="M12 3l2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1L3.2 9.5l6.1-.9z"/>`,
		"back":  `<path d="M15 18l-6-6 6-6"/>`,
		"ext":   `<path d="M14 4h6v6"/><path d="M20 4l-9 9"/><path d="M19 14v6H5V5h6"/>`,
	}
	return `<svg class="ow-icon ow-icon-` + name + `" viewBox="0 0 24 24" aria-hidden="true">` + paths[name] + `</svg>`
}

// Chip is the two-letter country chip ("" for an unknown code).
func Chip(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 || code == "ZZ" || code == "XX" {
		return ""
	}
	return `<span class="ow-chip" aria-hidden="true">` + code + `</span>`
}

// Status is the dot + word (state on, off or warn; title optional).
func Status(state, label, title string) string {
	t := ""
	if title != "" {
		t = ` title="` + html.EscapeString(title) + `"`
	}
	return `<span class="ow-status" data-state="` + state + `"` + t + `>` + html.EscapeString(label) + `</span>`
}

// Badge is a pill (kind good, warn or "" for neutral).
func Badge(kind, text string) string {
	c := "ow-badge"
	if kind != "" {
		c += " ow-badge--" + kind
	}
	return `<span class="` + c + `">` + html.EscapeString(text) + `</span>`
}
