package directory

import (
	"fmt"
	"time"
)

// Verified-ingestion display policy (Python directory_status.py +
// directory_status_ui.py). Online requires TWO fresh signals for the
// exact registered domain.

const (
	HeartbeatFreshSeconds = 300
	ServiceFreshSeconds   = 60
	ProbePath             = "/.well-known/openwises/health"
)

// Evidence is one verified signal record. Nil pointers model Python's
// missing or wrongly-typed values, which all fail closed to untested.
type Evidence struct {
	Domain      string
	HeartbeatAt *int64
	CheckedAt   *int64
	ServiceOK   *bool
}

// StatusResult mirrors the dict Python's status() returns.
type StatusResult struct {
	State       string
	HeartbeatAt *int64
	CheckedAt   *int64
}

// StatusOf ports directory_status.status.
func StatusOf(ev *Evidence, domain string, now int64) StatusResult {
	empty := StatusResult{State: "untested"}
	if ev == nil || ev.Domain != domain {
		return empty
	}
	if ev.HeartbeatAt == nil || ev.CheckedAt == nil || ev.ServiceOK == nil {
		return empty
	}
	hb, ck := *ev.HeartbeatAt, *ev.CheckedAt
	if hb < 0 || hb > now || ck < 0 || ck > now {
		return empty
	}
	fresh := now-hb <= HeartbeatFreshSeconds && now-ck <= ServiceFreshSeconds
	state := "unknown"
	if fresh {
		if *ev.ServiceOK {
			state = "available"
		} else {
			state = "unavailable"
		}
	}
	return StatusResult{State: state, HeartbeatAt: ev.HeartbeatAt, CheckedAt: ev.CheckedAt}
}

// TimestampOf ports directory_status.timestamp.
func TimestampOf(value int64) string {
	return time.Unix(value, 0).UTC().Format("2006-01-02T15:04:05Z")
}

func relativeLabel(seconds int64, en bool) string {
	switch {
	case seconds < 45:
		if en {
			return "just now"
		}
		return "刚刚"
	case seconds < 3600:
		n := seconds / 60
		if n < 1 {
			n = 1
		}
		if en {
			return fmt.Sprintf("%d min ago", n)
		}
		return fmt.Sprintf("%d 分钟前", n)
	case seconds < 86400:
		n := seconds / 3600
		if en {
			return fmt.Sprintf("%d hr ago", n)
		}
		return fmt.Sprintf("%d 小时前", n)
	default:
		n := seconds / 86400
		if en {
			return fmt.Sprintf("%d d ago", n)
		}
		return fmt.Sprintf("%d 天前", n)
	}
}

var statusLabels = map[string][2]string{
	"untested":    {"未检测", "Not checked"},
	"unknown":     {"状态未知（检测已过期）", "Unknown (stale checks)"},
	"available":   {"近期检测可用", "Recently checked: available"},
	"unavailable": {"近期检测不可用", "Recently checked: unavailable"},
}

func labelFor(state string, en bool) string {
	pair := statusLabels[state]
	if en {
		return pair[1]
	}
	return pair[0]
}

// RenderStatus ports directory_status_ui.render_status.
func RenderStatus(ev *Evidence, domain string, now int64, en bool) string {
	s := StatusOf(ev, domain, now)
	label := labelFor(s.State, en)
	expiry := ""
	if s.State == "available" || s.State == "unavailable" {
		remaining := HeartbeatFreshSeconds - (now - *s.HeartbeatAt)
		if v := ServiceFreshSeconds - (now - *s.CheckedAt); v < remaining {
			remaining = v
		}
		if remaining < 0 {
			remaining = 0
		}
		remaining++
		expiry = fmt.Sprintf(` data-valid-for="%d" data-stale-label="%s"`, remaining, esc(labelFor("unknown", en)))
	}
	checked := ""
	if s.CheckedAt != nil {
		cat := TimestampOf(*s.CheckedAt)
		title := "最近服务检测：" + cat
		if en {
			title = "Last service check: " + cat
		}
		checked = ` data-checked-at="` + esc(cat) + `" title="` + esc(title) + `"`
	}
	var body string
	if s.State == "untested" {
		// Kris's rule (af4faae): an untested node shows no status
		// block at all, only the fixed-height empty placeholder.
		body = `<div class="node-state node-state-empty" aria-hidden="true"></div>`
	} else {
		body = `<div class="node-state" data-state="` + s.State + `"` + expiry + checked + `><span class="node-dot" aria-hidden="true"></span><span>` + label + `</span></div>`
	}
	if s.HeartbeatAt != nil {
		hat := TimestampOf(*s.HeartbeatAt)
		ago := now - *s.HeartbeatAt
		if ago < 0 {
			ago = 0
		}
		hbLabel := "最近心跳"
		if en {
			hbLabel = "Last heartbeat"
		}
		body += `<span class="node-hb"><span class="node-k">` + hbLabel + `</span> <time datetime="` + esc(hat) + `" title="` + esc(hat) + `">` + relativeLabel(ago, en) + `</time></span>`
	}
	return body
}

// StatusStyle ports directory_status_ui.STYLE verbatim.
const StatusStyle = `
.node-state{display:inline-flex;gap:6px;align-items:center;font-size:13px;color:var(--openwises-muted-soft);white-space:nowrap}
.node-state-empty{height:24px}
.node-dot{width:10px;height:10px;border-radius:50%;background:#b6bdc9;flex:none}
.node-state[data-state=available]{color:#15803d}
.node-state[data-state=available] .node-dot{background:#22c55e;box-shadow:0 0 0 0 rgba(34,197,94,.55);animation:node-pulse 1.8s ease-out infinite}
.node-state[data-state=unknown]{color:#b91c1c}
.node-state[data-state=unknown] .node-dot{background:#dc2626}
.node-state[data-state=unavailable]{color:#b91c1c}
.node-state[data-state=unavailable] .node-dot{background:#dc2626}
@keyframes node-pulse{70%{box-shadow:0 0 0 7px rgba(34,197,94,0)}100%{box-shadow:0 0 0 0 rgba(34,197,94,0)}}
@media(prefers-reduced-motion:reduce){.node-state[data-state=available] .node-dot{animation:none}}
`
