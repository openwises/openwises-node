package directory

import (
	"time"
)

// liveness.go — node online status by instance heartbeat (owner
// 2026-11-11). A node is ONLINE when its instance's newest heartbeat
// (instance_registrations.last_issued_at, the last token issue) is at
// most NodeOnlineWindow old: the same 15-minute rule as 我的节点 and the
// setup guide. Directory rows are matched to instances through
// instance_directory_links, else the derived SiteIDFor(instance_id).
// The visitor latency probe stays an extra, client-side signal and
// never overrides this state.

// NodeOnlineWindow is the heartbeat age up to which a node is online.
const NodeOnlineWindow = 15 * 60

// NodeLive is one node's heartbeat state. LastSeen is 0 when the node
// never sent a heartbeat.
type NodeLive struct {
	LastSeen int64
	Online   bool
}

// Liveness maps domain -> heartbeat state for every directory row
// whose instance has a heartbeat on record. Domains missing from the
// map never sent one. The licensing tables only exist where the hub
// runs; a failed read means "no heartbeats", so every node shows
// offline rather than the page failing.
func (d *Directory) Liveness() map[string]NodeLive {
	out := map[string]NodeLive{}
	db := d.a.DB()
	beats := map[string]int64{}
	if rows, err := db.Query(`SELECT instance_id, MAX(last_issued_at) FROM instance_registrations GROUP BY instance_id`); err == nil {
		for rows.Next() {
			var iid string
			var hb *int64
			if rows.Scan(&iid, &hb) == nil && hb != nil && *hb > 0 {
				beats[iid] = *hb
			}
		}
		rows.Close()
	}
	if len(beats) == 0 {
		return out
	}
	links := map[string]string{}
	if rows, err := db.Query(`SELECT instance_id, site_id FROM instance_directory_links`); err == nil {
		for rows.Next() {
			var iid, sid string
			if rows.Scan(&iid, &sid) == nil {
				links[iid] = sid
			}
		}
		rows.Close()
	}
	domains := map[string]string{}
	if rows, err := db.Query(`SELECT id, domain FROM partner_sites`); err == nil {
		for rows.Next() {
			var id, domain string
			if rows.Scan(&id, &domain) == nil {
				domains[id] = domain
			}
		}
		rows.Close()
	}
	now := d.a.Now()
	for iid, hb := range beats {
		for _, sid := range []string{links[iid], SiteIDFor(iid)} {
			domain, ok := domains[sid]
			if sid == "" || !ok {
				continue
			}
			if prev, seen := out[domain]; !seen || hb > prev.LastSeen {
				out[domain] = NodeLive{LastSeen: hb, Online: now >= hb && now-hb <= NodeOnlineWindow}
			}
		}
	}
	return out
}

// HomeState is the home.json state vocabulary for a heartbeat state:
// "available" (online) or "unavailable" (offline or never online),
// the two values the homepage already labels 在线 / 离线.
func (n NodeLive) HomeState() string {
	if n.Online {
		return "available"
	}
	return "unavailable"
}

// LastSeenDate is the UTC day of the last heartbeat, "" when none.
func (n NodeLive) LastSeenDate() string {
	if n.LastSeen <= 0 {
		return ""
	}
	return time.Unix(n.LastSeen, 0).UTC().Format("2006-01-02")
}

// Label is the card status text: 在线 / 离线 · 最近心跳 YYYY-MM-DD /
// 从未上线 (English: Online / Offline · last seen YYYY-MM-DD / Never
// online).
func (n NodeLive) Label(en bool) string {
	switch {
	case n.Online && en:
		return "Online"
	case n.Online:
		return "在线"
	case n.LastSeen > 0 && en:
		return "Offline · last seen " + n.LastSeenDate()
	case n.LastSeen > 0:
		return "离线 · 最近心跳 " + n.LastSeenDate()
	case en:
		return "Never online"
	default:
		return "从未上线"
	}
}

// statusPill renders the card's status pill (CardHTML lifts a leading
// node-state div into the location row).
func (n NodeLive) statusPill(en bool) string {
	state := "available"
	switch {
	case n.Online:
	case n.LastSeen > 0:
		state = "offline"
	default:
		state = "never"
	}
	title := ""
	if n.LastSeen > 0 {
		hb := TimestampOf(n.LastSeen)
		label := "最近心跳：" + hb
		if en {
			label = "Last heartbeat: " + hb
		}
		title = ` title="` + esc(label) + `"`
	}
	return `<div class="node-state" data-state="` + state + `"` + title + `><span class="node-dot" aria-hidden="true"></span><span>` + esc(n.Label(en)) + `</span></div>`
}

// LiveStyle styles the heartbeat states and greys offline cards.
const LiveStyle = `
.node-state[data-state=offline],.node-state[data-state=never]{color:var(--openwises-muted-soft)}
.node-card.node-offline{filter:grayscale(1);opacity:.62}
.node-card.node-offline:hover{opacity:.8}
`

// BuyStyle styles the main-site 「购买 / Buy」 links (emitted only when a
// card carries one, so pages without market nodes are unchanged).
const BuyStyle = `.badge-buy{position:relative;z-index:3;background:var(--openwises-primary,#0f766e);color:#fff;text-decoration:none;font-weight:600}.badge-buy:hover{opacity:.9}`
