package connectivity

// Node 1.0.15 additions to the node-config exchange (agreed with the
// centre 11-22, every key behind a cap the centre answers to):
//
//   - cap "upstream_state": the request carries "upstream":[{ref, family,
//     tier, status, until, h5_used, week_used, week_reset, changed_at}]
//     (the instance web's upstream.json; never an e-mail or a token).
//   - cap "seat_policy": the centre's document may carry
//     "seat_policy":{"upstream_week_stop_pct":50-100,"no_h5_limit":bool};
//     it is passed on to the instance web inside the document.
//   - cap "seat_diag": usage rows may carry "seat_error" (the seat's
//     latest refused/failed call class) and "ide_diag" (the IDE
//     extension's latest 一键诊断 report), both already secret-free.

import (
	"encoding/json"
	"regexp"
)

const (
	CapUpstreamState = "upstream_state"
	// CapUpstreamSpend (node 1.0.45, centre go-centre-114): each upstream
	// entry also carries "spend_h5"/"spend_week" (micro-USD the node
	// gateway billed through that account in the current window; null =
	// not known), sent only after the centre accepted the cap.
	CapUpstreamSpend = "upstream_spend"
	CapSeatPolicy    = "seat_policy"
	CapSeatDiag      = "seat_diag"
	// CapRelayLegs (speed plan 2b): the centre may send the route relays
	// assigned to this node, "relays":[{"id","url":"wss://…","ticket"}],
	// at the top level of the reply (every exchange: tickets live <= 2 h)
	// or inside the document.
	CapRelayLegs = "relay_legs"
)

// Relay is one assigned route relay.
type Relay struct {
	ID     string `json:"id"`
	URL    string `json:"url"`
	Ticket string `json:"ticket"`
}

// NodeConfigMaxRelays bounds the relay list.
const NodeConfigMaxRelays = 8

// takeRelays removes an optional "relays" key from r and returns it
// (present=false when absent). ok is false for a malformed list while the
// cap was sent; without the cap the key is dropped.
func takeRelays(r *Record, sent bool) (list []Relay, present, ok bool) {
	v, has := r.Get("relays")
	if !has {
		return nil, false, true
	}
	r.Pop("relays")
	if !sent {
		return nil, false, true
	}
	items, isList := v.([]any)
	if !isList || len(items) > NodeConfigMaxRelays {
		return nil, true, false
	}
	list = []Relay{}
	for _, it := range items {
		rec, isRec := it.(*Record)
		if !isRec || !keysExactly(rec, []string{"id", "ticket", "url"}) {
			return nil, true, false
		}
		id, _ := rec.Str("id")
		u, _ := rec.Str("url")
		tk, _ := rec.Str("ticket")
		if id == "" || len(id) > 64 || len(u) > 300 || len(u) < 7 || u[:6] != "wss://" || tk == "" || len(tk) > 4096 {
			return nil, true, false
		}
		list = append(list, Relay{ID: id, URL: u, Ticket: tk})
	}
	return list, true, true
}

// UpstreamRow is one upstream account as reported.
type UpstreamRow struct {
	Ref       string `json:"ref"`
	Family    string `json:"family"`
	Tier      string `json:"tier"`
	Status    string `json:"status"`
	Until     int64  `json:"until"`
	H5Used    *int64 `json:"h5_used"`
	WeekUsed  *int64 `json:"week_used"`
	WeekReset int64  `json:"week_reset"`
	ChangedAt int64  `json:"changed_at"`
	SpendH5   *int64 `json:"spend_h5,omitempty"`
	SpendWeek *int64 `json:"spend_week,omitempty"`
}

// MaxUpstreamSpend bounds one reported spend (micro-USD; the centre's limit).
const MaxUpstreamSpend = 1_000_000_000_000

func validSpend(p *int64) bool { return p == nil || (*p >= 0 && *p <= MaxUpstreamSpend) }

// NodeConfigMaxUpstream bounds the upstream list.
const NodeConfigMaxUpstream = 32

var (
	upstreamRefRe    = regexp.MustCompile(`^[0-9a-f]{12}$`)
	upstreamTiers    = map[string]bool{"": true, "pro": true, "max_5x": true, "ultra": true, "plus": true, "prolite": true, "team": true}
	upstreamStatuses = map[string]bool{"ok": true, "exhausted": true, "needs_login": true, "lapsed": true, "disabled": true, "canceled_pending": true}
)

func validPct(p *int64) bool { return p == nil || (*p >= 0 && *p <= 100) }

// ValidUpstream reports whether the list may be sent.
func ValidUpstream(rows []UpstreamRow) bool {
	if len(rows) > NodeConfigMaxUpstream {
		return false
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if !upstreamRefRe.MatchString(r.Ref) || seen[r.Ref] || !usageFamilies[r.Family] || !upstreamTiers[r.Tier] ||
			!upstreamStatuses[r.Status] || r.Until < 0 || r.WeekReset < 0 || r.ChangedAt < 0 || !validPct(r.H5Used) || !validPct(r.WeekUsed) ||
			!validSpend(r.SpendH5) || !validSpend(r.SpendWeek) {
			return false
		}
		seen[r.Ref] = true
	}
	return true
}

func (r UpstreamRow) payload(spend bool) map[string]any {
	m := map[string]any{"ref": r.Ref, "family": r.Family, "tier": r.Tier, "status": r.Status, "until": r.Until,
		"h5_used": nil, "week_used": nil, "week_reset": r.WeekReset, "changed_at": r.ChangedAt}
	if spend {
		m["spend_h5"], m["spend_week"] = nil, nil
		if r.SpendH5 != nil {
			m["spend_h5"] = *r.SpendH5
		}
		if r.SpendWeek != nil {
			m["spend_week"] = *r.SpendWeek
		}
	}
	if r.H5Used != nil {
		m["h5_used"] = *r.H5Used
	}
	if r.WeekUsed != nil {
		m["week_used"] = *r.WeekUsed
	}
	return m
}

// NodeConfigExtra is what a 1.0.15 agent adds to the exchange (zero value:
// nothing more is sent).
type NodeConfigExtra struct {
	Upstream []UpstreamRow // sent with cap upstream_state (nil = not sent)
	// UpstreamSpend: add spend_h5/spend_week to each upstream entry (only
	// when the cap upstream_spend is sent and the centre accepted it).
	UpstreamSpend bool
	// SeatDiag: per seat_ref the raw seat_error / ide_diag JSON objects
	// (sent with cap seat_diag)
	SeatDiag map[string]SeatDiag
	// RebindAck: sent with cap owner_rebind (nil = none; node 1.0.19)
	RebindAck *RebindAck
	// SeatIsoCodes: the seat guard findings, sent as "seat_iso_codes"
	// with cap seat_iso_ok | seat_iso_degraded (centre #169; nil/empty =
	// not sent; the caller sends them only after the centre accepted the cap)
	SeatIsoCodes []string
	// Latency: sent as "latency" with cap latency_probe (1.0.21; nil/empty =
	// not sent; the caller sends it only after the centre accepted the cap)
	Latency []LatencyResult
	// SeatActivity: per seat_ref last_active / conv_24h on the usage rows,
	// sent with cap seat_activity (1.0.24; only after the centre accepted it)
	SeatActivity map[string]SeatActivity
}

// CapSeatActivity (node 1.0.24): usage rows may carry "last_active" (unix
// s of the seat's last session activity, 0 = never) and "conv_24h"
// (Claude/Codex conversations started in the last 24 h). No content, no
// paths; the centre takes 0..2^40 and 0..10000.
const CapSeatActivity = "seat_activity"

// CapRevokeRefunded (agent for node 1.0.27): revoke deliveries may carry
// "refunded" (bool, SeatOrder.Refunded). Announced only; the centre sends the
// key only to agents that announce this cap (older agents refuse unknown keys).
const CapRevokeRefunded = "revoke_refunded"

// SeatActivity is one seat's activity.
type SeatActivity struct {
	LastActive int64
	Conv24h    int64
}

// Valid reports whether the centre takes it.
func (a SeatActivity) Valid() bool {
	return a.LastActive >= 0 && a.LastActive <= 1<<40 && a.Conv24h >= 0 && a.Conv24h <= 10000
}

// Seat isolation report caps (node 1.0.19; centre nodeconfig/seat_iso.go).
const (
	CapSeatIsoOK       = "seat_iso_ok"
	CapSeatIsoDegraded = "seat_iso_degraded"
	SeatIsoMaxCodes    = 32
)

var seatIsoCodeRe = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

// ValidSeatIsoCodes reports whether codes may be sent (1..32, the
// centre's pattern, no duplicates).
func ValidSeatIsoCodes(codes []string) bool {
	if len(codes) == 0 || len(codes) > SeatIsoMaxCodes {
		return false
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if !seatIsoCodeRe.MatchString(c) || seen[c] {
			return false
		}
		seen[c] = true
	}
	return true
}

// SeatDiag is one seat's diagnostics.
type SeatDiag struct {
	SeatError json.RawMessage
	IDEDiag   json.RawMessage
}

const seatDiagMax = 8 << 10

func validDiagObject(raw json.RawMessage) bool {
	if raw == nil {
		return true
	}
	if len(raw) > seatDiagMax {
		return false
	}
	var m map[string]any
	return json.Unmarshal(raw, &m) == nil && m != nil
}

// takeSeatPolicy validates the optional "seat_policy" key (kept in the
// document). ok is false for a present key with another shape while the
// cap was sent; without the cap the key is removed.
func takeSeatPolicy(doc *Record, sent bool) bool {
	v, present := doc.Get("seat_policy")
	if !present {
		return true
	}
	if !sent {
		doc.Pop("seat_policy")
		return true
	}
	r, ok := v.(*Record)
	if !ok {
		return false
	}
	for _, k := range r.Keys() {
		switch k {
		case "upstream_week_stop_pct":
			n, ok := r.Int(k)
			if !ok || n < 50 || n > 100 {
				return false
			}
		case "no_h5_limit":
			if b, _ := r.Get(k); b != true && b != false {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func mustGet(r *Record, k string) any {
	v, _ := r.Get(k)
	return v
}
