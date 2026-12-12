package connectivity

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
)

// NodeConfigPath is the marketplace phase 2 node settings endpoint
// (centre nodeconfig): owner-managed plans, usage rates and the node's
// admin sign-in key, plus the node's per-AI usage of main-site seats.
// Same authentication as /instance/v1/offers.
const NodeConfigPath = "/instance/v1/node-config"

// NodeConfigMaxResponse is the response size limit of NodeConfigPath
// (20 plans and a price table do not fit the 12 KiB default).
const NodeConfigMaxResponse = 65536

// NodeConfigMaxUsage bounds one usage report.
const NodeConfigMaxUsage = 200

// NodeConfigMaxIDEHosts bounds one IDE host report (the centre's
// nodeconfig.MaxIDEHosts).
const NodeConfigMaxIDEHosts = 32

var ideLabelRe = regexp.MustCompile(`^ide-[0-9a-f]{24}$`)

// ValidIDEHosts reports whether hosts may be sent as "ide_hosts": at
// most NodeConfigMaxIDEHosts distinct ide-<24 hex> route labels.
func ValidIDEHosts(hosts []string) bool {
	if len(hosts) > NodeConfigMaxIDEHosts {
		return false
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		if !ideLabelRe.MatchString(h) || seen[h] {
			return false
		}
		seen[h] = true
	}
	return true
}

// SeatUsage is one main-site seat's usage: family -> {h5, week} percent.
// Reset (optional, node 1.0.14) is family -> when that family's current
// 5-hour window resets (unix seconds), sent as "h5_reset" so the main site
// can show the reset time with its 80% notice.
type SeatUsage struct {
	SeatRef string
	Usage   map[string][2]int64
	Reset   map[string]int64
}

// HasReset reports whether u carries any 5-hour reset time.
func (u SeatUsage) HasReset() bool { return len(u.Reset) > 0 }

// WithoutReset returns usage without the reset times (older centres
// accept only {h5, week}).
func WithoutReset(usage []SeatUsage) []SeatUsage {
	out := make([]SeatUsage, len(usage))
	for i, u := range usage {
		out[i] = SeatUsage{SeatRef: u.SeatRef, Usage: u.Usage}
	}
	return out
}

// NodeConfigReply is the validated response: Config is nil while the
// node already applied Rev.
type NodeConfigReply struct {
	Rev    int64
	Config *Record
	// UpdateCheckAt is the centre's 「立即检查」 request ("update_check":
	// {"at":N}, unix seconds), only when this request sent the
	// update_check cap; 0 = none. The key never reaches Config.
	UpdateCheckAt int64
	// Accepts (1.0.15, centre -15a): the caps whose data this centre
	// takes ("accepts":[…]); the agent sends upstream / seat_error /
	// ide_diag only after the cap was listed here.
	Accepts []string
	// Relays (cap relay_legs): the route relays the centre assigned;
	// RelaysSent is false when the reply said nothing about them.
	Relays     []Relay
	RelaysSent bool
	// RebindToken (cap owner_rebind, node 1.0.19): the centre's owner
	// rebind token ("" = none); RebindAckID / RebindAckState: the
	// centre's answer to this request's owner_rebind_ack.
	RebindToken                 string
	RebindAckID, RebindAckState string
	// LatencyProbes (cap latency_probe, 1.0.21): the probe points to
	// measure; LatencyProbesSent is false when the reply said nothing.
	LatencyProbes     []LatencyProbe
	LatencyProbesSent bool
}

// CapOwnerRebind is the node-config cap of an agent that applies owner
// rebinds (docs/node-owner-rebind-spec.md).
const CapOwnerRebind = "owner_rebind"

// RebindAck is the agent's "owner_rebind_ack".
type RebindAck struct{ RebindID, Status, Code string }

var (
	rebindIDRe   = regexp.MustCompile(`^rb_[0-9a-f]{24}$`)
	rebindCodeRe = regexp.MustCompile(`^[a-z0-9_]{0,40}$`)
)

// ValidRebindAck reports whether a may be sent.
func ValidRebindAck(a *RebindAck) bool {
	if a == nil || !rebindIDRe.MatchString(a.RebindID) || !rebindCodeRe.MatchString(a.Code) {
		return false
	}
	switch a.Status {
	case "accepted", "applied":
		return a.Code == ""
	case "failed":
		return true
	}
	return false
}

// takeRebind removes the reply's owner_rebind keys (only for a request
// that declared the cap; ok false = a malformed key).
func takeRebind(body *Record, out *NodeConfigReply) bool {
	if v, present := body.Get("owner_rebind"); present {
		s, isStr := v.(string)
		if !isStr || s == "" || len(s) > 8192 {
			return false
		}
		out.RebindToken = s
		body.Pop("owner_rebind")
	}
	if v, present := body.Get("owner_rebind_ack"); present {
		r, isRec := v.(*Record)
		if !isRec || !keysExactly(r, []string{"rebind_id", "state"}) {
			return false
		}
		id, _ := r.Str("rebind_id")
		st, _ := r.Str("state")
		if !rebindIDRe.MatchString(id) || !capRe.MatchString(st) {
			return false
		}
		out.RebindAckID, out.RebindAckState = id, st
		body.Pop("owner_rebind_ack")
	}
	return true
}

// CapUpdateCheck is the node-config cap for the centre's 「立即检查」.
const CapUpdateCheck = "update_check"

// NodeConfigMaxCaps bounds the caps list (the centre's limit).
const NodeConfigMaxCaps = 16

var capRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// ValidCaps reports whether caps may be sent.
func ValidCaps(caps []string) bool {
	if len(caps) == 0 || len(caps) > NodeConfigMaxCaps {
		return false
	}
	seen := map[string]bool{}
	for _, c := range caps {
		if !capRe.MatchString(c) || seen[c] {
			return false
		}
		seen[c] = true
	}
	return true
}

// takeUpdateCheck removes the optional "update_check" key from a centre
// document and returns its at (0 when absent, not sent for, or
// malformed). ok is false only for a present key that is not an object
// {"at":<positive int>} while the cap was sent.
func takeUpdateCheck(doc *Record, sent bool) (int64, bool) {
	v, present := doc.Get("update_check")
	if !present {
		return 0, true
	}
	doc.Pop("update_check")
	if !sent {
		return 0, true
	}
	r, isRec := v.(*Record)
	if !isRec || !keysExactly(r, []string{"at"}) {
		return 0, false
	}
	at, ok := r.Int("at")
	if !ok || at <= 0 {
		return 0, false
	}
	return at, true
}

var (
	nodeConfigKeys = []string{"admin_sso", "center", "instance_id", "plans", "prices", "schema_version"}
	usageFamilies  = map[string]bool{"claude": true, "codex": true}
	seatRefRe      = regexp.MustCompile(`^sco_[0-9a-f]{32}$`)
)

// ValidSeatUsage reports whether u may be sent.
func ValidSeatUsage(u SeatUsage) bool {
	if !seatRefRe.MatchString(u.SeatRef) || len(u.Usage) > len(usageFamilies) {
		return false
	}
	for f, v := range u.Usage {
		if !usageFamilies[f] || v[0] < 0 || v[0] > 100 || v[1] < 0 || v[1] > 100 {
			return false
		}
	}
	for f, r := range u.Reset {
		if _, ok := u.Usage[f]; !ok || r <= 0 {
			return false
		}
	}
	return true
}

func validNodeConfig(doc *Record, instanceID string) bool {
	keys := nodeConfigKeys
	if _, ok := doc.Get("seat_policy"); ok {
		keys = []string{"admin_sso", "center", "instance_id", "plans", "prices", "schema_version", "seat_policy"}
	}
	if !keysExactly(doc, keys) {
		return false
	}
	if v, ok := doc.Int("schema_version"); !ok || v != 1 {
		return false
	}
	if id, ok := doc.Str("instance_id"); !ok || id != instanceID {
		return false
	}
	center, ok := doc.Str("center")
	u, err := url.Parse(center)
	if !ok || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	sso, _ := doc.Get("admin_sso")
	ssoRec, ok := sso.(*Record)
	if !ok || !keysExactly(ssoRec, []string{"secret"}) {
		return false
	}
	if s, ok := ssoRec.Str("secret"); !ok || !secret64Re.MatchString(s) {
		return false
	}
	plans, _ := doc.Get("plans")
	if list, ok := plans.([]any); !ok || len(list) > 20 {
		return false
	}
	prices, _ := doc.Get("prices")
	_, ok = prices.(*Record)
	return ok
}

// ExchangeNodeConfig reports the revision the instance applied (and the
// usage and workspaces of its main-site seats, workspaces.go) and returns the centre's revision and,
// when newer, the document. Any unexpected shape is an error.
func (t *AgentTransport) ExchangeNodeConfig(ctx context.Context, appliedRev int64, usage []SeatUsage, workspaces *SeatWorkspaces) (*NodeConfigReply, error) {
	return t.ExchangeNodeConfigIDE(ctx, appliedRev, usage, workspaces, nil)
}

// ExchangeNodeConfigIDE is ExchangeNodeConfig that also reports the
// node's cloud IDE route labels ("ide_hosts"; nil = not sent, an empty
// list = no IDE hostnames). The centre points <label>.<zone> at this
// node's tunnel for each one.
func (t *AgentTransport) ExchangeNodeConfigIDE(ctx context.Context, appliedRev int64, usage []SeatUsage, workspaces *SeatWorkspaces, ideHosts []string) (*NodeConfigReply, error) {
	return t.ExchangeNodeConfigFull(ctx, appliedRev, usage, workspaces, ideHosts, nil)
}

// ExchangeNodeConfigFull is ExchangeNodeConfigIDE that also reports the
// node's version and last automatic update ("node_release", nil = not
// sent; noderelease.go).
func (t *AgentTransport) ExchangeNodeConfigFull(ctx context.Context, appliedRev int64, usage []SeatUsage, workspaces *SeatWorkspaces, ideHosts []string, release *NodeRelease) (*NodeConfigReply, error) {
	return t.ExchangeNodeConfigCaps(ctx, appliedRev, usage, workspaces, ideHosts, release, nil)
}

// ExchangeNodeConfigCaps is ExchangeNodeConfigFull that also sends the
// node's caps ("caps":["update_check"], nil = not sent; node 1.0.14).
func (t *AgentTransport) ExchangeNodeConfigCaps(ctx context.Context, appliedRev int64, usage []SeatUsage, workspaces *SeatWorkspaces, ideHosts []string, release *NodeRelease, caps []string) (*NodeConfigReply, error) {
	return t.ExchangeNodeConfigExtra(ctx, appliedRev, usage, workspaces, ideHosts, release, caps, NodeConfigExtra{})
}

// ExchangeNodeConfigExtra is ExchangeNodeConfigCaps with the 1.0.15
// additions (nodeconfig115.go), each sent only with its cap.
func (t *AgentTransport) ExchangeNodeConfigExtra(ctx context.Context, appliedRev int64, usage []SeatUsage, workspaces *SeatWorkspaces, ideHosts []string, release *NodeRelease, caps []string, extra NodeConfigExtra) (*NodeConfigReply, error) {
	if err := t.Gate(); err != nil {
		return nil, err
	}
	if caps != nil && !ValidCaps(caps) {
		return nil, fmt.Errorf("%w: invalid caps", ErrCredentials)
	}
	sentUpdateCheck, sentPolicy, sentUpstream, sentDiag, sentRelays, sentRebind := false, false, false, false, false, false
	sentSeatIso, sentLatency, sentActivity := false, false, false
	for _, c := range caps {
		switch c {
		case CapUpdateCheck:
			sentUpdateCheck = true
		case CapSeatPolicy:
			sentPolicy = true
		case CapUpstreamState:
			sentUpstream = true
		case CapSeatDiag:
			sentDiag = true
		case CapRelayLegs:
			sentRelays = true
		case CapOwnerRebind:
			sentRebind = true
		case CapSeatIsoOK, CapSeatIsoDegraded:
			sentSeatIso = true
		case CapLatencyProbe:
			sentLatency = true
		case CapSeatActivity:
			sentActivity = true
		}
	}
	if sentLatency && len(extra.Latency) > 0 && !ValidLatency(extra.Latency) {
		return nil, fmt.Errorf("%w: invalid latency report", ErrCredentials)
	}
	if sentSeatIso && len(extra.SeatIsoCodes) > 0 && !ValidSeatIsoCodes(extra.SeatIsoCodes) {
		return nil, fmt.Errorf("%w: invalid seat isolation codes", ErrCredentials)
	}
	if sentRebind && extra.RebindAck != nil && !ValidRebindAck(extra.RebindAck) {
		return nil, fmt.Errorf("%w: invalid owner rebind ack", ErrCredentials)
	}
	if sentUpstream && extra.Upstream != nil && !ValidUpstream(extra.Upstream) {
		return nil, fmt.Errorf("%w: invalid upstream state", ErrCredentials)
	}
	if ideHosts != nil && !ValidIDEHosts(ideHosts) {
		return nil, fmt.Errorf("%w: invalid ide hosts", ErrCredentials)
	}
	if appliedRev < 0 || len(usage) > NodeConfigMaxUsage {
		return nil, fmt.Errorf("%w: invalid node-config request", ErrCredentials)
	}
	if workspaces != nil && !ValidSeatWorkspaces(workspaces) {
		return nil, fmt.Errorf("%w: invalid workspaces", ErrCredentials)
	}
	if release != nil && !ValidNodeRelease(release) {
		return nil, fmt.Errorf("%w: invalid node release", ErrCredentials)
	}
	usageList := []any{}
	seen := map[string]bool{}
	for _, u := range usage {
		if !ValidSeatUsage(u) || seen[u.SeatRef] {
			return nil, fmt.Errorf("%w: invalid usage", ErrCredentials)
		}
		seen[u.SeatRef] = true
		fams := map[string]any{}
		for f, v := range u.Usage {
			m := map[string]any{"h5": v[0], "week": v[1]}
			if r, ok := u.Reset[f]; ok {
				m["h5_reset"] = r
			}
			fams[f] = m
		}
		row := map[string]any{"seat_ref": u.SeatRef, "usage": fams}
		if d, ok := extra.SeatDiag[u.SeatRef]; ok && sentDiag {
			for k, raw := range map[string]json.RawMessage{"seat_error": d.SeatError, "ide_diag": d.IDEDiag} {
				if raw == nil {
					continue
				}
				if !validDiagObject(raw) {
					return nil, fmt.Errorf("%w: invalid seat diagnostics", ErrCredentials)
				}
				v, err := ParseOrderedJSON(raw)
				if err != nil {
					return nil, fmt.Errorf("%w: invalid seat diagnostics", ErrCredentials)
				}
				row[k] = v
			}
		}
		if a, ok := extra.SeatActivity[u.SeatRef]; ok && sentActivity {
			if !a.Valid() {
				return nil, fmt.Errorf("%w: invalid seat activity", ErrCredentials)
			}
			row["last_active"], row["conv_24h"] = a.LastActive, a.Conv24h
		}
		usageList = append(usageList, row)
	}
	var reply *NodeConfigReply
	err := t.Credentials.Locked(func() error {
		rec, err := t.Credentials.Read()
		if err != nil {
			return err
		}
		phase, _ := rec.Str("phase")
		if phase != "ready" {
			return fmt.Errorf("%w: ready record required", ErrCredentials)
		}
		access, _ := rec.Str("access")
		pendingAccess, pending, err := "", false, error(nil)
		if sentRebind {
			// owner rebind window: the kept new-owner grant (pending_grant.go)
			if pendingAccess, pending, err = t.pendingAccess(ctx, rec); err != nil {
				return err
			}
		}
		if pending {
			access = pendingAccess
		} else {
			expiresAt, ok := rec.Int("access_expires_at")
			nowMs := int64(t.Credentials.Clock() * 1000)
			if !ok || expiresAt <= nowMs {
				return fmt.Errorf("%w: unexpired access required", ErrCredentials)
			}
		}
		payload := map[string]any{
			"schema_version": int64(1),
			"instance_id":    t.Credentials.Binding.InstanceID,
			"applied_rev":    appliedRev,
		}
		if len(usageList) > 0 {
			payload["usage"] = usageList
		}
		if workspaces != nil {
			payload["workspaces"] = workspaces.payload()
		}
		if ideHosts != nil {
			list := make([]any, 0, len(ideHosts))
			for _, h := range ideHosts {
				list = append(list, h)
			}
			payload["ide_hosts"] = list
		}
		if release != nil {
			payload["node_release"] = release.payload()
		}
		if sentUpstream && extra.Upstream != nil {
			list := make([]any, 0, len(extra.Upstream))
			spend := extra.UpstreamSpend && hasCapString(caps, CapUpstreamSpend)
			for _, r := range extra.Upstream {
				list = append(list, r.payload(spend))
			}
			payload["upstream"] = list
		}
		if caps != nil {
			list := make([]any, 0, len(caps))
			for _, c := range caps {
				list = append(list, c)
			}
			payload["caps"] = list
		}
		if sentLatency && len(extra.Latency) > 0 {
			list := make([]any, 0, len(extra.Latency))
			for _, l := range extra.Latency {
				e := map[string]any{"probe": l.Probe, "median_ms": l.MedianMS, "samples": l.Samples}
				if l.Proxied {
					e["proxied"] = true
				}
				list = append(list, e)
			}
			payload["latency"] = list
		}
		if sentSeatIso && len(extra.SeatIsoCodes) > 0 {
			list := make([]any, 0, len(extra.SeatIsoCodes))
			for _, c := range extra.SeatIsoCodes {
				list = append(list, c)
			}
			payload["seat_iso_codes"] = list
		}
		if sentRebind && extra.RebindAck != nil {
			a := extra.RebindAck
			payload["owner_rebind_ack"] = map[string]any{"rebind_id": a.RebindID, "status": a.Status, "code": a.Code}
		}
		value, err := t.Request(ctx, rec, NodeConfigPath, payload, &access)
		if err != nil {
			return err
		}
		body, ok := value.(*Record)
		var accepts []string
		if ok && body.Has("accepts") {
			list, isList := mustGet(body, "accepts").([]any)
			if !isList || len(list) > NodeConfigMaxCaps {
				return fmt.Errorf("%w: node-config accepts shape required", ErrCredentials)
			}
			for _, x := range list {
				c, isStr := x.(string)
				if !isStr || !capRe.MatchString(c) {
					return fmt.Errorf("%w: node-config accepts shape required", ErrCredentials)
				}
				accepts = append(accepts, c)
			}
			body.Pop("accepts")
		}
		var rebindOut NodeConfigReply
		if ok && sentRebind && !takeRebind(body, &rebindOut) {
			return fmt.Errorf("%w: node-config owner_rebind shape required", ErrCredentials)
		}
		var probes []LatencyProbe
		probesSent := false
		if ok {
			list, present, good := takeLatencyProbes(body, sentLatency)
			if !good {
				return fmt.Errorf("%w: node-config latency_probes shape required", ErrCredentials)
			}
			probes, probesSent = list, present
		}
		var relays []Relay
		relaysSent := false
		if ok {
			list, present, good := takeRelays(body, sentRelays)
			if !good {
				return fmt.Errorf("%w: node-config relays shape required", ErrCredentials)
			}
			relays, relaysSent = list, present
		}
		if !ok || !keysExactly(body, []string{"config", "rev"}) {
			return fmt.Errorf("%w: node-config response shape required", ErrCredentials)
		}
		rev, ok := body.Int("rev")
		if !ok || rev < 1 {
			return fmt.Errorf("%w: node-config rev required", ErrCredentials)
		}
		out := &NodeConfigReply{Rev: rev, Accepts: accepts, Relays: relays, RelaysSent: relaysSent,
			RebindToken: rebindOut.RebindToken, RebindAckID: rebindOut.RebindAckID, RebindAckState: rebindOut.RebindAckState,
			LatencyProbes: probes, LatencyProbesSent: probesSent}
		cfg, _ := body.Get("config")
		switch c := cfg.(type) {
		case nil:
		case *Record:
			at, ok := takeUpdateCheck(c, sentUpdateCheck)
			if !ok {
				return fmt.Errorf("%w: node-config update_check shape required", ErrCredentials)
			}
			out.UpdateCheckAt = at
			if list, present, good := takeRelays(c, sentRelays); !good {
				return fmt.Errorf("%w: node-config relays shape required", ErrCredentials)
			} else if present && !out.RelaysSent {
				out.Relays, out.RelaysSent = list, true
			} else if sentRelays && !out.RelaysSent {
				out.Relays, out.RelaysSent = []Relay{}, true // a document without relays: legs off
			}
			if !takeSeatPolicy(c, sentPolicy) {
				return fmt.Errorf("%w: node-config seat_policy shape required", ErrCredentials)
			}
			if !validNodeConfig(c, t.Credentials.Binding.InstanceID) {
				return fmt.Errorf("%w: node-config document shape required", ErrCredentials)
			}
			out.Config = c
		default:
			return fmt.Errorf("%w: node-config document shape required", ErrCredentials)
		}
		reply = out
		return nil
	})
	return reply, err
}

func hasCapString(caps []string, c string) bool {
	for _, x := range caps {
		if x == c {
			return true
		}
	}
	return false
}
