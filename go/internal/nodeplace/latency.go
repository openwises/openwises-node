package nodeplace

// latency.go — node round-trip times to OUR OWN fixed probe points (-18
// rules 2 and 4, Kris 2026-11-28). The location is never derived from an
// IP address: no geolocation database, no CF-IPCountry, no remote address.
// The only inputs are (a) where our own probe points stand (probeTable,
// fixed in code) and (b) the round trips the node measured to them and
// reported in its node-config exchange (nodeconfig/latency.go, cap
// latency_probe; node side: docs/node-latency-probe-spec.md).
//
//	node_latency  instance + probe -> median ms, sample count, updated.
//
// Readers use only rows younger than LatencyFresh. The data feeds the
// owner's city SUGGESTION (rank.go, directory.LatencySuggestion) and the
// admin location hint (hint.go); neither ever sets or blocks a location.

import (
	"context"
	"encoding/json"
	"regexp"
	"sort"
)

// Probe is one of our own fixed probe points. A node measures the TCP
// connect time to Host:Port (docs/node-latency-probe-spec.md).
type Probe struct {
	ID     string // "c-<cc>-<n>" for a centre, the relay id for a relay
	Host   string // a public name of the box itself (no CDN in front)
	Port   int
	CityID string // where the box stands (cities.go id)
}

// probeTable: the centre (zqk, Germany) and the relay r-de-1 (Germany),
// both on boxes we run. These are the only fixed probe points today;
// r-de-2 / r-sg-1 / r-fr-1 in the code are test fixtures only. Add a row
// for every new relay or centre box (its id, public name, port, city):
// the nodes get the list in every exchange, so no node release is needed.
// Both cities are the German hosting region (Frankfurt); within Germany
// the error is under ±5 ms, well inside the model's tolerance.
var probeTable = []Probe{
	{ID: "c-de-1", Host: "openwises.com", Port: 443, CityID: "de-frankfurt"},
	{ID: "r-de-1", Host: "relay-de.openwises.com", Port: 8443, CityID: "de-frankfurt"},
}

// Probes is the probe list sent to nodes with the latency_probe cap.
func Probes() []Probe { return append([]Probe(nil), probeTable...) }

// ProbeByID is the probe point of id.
func ProbeByID(id string) (Probe, bool) {
	for _, p := range probeTable {
		if p.ID == id {
			return p, true
		}
	}
	return Probe{}, false
}

// Report bounds (strict validation of the wire field "latency").
const (
	MaxLatencyProbes  = 16         // entries in one report
	LatencyMaxMs      = 3000       // a median above this is not a usable RTT
	LatencyMaxSamples = 20         // samples per probe (the spec asks for 5)
	LatencyFresh      = 14 * 86400 // seconds a stored row stays usable
)

// LatencySchema holds the latest report per node and probe point.
const LatencySchema = `CREATE TABLE IF NOT EXISTS node_latency(instance_id TEXT NOT NULL,probe_id TEXT NOT NULL,median_ms INTEGER NOT NULL,samples INTEGER NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(instance_id,probe_id))`

// RTT is the node's measured round trip to one probe point. Proxied
// (node 1.0.21 wire field "proxied":true): the probe host resolved to a
// fake-ip / non-public range or the agent runs behind a proxy, so the
// time is not the path to our box: never used for the city suggestion
// or a contradiction hint, shown to administrators as 「经代理，仅供参考」.
type RTT struct {
	ProbeID  string
	MedianMs int64
	Samples  int64
	Proxied  bool
}

// LatencyProxiedSchema marks the stored rows a node reported as proxied
// (a separate table: node_latency keeps its columns on every store).
const LatencyProxiedSchema = `CREATE TABLE IF NOT EXISTS node_latency_proxied(instance_id TEXT NOT NULL,probe_id TEXT NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(instance_id,probe_id))`

var probeIDRe = regexp.MustCompile(`^[a-z]-[a-z0-9-]{1,30}$`)

func wireInt(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		if x == float64(int64(x)) {
			return int64(x), true
		}
	case int:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	}
	return 0, false
}

// ParseLatency validates the wire field "latency":
//
//	[{"probe":"c-de-1","median_ms":38,"samples":5},…]
//
// Each entry has exactly those keys; probe is a well-formed id, at most
// once; 0 <= median_ms <= LatencyMaxMs; 1 <= samples <= LatencyMaxSamples;
// at most MaxLatencyProbes entries. Anything else drops the whole report
// (ok false). Well-formed entries for a probe point this centre does not
// know (a removed relay) are skipped.
func ParseLatency(v any) ([]RTT, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > MaxLatencyProbes {
		return nil, false
	}
	seen := map[string]bool{}
	out := []RTT{}
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok || (len(m) != 3 && len(m) != 4) {
			return nil, false
		}
		// Optional "proxied", only ever true (the agent omits false).
		proxied := false
		if len(m) == 4 {
			if v, ok := m["proxied"].(bool); !ok || !v {
				return nil, false
			}
			proxied = true
		}
		id, ok := m["probe"].(string)
		if !ok || !probeIDRe.MatchString(id) || seen[id] {
			return nil, false
		}
		seen[id] = true
		ms, ok1 := wireInt(m["median_ms"])
		n, ok2 := wireInt(m["samples"])
		if !ok1 || !ok2 || ms < 0 || ms > LatencyMaxMs || n < 1 || n > LatencyMaxSamples {
			return nil, false
		}
		if _, known := ProbeByID(id); known {
			out = append(out, RTT{ProbeID: id, MedianMs: ms, Samples: n, Proxied: proxied})
		}
	}
	return out, true
}

// MinPlausibleMs (2026-11-28, #56 on 1.0.21 reported 0 and 1 ms to the
// German probes from a VM in Asia): a stored median below the physical
// floor of the shortest possible path, a node in the probe's own city
// (MinRTTms(0) = 0), plus the SlackMs margin is not a measurement of the
// path to our box. A local proxy, NAT or transparent egress answered the
// handshake. Such a sample is "no data" for the suggestion and the admin
// hint.
const MinPlausibleMs = 0 + SlackMs

// PlausibleRTT reports whether a median can be a real round trip to a
// probe point (see MinPlausibleMs).
func PlausibleRTT(medianMs int64) bool { return float64(medianMs) >= MinRTTms(0)+SlackMs }

// LatencyOf is the node's fresh, plausible round trips to known probe
// points, by probe id ("" instance or a missing table: none).
func LatencyOf(ctx context.Context, q Querier, instanceID string, now int64) []RTT {
	out := []RTT{}
	if instanceID == "" {
		return out
	}
	rows, err := q.QueryContext(ctx, `SELECT probe_id,median_ms,samples FROM node_latency l WHERE instance_id=? AND updated>=?
 AND NOT EXISTS(SELECT 1 FROM node_latency_proxied p WHERE p.instance_id=l.instance_id AND p.probe_id=l.probe_id) ORDER BY probe_id`, instanceID, now-LatencyFresh)
	if err != nil {
		// A store without the proxied table (older schema): every row.
		if rows, err = q.QueryContext(ctx, `SELECT probe_id,median_ms,samples FROM node_latency WHERE instance_id=? AND updated>=? ORDER BY probe_id`, instanceID, now-LatencyFresh); err != nil {
			return out
		}
	}
	defer rows.Close()
	for rows.Next() {
		var r RTT
		if rows.Scan(&r.ProbeID, &r.MedianMs, &r.Samples) == nil {
			if _, ok := ProbeByID(r.ProbeID); ok && PlausibleRTT(r.MedianMs) {
				out = append(out, r)
			}
		}
	}
	return out
}

// AdminLatency is every fresh stored row of instanceID for the admin node
// page, with its flags: Proxied (「经代理，仅供参考」) and Plausible (false:
// under the physical floor, ignored). Never used for a location.
func AdminLatency(ctx context.Context, q Querier, instanceID string, now int64) []AdminRTT {
	out := []AdminRTT{}
	rows, err := q.QueryContext(ctx, `SELECT l.probe_id,l.median_ms,l.samples,CASE WHEN p.instance_id IS NULL THEN 0 ELSE 1 END
 FROM node_latency l LEFT JOIN node_latency_proxied p ON p.instance_id=l.instance_id AND p.probe_id=l.probe_id WHERE l.instance_id=? AND l.updated>=? ORDER BY l.probe_id`, instanceID, now-LatencyFresh)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var r AdminRTT
		var px int64
		if rows.Scan(&r.ProbeID, &r.MedianMs, &r.Samples, &px) == nil {
			r.Proxied, r.Plausible = px == 1, PlausibleRTT(r.MedianMs)
			out = append(out, r)
		}
	}
	return out
}

// AdminRTT is one stored round trip as the admin node page shows it.
type AdminRTT struct {
	RTT
	Plausible bool
}

// StoredLatency is the LatencySource of the admin hint: every node's
// fresh rows as samples from probe points with a known city.
func StoredLatency(ctx context.Context, q Querier, now int64) map[string][]LatencySample {
	out := map[string][]LatencySample{}
	rows, err := q.QueryContext(ctx, `SELECT l.instance_id,l.probe_id,l.median_ms,l.samples,CASE WHEN p.instance_id IS NULL THEN 0 ELSE 1 END
 FROM node_latency l LEFT JOIN node_latency_proxied p ON p.instance_id=l.instance_id AND p.probe_id=l.probe_id WHERE l.updated>=?`, now-LatencyFresh)
	if err != nil {
		if rows, err = q.QueryContext(ctx, `SELECT instance_id,probe_id,median_ms,samples,0 FROM node_latency WHERE updated>=?`, now-LatencyFresh); err != nil {
			return out
		}
	}
	defer rows.Close()
	for rows.Next() {
		var iid, pid string
		var ms, n, px int64
		if rows.Scan(&iid, &pid, &ms, &n, &px) != nil || !PlausibleRTT(ms) {
			continue
		}
		p, ok := ProbeByID(pid)
		if !ok {
			continue
		}
		c, ok := byID[p.CityID]
		if !ok {
			continue
		}
		out[iid] = append(out[iid], LatencySample{VantageContinent: c.Continent, RTTms: ms, ProbeID: pid, ProbeCity: p.CityID, Samples: n, Proxied: px == 1})
	}
	for iid := range out {
		s := out[iid]
		sort.Slice(s, func(i, j int) bool { return s[i].ProbeID < s[j].ProbeID })
	}
	return out
}
