package nodeplace

// hint.go — location sanity hint (-18 rule 4): when a node's measured
// latency clearly contradicts its city, the administrators get one hint in
// 节点告警 (nodealerts KindLocationHint). Never an owner alert, never a
// change of the location, never a block of anything.
//
// Data (-18 rule 3, 2026-11-28): LatencySource is StoredLatency — the
// round trips each node measured to our own fixed probe points
// (latency.go, cap latency_probe), each with the probe point's city.
// Never an IP lookup: desktop_perf (CF-IPCountry) and remote addresses
// are not used.
//
// RULE (probe points): a probe point with at least HintMinSamples samples
// whose median is more than SlackMs under the physical floor for the
// distance from the probe point's city to the node's city (rank.go
// MinRTTms: faster than light in fibre) contradicts the city. Detail
// "probe:<probe id>:<median ms>:<floor ms>".
//
// RULE (other vantage points, kept for sources without a city): at least
// HintMinSamples samples from vantage points on one continent other than
// the node city's, with a median round trip under HintNearMs, contradict
// the city. Detail "near:<continent>:<median ms>".
//
// The hint is recorded once per node and city (node_location_hints) and
// disappears when the samples no longer contradict it or the city changes.

import (
	"context"
	"math"
	"sort"
	"strconv"
)

// HintSchema records the open hint of each node.
const HintSchema = `CREATE TABLE IF NOT EXISTS node_location_hints(instance_id TEXT PRIMARY KEY,city_id TEXT NOT NULL,since INTEGER NOT NULL,detail TEXT NOT NULL)`

// Thresholds (see the file comment).
const (
	HintMinSamples = 3
	HintNearMs     = 25
)

// LatencySample is one round trip to a node from a vantage point whose
// place is known without any IP lookup. A probe point sample (ProbeID
// set) carries the median of Samples measurements and the probe point's
// city; other samples are single measurements.
type LatencySample struct {
	VantageContinent string
	RTTms            int64
	ProbeID          string
	ProbeCity        string
	Samples          int64
	// Proxied: the node reported it through a proxy (RTT.Proxied); it
	// never contradicts a city.
	Proxied bool
}

// LatencySource gives the recent samples per instance (nil: no source; the
// pass then raises nothing). Default: the probe point reports.
var LatencySource func(ctx context.Context, q Querier, now int64) map[string][]LatencySample = StoredLatency

// Contradicts applies the rules to the samples of a node in city c.
func Contradicts(c City, samples []LatencySample) (string, bool) {
	probes := []LatencySample{}
	for _, s := range samples {
		if s.ProbeID != "" {
			probes = append(probes, s)
		}
	}
	sort.Slice(probes, func(i, j int) bool { return probes[i].ProbeID < probes[j].ProbeID })
	for _, s := range probes {
		if s.Samples < HintMinSamples || s.RTTms < 0 || !PlausibleRTT(s.RTTms) || s.Proxied {
			continue
		}
		d, ok := DistanceKm(s.ProbeCity, c.ID)
		if !ok {
			continue
		}
		if floor := MinRTTms(d); float64(s.RTTms)+SlackMs < floor {
			return "probe:" + s.ProbeID + ":" + strconv.FormatInt(s.RTTms, 10) + ":" + strconv.FormatInt(int64(math.Floor(floor)), 10), true
		}
	}
	by := map[string][]int64{}
	for _, s := range samples {
		if s.ProbeID == "" && s.VantageContinent != "" && s.VantageContinent != c.Continent && s.RTTms >= 0 {
			by[s.VantageContinent] = append(by[s.VantageContinent], s.RTTms)
		}
	}
	conts := make([]string, 0, len(by))
	for k := range by {
		conts = append(conts, k)
	}
	sort.Strings(conts)
	for _, k := range conts {
		v := by[k]
		if len(v) < HintMinSamples {
			continue
		}
		sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
		if med := v[len(v)/2]; med < HintNearMs {
			return "near:" + k + ":" + strconv.FormatInt(med, 10), true
		}
	}
	return "", false
}

// Hint is one open location hint.
type Hint struct {
	CityID, Detail string
	Since          int64
}

// Hints are the open hints by instance.
func Hints(ctx context.Context, q Querier) map[string]Hint {
	out := map[string]Hint{}
	rows, err := q.QueryContext(ctx, `SELECT instance_id,city_id,since,detail FROM node_location_hints`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid string
		var h Hint
		if rows.Scan(&iid, &h.CityID, &h.Since, &h.Detail) == nil {
			out[iid] = h
		}
	}
	return out
}

// HintDB is what HintPass needs.
type HintDB interface {
	Querier
	Execer
}

// HintPass checks every node with a stored city against samples (nil:
// LatencySource, none without one). It records a hint once per node and
// city and drops hints that no longer hold; raised counts new hints. It
// writes node_location_hints only.
func HintPass(ctx context.Context, db HintDB, samples map[string][]LatencySample, now int64) (raised int, err error) {
	if samples == nil && LatencySource != nil {
		samples = LatencySource(ctx, db, now)
	}
	if _, err := db.ExecContext(ctx, HintSchema); err != nil {
		return 0, err
	}
	open := Hints(ctx, db)
	for iid, c := range StoredCities(ctx, db) {
		detail, bad := Contradicts(c, samples[iid])
		h, had := open[iid]
		delete(open, iid)
		switch {
		case bad && had && h.CityID == c.ID:
			// already raised for this city: once.
		case bad:
			if _, err := db.ExecContext(ctx, `INSERT INTO node_location_hints(instance_id,city_id,since,detail) VALUES(?,?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET city_id=excluded.city_id,since=excluded.since,detail=excluded.detail`, iid, c.ID, now, detail); err != nil {
				return raised, err
			}
			raised++
		case had:
			if _, err := db.ExecContext(ctx, `DELETE FROM node_location_hints WHERE instance_id=?`, iid); err != nil {
				return raised, err
			}
		}
	}
	for iid := range open { // no stored city any more
		if _, err := db.ExecContext(ctx, `DELETE FROM node_location_hints WHERE instance_id=?`, iid); err != nil {
			return raised, err
		}
	}
	return raised, nil
}
