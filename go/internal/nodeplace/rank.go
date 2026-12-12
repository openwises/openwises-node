package nodeplace

// rank.go — the latency model (-18 rule 2): which listed city fits a
// node's round trips to our own probe points. Inputs are only the probe
// points' cities (latency.go) and the node's measured RTTs; never an IP.
//
// Model (deliberately simple; tune the constants on real data):
//
//	d        great-circle km from the probe point's city to the candidate
//	floor    d / FibreKmPerMs       light in fibre (~2/3 c) there and back
//	expected AccessMs + d * RouteFactor / FibreKmPerMs
//
// A candidate is impossible when some median is more than SlackMs under
// its floor (faster than light). The others are scored by the mean
// |median - expected| over the probe points; the lowest score wins. The
// result is only a suggestion: "high" when the best score is within
// HighErrMs and beats the runner-up by HighMarginMs, "medium" within
// MediumErrMs / MediumMarginMs, otherwise no suggestion at all. With probe
// points in one region only, the model measures distance from that region
// (a ring), so it separates candidates only when they lie at different
// distances; the candidate set is narrowed by the time zone first
// (directory.TimezoneCandidates) and more probe points sharpen it.

import (
	"math"
	"sort"
)

// Model constants.
const (
	FibreKmPerMs   = 100.0 // great-circle km per ms of round trip at 2/3 c
	RouteFactor    = 1.5   // real routes are longer than the great circle
	AccessMs       = 5.0   // last mile, stack and handshake overhead
	SlackMs        = 3.0   // tolerance under the physical floor
	HighErrMs      = 15.0
	HighMarginMs   = 10.0
	MediumErrMs    = 30.0
	MediumMarginMs = 5.0
)

// Confidence levels of a suggestion.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
)

// ExpectedRTTms is the model round trip over d great-circle km.
func ExpectedRTTms(km float64) float64 { return AccessMs + km*RouteFactor/FibreKmPerMs }

// MinRTTms is the physical floor over d great-circle km.
func MinRTTms(km float64) float64 { return km / FibreKmPerMs }

// Ranked is one feasible candidate and its score (mean error, ms).
type Ranked struct {
	City  City
	ErrMs float64
}

// Rank scores candidates against rtts (probe points of probeTable): the
// feasible ones, best first (ties by city id). Nil when no RTT is usable.
func Rank(candidates []City, rtts []RTT) []Ranked {
	type obs struct {
		city string
		ms   float64
	}
	var use []obs
	for _, r := range rtts {
		p, ok := ProbeByID(r.ProbeID)
		if !ok || r.Samples < 1 || !PlausibleRTT(r.MedianMs) {
			continue
		}
		if _, _, ok := Coord(p.CityID); ok {
			use = append(use, obs{p.CityID, float64(r.MedianMs)})
		}
	}
	if len(use) == 0 {
		return nil
	}
	out := []Ranked{}
	for _, c := range candidates {
		sum, ok := 0.0, true
		for _, o := range use {
			d, known := DistanceKm(o.city, c.ID)
			if !known || o.ms+SlackMs < MinRTTms(d) {
				ok = false
				break
			}
			sum += math.Abs(o.ms - ExpectedRTTms(d))
		}
		if ok {
			out = append(out, Ranked{City: c, ErrMs: sum / float64(len(use))})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ErrMs != out[j].ErrMs {
			return out[i].ErrMs < out[j].ErrMs
		}
		return out[i].City.ID < out[j].City.ID
	})
	return out
}

// Suggestion is a city the latency model suggests to the owner (never
// saved by itself).
type Suggestion struct {
	CityID     string
	Confidence string // ConfidenceHigh | ConfidenceMedium
}

// Suggest is the best candidate when the model is confident enough
// (see the file comment); ok false otherwise.
func Suggest(candidates []City, rtts []RTT) (Suggestion, bool) {
	r := Rank(candidates, rtts)
	if len(r) == 0 {
		return Suggestion{}, false
	}
	margin := math.Inf(1)
	if len(r) > 1 {
		margin = r[1].ErrMs - r[0].ErrMs
	}
	switch {
	case r[0].ErrMs <= HighErrMs && margin >= HighMarginMs:
		return Suggestion{CityID: r[0].City.ID, Confidence: ConfidenceHigh}, true
	case r[0].ErrMs <= MediumErrMs && margin >= MediumMarginMs:
		return Suggestion{CityID: r[0].City.ID, Confidence: ConfidenceMedium}, true
	}
	return Suggestion{}, false
}
