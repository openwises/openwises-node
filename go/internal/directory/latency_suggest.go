package directory

// latency_suggest.go — the latency city suggestion (-18 rule 2, Kris
// 2026-11-28). When the node's time zone does not settle its city (a zone
// shared by several cities or countries, or no usable zone at all), the
// owner's city picker is preselected with the city that best fits the
// node's round trips to our own probe points (nodeplace/rank.go). It is a
// SUGGESTION only: shown as such, never saved, never a location change;
// the owner always confirms. A zone that names a single listed city is
// never overridden. No IP address, CF-IPCountry or remote address is read
// on this path (nodeplace TestNoIPOnHintPaths).

import (
	"context"
	"database/sql"

	"openwises/platform/internal/nodelocale"
	"openwises/platform/internal/nodeplace"
)

// sharedZones are IANA zones that one Windows / OS zone setting gives to
// computers in several countries (e.g. "SE Asia Standard Time" is
// Asia/Bangkok for TH, VN, KH and LA): the zone's own country plus these.
var sharedZones = map[string][]string{
	"Asia/Bangkok":    {"TH", "VN", "KH", "LA"},
	"Asia/Singapore":  {"SG", "MY", "PH", "BN"},
	"Asia/Riyadh":     {"SA", "KW", "QA"},
	"Europe/London":   {"GB", "IE", "PT", "ES"},
	"Europe/Berlin":   {"DE", "AT", "CH", "IT", "LU", "NL", "NO", "SE"},
	"Europe/Paris":    {"FR", "BE", "DK", "ES"},
	"Europe/Warsaw":   {"PL", "HR"},
	"Europe/Budapest": {"HU", "CZ", "SK"},
}

// TimezoneCandidates is the set of listed cities a node in zone tz may be
// in, and whether that is more than one (ambiguous). No usable zone:
// every city. A known zone: every city of its country (multi-country
// zones: of each of sharedZones). Exactly one city: not ambiguous, and
// the time zone prefill stands.
func TimezoneCandidates(tz string) ([]nodeplace.City, bool) {
	p, ok := nodelocale.PlaceForTimezone(tz)
	if !ok {
		all := nodeplace.Cities()
		return all, len(all) > 1
	}
	countries := sharedZones[tz]
	if len(countries) == 0 {
		countries = []string{p.Country}
	}
	var out []nodeplace.City
	seen := map[string]bool{}
	for _, cc := range countries {
		for _, c := range nodeplace.CitiesOf(cc) {
			if !seen[c.ID] {
				seen[c.ID] = true
				out = append(out, c)
			}
		}
	}
	return out, len(out) > 1
}

// SuggestDB reads the locale hint and the latency rows.
type SuggestDB interface {
	QueryRow(query string, args ...any) *sql.Row
	nodeplace.Querier
}

// LatencySuggestion is the latency model's city for instanceID when its
// time zone is ambiguous (see the file comment); ok false otherwise. It
// only reads.
func LatencySuggestion(db SuggestDB, instanceID string, now int64) (nodeplace.Suggestion, bool) {
	if instanceID == "" {
		return nodeplace.Suggestion{}, false
	}
	var tz string
	_ = db.QueryRow(`SELECT tz FROM node_locale_hints WHERE instance_id=?`, instanceID).Scan(&tz)
	cands, ambiguous := TimezoneCandidates(tz)
	if !ambiguous {
		return nodeplace.Suggestion{}, false
	}
	rtts := nodeplace.LatencyOf(context.Background(), db, instanceID, now)
	if len(rtts) == 0 {
		return nodeplace.Suggestion{}, false
	}
	return nodeplace.Suggest(cands, rtts)
}
