// nodehostname.go is a behavior-equivalent Go port of
// platform/app/openwises_connectivity/node_hostname.py (47 lines): one
// hostname contract for allocation, agent, provider and HTTPS validation.
package connectivity

import (
	"regexp"
	"strings"
)

// Countries is the ISO alpha-2 set from node_hostname.COUNTRIES, copied
// verbatim (it carries 'gb' and no 'uk'; 'xx' is handled separately).
var Countries = map[string]bool{
	"ad": true, "ae": true, "af": true, "ag": true, "ai": true, "al": true,
	"am": true, "ao": true, "aq": true, "ar": true, "as": true, "at": true,
	"au": true, "aw": true, "ax": true, "az": true, "ba": true, "bb": true,
	"bd": true, "be": true, "bf": true, "bg": true, "bh": true, "bi": true,
	"bj": true, "bl": true, "bm": true, "bn": true, "bo": true, "bq": true,
	"br": true, "bs": true, "bt": true, "bv": true, "bw": true, "by": true,
	"bz": true, "ca": true, "cc": true, "cd": true, "cf": true, "cg": true,
	"ch": true, "ci": true, "ck": true, "cl": true, "cm": true, "cn": true,
	"co": true, "cr": true, "cu": true, "cv": true, "cw": true, "cx": true,
	"cy": true, "cz": true, "de": true, "dj": true, "dk": true, "dm": true,
	"do": true, "dz": true, "ec": true, "ee": true, "eg": true, "eh": true,
	"er": true, "es": true, "et": true, "fi": true, "fj": true, "fk": true,
	"fm": true, "fo": true, "fr": true, "ga": true, "gb": true, "gd": true,
	"ge": true, "gf": true, "gg": true, "gh": true, "gi": true, "gl": true,
	"gm": true, "gn": true, "gp": true, "gq": true, "gr": true, "gs": true,
	"gt": true, "gu": true, "gw": true, "gy": true, "hk": true, "hm": true,
	"hn": true, "hr": true, "ht": true, "hu": true, "id": true, "ie": true,
	"il": true, "im": true, "in": true, "io": true, "iq": true, "ir": true,
	"is": true, "it": true, "je": true, "jm": true, "jo": true, "jp": true,
	"ke": true, "kg": true, "kh": true, "ki": true, "km": true, "kn": true,
	"kp": true, "kr": true, "kw": true, "ky": true, "kz": true, "la": true,
	"lb": true, "lc": true, "li": true, "lk": true, "lr": true, "ls": true,
	"lt": true, "lu": true, "lv": true, "ly": true, "ma": true, "mc": true,
	"md": true, "me": true, "mf": true, "mg": true, "mh": true, "mk": true,
	"ml": true, "mm": true, "mn": true, "mo": true, "mp": true, "mq": true,
	"mr": true, "ms": true, "mt": true, "mu": true, "mv": true, "mw": true,
	"mx": true, "my": true, "mz": true, "na": true, "nc": true, "ne": true,
	"nf": true, "ng": true, "ni": true, "nl": true, "no": true, "np": true,
	"nr": true, "nu": true, "nz": true, "om": true, "pa": true, "pe": true,
	"pf": true, "ph": true, "pk": true, "pl": true, "pm": true, "pn": true,
	"pr": true, "ps": true, "pt": true, "pw": true, "py": true, "qa": true,
	"re": true, "ro": true, "rs": true, "ru": true, "rw": true, "sa": true,
	"sb": true, "sc": true, "sd": true, "se": true, "sg": true, "sh": true,
	"si": true, "sj": true, "sk": true, "sl": true, "sm": true, "sn": true,
	"so": true, "sr": true, "ss": true, "st": true, "sv": true, "sx": true,
	"sy": true, "sz": true, "tc": true, "td": true, "tf": true, "tg": true,
	"th": true, "tj": true, "tk": true, "tl": true, "tm": true, "tn": true,
	"to": true, "tr": true, "tt": true, "tv": true, "tw": true, "tz": true,
	"ua": true, "ug": true, "um": true, "us": true, "uy": true, "uz": true,
	"va": true, "vc": true, "ve": true, "vg": true, "vi": true, "vn": true,
	"vu": true, "wf": true, "ws": true, "ye": true, "yt": true, "za": true,
	"zm": true, "zw": true,
}

// OriginCountryObservation mirrors node_hostname.OriginCountryObservation.
type OriginCountryObservation struct {
	InstanceID string
	Address    string
	Country    string
	ObservedAt int64
}

// CountryLookup is the server-injected origin observation source.
// A nil lookup, a nil result or an error all mean "xx", as in Python.
type CountryLookup func(instanceID string) (*OriginCountryObservation, error)

// NewCountry ports node_hostname.new_country: absence, errors, stale
// results or malformed/private-address observations never guess a
// country; registration remains possible with the explicit "xx" hint.
// (Python's "observed_at type is not int" rejection has no Go analog:
// the struct field is int64 by construction.)
func NewCountry(instanceID string, lookup CountryLookup, now int64) string {
	if lookup == nil {
		return "xx"
	}
	value, err := lookup(instanceID)
	if err != nil || value == nil ||
		value.InstanceID != instanceID ||
		now-value.ObservedAt < 0 || now-value.ObservedAt > 300 ||
		!Countries[strings.ToLower(value.Country)] ||
		!ClassifyAddress(value.Address).GlobalCandidate {
		return "xx"
	}
	return strings.ToLower(value.Country)
}

// ValidHostname ports node_hostname.valid_hostname: n<cc><32 hex>.<zone>
// with cc in COUNTRIES or "xx", or the OpenWises form ows<32 hex>.<zone>
// (owner 2026-11-13; accepted before any centre allocates it).
func ValidHostname(hostname, zone string) bool {
	if regexp.MustCompile(`^ows[a-f0-9]{32}\.` + regexp.QuoteMeta(zone) + `$`).MatchString(hostname) {
		return true
	}
	pattern := regexp.MustCompile(`^n([a-z]{2})[a-f0-9]{32}\.` + regexp.QuoteMeta(zone) + `$`)
	m := pattern.FindStringSubmatch(hostname)
	if m == nil {
		return false
	}
	return Countries[m[1]] || m[1] == "xx"
}

// IsLegacyHostname reports whether hostname has the pre-rename n<cc><hex> form.
func IsLegacyHostname(hostname, zone string) bool {
	return ValidHostname(hostname, zone) && strings.HasPrefix(hostname, "n")
}

// MovedHostname is the ows<hex> name a pre-rename n<cc><hex> name moves to
// (same 32 hex, same zone); "" when hostname is not a pre-rename name.
func MovedHostname(hostname, zone string) string {
	if !IsLegacyHostname(hostname, zone) {
		return ""
	}
	return "ows" + hostname[3:]
}

// HostnameMove reports whether old -> new is the one allowed node hostname
// change: a pre-rename n<cc><hex> name to its own ows<hex> name.
func HostnameMove(old, new, zone string) bool {
	return old != "" && new != "" && MovedHostname(old, zone) == new
}

// NewHostname allocates a node hostname. style "ows" gives ows<32 hex>;
// anything else keeps the pre-rename n<cc><32 hex> form, which every
// published agent accepts. Switch the centre to "ows" only after the
// public node installer ships an agent whose ValidHostname accepts it.
func NewHostname(style, country, zone string) string {
	if style == "ows" {
		return "ows" + tokenHex(16) + "." + zone
	}
	return "n" + country + tokenHex(16) + "." + zone
}
