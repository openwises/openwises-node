// Package apiregion decides whether a client's country may use the node's
// Claude API (owner 2026-11-14): only countries and regions Anthropic
// supports. The country comes from the tunnel's CF-IPCountry header (the
// node is reachable only through its own tunnel). Nothing here hides the
// client's location or usage from upstream providers.
package apiregion

import (
	"os"
	"strings"
)

// supported is Anthropic's supported countries and territories list
// (https://www.anthropic.com/supported-countries, effective 2026-11-12).
// Mainland China, Hong Kong and Macau are not on it.
var supported = set("AL DZ AD AO AG AR AM AU AT AZ BS BH BD BB BE BZ BJ BT BO BA BW BR BN BG BF BI CV KH CM CA CF TD CL CO KM CG CD CR CI HR CY CZ DK DJ DM DO EC EG SV GQ ER EE SZ ET FJ FI FR GA GM GE DE GH GR GD GT GN GW GY HT HN HU IS IN ID IQ IE IL IT JM JP JO KZ KE KI KW KG LA LV LB LS LR LY LI LT LU MG MW MY MV ML MT MH MR MU MX FM MD MC MN ME MA MZ NA NR NP NL NZ NI NE NG MK NO OM PK PW PS PA PG PY PE PH PL PT QA RO RW KN LC VC WS SM ST SA SN RS SC SL SG SK SI SO SB ZA KR SS ES LK SD SR SE CH TW TJ TZ TH TL TG TO TT TN TR TM TV UG UA AE GB US UY UZ VU VA VN ZM ZW")

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, c := range strings.FieldsFunc(strings.ToUpper(s), func(r rune) bool { return r == ' ' || r == ',' || r == '\n' }) {
		m[c] = true
	}
	return m
}

// Policy is the allow-list plus explicit blocks. Env (both optional,
// comma-separated ISO codes): OPENWISES_API_ALLOWED_COUNTRIES replaces the
// default allow-list; OPENWISES_API_BLOCKED_COUNTRIES always blocks.
type Policy struct {
	allowed, blocked map[string]bool
}

// FromEnv is the policy from the environment and the default list.
func FromEnv(getenv func(string) string) Policy {
	if getenv == nil {
		getenv = os.Getenv
	}
	p := Policy{allowed: supported, blocked: set("CN HK MO T1")}
	if v := strings.TrimSpace(getenv("OPENWISES_API_ALLOWED_COUNTRIES")); v != "" {
		p.allowed = set(v)
	}
	for c := range set(getenv("OPENWISES_API_BLOCKED_COUNTRIES")) {
		p.blocked[c] = true
	}
	return p
}

// Allowed reports whether country may use the Claude API. An empty or
// unknown code (XX: no country, e.g. a private address) is not refused;
// T1 (Tor) is.
func (p Policy) Allowed(country string) bool {
	c := strings.ToUpper(strings.TrimSpace(country))
	if c == "" || c == "XX" {
		return true
	}
	if p.blocked[c] {
		return false
	}
	return p.allowed[c]
}

// Notice is the always-visible notice (zh, en).
func Notice(en bool) string {
	if en {
		return "The API may only be used in countries and regions supported by Anthropic. Do not use it from unsupported regions (including mainland China); doing so may lead to service termination."
	}
	return "接口仅限 Anthropic 支持的国家和地区使用。不支持地区（包括中国大陆）请勿使用，否则可能导致服务中止。"
}

// Refusal is the error shown when a request comes from an unsupported region.
func Refusal(en bool) string {
	if en {
		return "This API cannot be used from your country or region: Claude is only available where Anthropic supports it."
	}
	return "你所在的国家或地区不能使用此接口：Claude 只能在 Anthropic 支持的国家和地区使用。"
}
