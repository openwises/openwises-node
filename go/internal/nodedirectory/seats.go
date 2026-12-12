package directory

import (
	"strings"
	"unicode"
)

// Seat tiers (ports website/seat_catalog.py @ main 1f29365, plus the
// seat columns and report path of regional_directory.py).
//
// How many member seats one upstream subscription account can carry,
// per plan tier. Data, not code: platform admins edit seat counts and
// active flags from the directory admin page; overrides persist as one
// JSON document in the accounts DB (seat_catalog row 'overrides') and
// take effect immediately, with no deployment and no instance upgrade.
// Raw plan names reported by providers are normalized through aliases
// scoped per provider, so a provider renaming a plan only ever needs a
// new alias entry. An undifferentiated Max report maps to the lower
// Max tier on purpose: the cap must never oversell on a guess.

// SeatTier is one catalog entry.
type SeatTier struct {
	Provider string
	NameZh   string
	NameEn   string
	Seats    int64
	Active   bool
}

// SeatTierOrder fixes the catalog iteration order (Python TIERS).
var SeatTierOrder = []string{"claude-pro", "claude-max-5x", "claude-ultra", "codex-plus", "codex-prolite", "codex-pro"}

// DefaultSeatTiers carries the user's confirmed draft numbers as the
// catalog's initial values (main 1f29365: the 8c3ebe9 five tiers plus codex-prolite, the gateway-reported 100-dollar tier at 3 seats); they are defaults of a
// data table, editable at runtime, never hard-coded onto cards.
func DefaultSeatTiers() map[string]SeatTier {
	return map[string]SeatTier{
		"claude-pro":    {Provider: "claude", NameZh: "Claude Pro", NameEn: "Claude Pro", Seats: 1, Active: true},
		"claude-max-5x": {Provider: "claude", NameZh: "Claude Max 5x", NameEn: "Claude Max 5x", Seats: 4, Active: true},
		// Ultra (formerly Max 20x) sells 8 seats, the same
		// number the centre's sale rule allows (nodeconfig.ClaudeSeatsPerUltra).
		"claude-ultra":  {Provider: "claude", NameZh: "Claude Ultra", NameEn: "Claude Ultra", Seats: 8, Active: true},
		"codex-plus":    {Provider: "codex", NameZh: "Codex Plus", NameEn: "Codex Plus", Seats: 1, Active: true},
		"codex-prolite": {Provider: "codex", NameZh: "Codex Pro Lite", NameEn: "Codex Pro Lite", Seats: 3, Active: true},
		"codex-pro":     {Provider: "codex", NameZh: "Codex Pro", NameEn: "Codex Pro", Seats: 5, Active: true},
	}
}

// seatAliases maps provider -> normalized raw name -> tier key.
var seatAliases = map[string]map[string]string{
	"claude": {
		"pro": "claude-pro", "claudepro": "claude-pro",
		"max": "claude-max-5x", "claudemax": "claude-max-5x",
		"max5x": "claude-max-5x", "claudemax5x": "claude-max-5x",
		"max20x": "claude-ultra", "claudemax20x": "claude-ultra",
		"ultra": "claude-ultra", "claudeultra": "claude-ultra",
	},
	"codex": {
		"plus": "codex-plus", "chatgptplus": "codex-plus", "codexplus": "codex-plus",
		"pro": "codex-pro", "chatgptpro": "codex-pro", "codexpro": "codex-pro",
		"prolite": "codex-prolite", "codexprolite": "codex-prolite", "chatgptprolite": "codex-prolite",
	},
}

// normalizeSeatRaw ports seat_catalog._norm: lowercase, alphanumerics
// only (Python str.isalnum is Unicode-aware).
func normalizeSeatRaw(raw string) string {
	var b strings.Builder
	for _, ch := range strings.ToLower(raw) {
		if unicode.IsLetter(ch) || unicode.IsDigit(ch) {
			b.WriteRune(ch)
		}
	}
	return b.String()
}

// TierKey resolves a provider + raw plan report to a catalog tier
// key (ports seat_catalog.tier_key). A raw value that already is a
// tier key resolves only for its own provider; aliases are scoped
// per provider, so another provider's names never resolve here.
// API-key upstreams have no plan and never resolve (provider "api").
func TierKey(provider, raw string) (string, bool) {
	if tier, ok := DefaultSeatTiers()[raw]; ok && tier.Provider == provider {
		return raw, true
	}
	if key, ok := seatAliases[provider][normalizeSeatRaw(raw)]; ok {
		return key, true
	}
	return "", false
}
