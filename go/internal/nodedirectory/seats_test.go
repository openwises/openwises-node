package directory

import "testing"

// TestSeatCatalogParity mirrors website/test_seat_catalog.py
// CatalogTests (main 8c3ebe9) tier-key cases.
func TestSeatCatalogParity(t *testing.T) {
	for _, tc := range []struct {
		provider, raw, want string
		ok                  bool
	}{
		{"claude", "Pro", "claude-pro", true},
		{"codex", "pro", "codex-pro", true},
		{"claude", "chatgpt_pro", "", false},
		{"claude", "Claude Max", "claude-max-5x", true},
		{"codex", "ChatGPT Plus", "codex-plus", true},
		{"claude", "claude-max-20x", "claude-ultra", true},
		{"claude", "Ultra", "claude-ultra", true},
		{"api", "pro", "", false},
	} {
		if key, ok := TierKey(tc.provider, tc.raw); ok != tc.ok || key != tc.want {
			t.Errorf("TierKey(%q,%q) = %q,%v want %q,%v", tc.provider, tc.raw, key, ok, tc.want, tc.ok)
		}
	}
}

// TestSeatCatalogProlite mirrors the main 1f29365 prolite additions:
// the codex-prolite tier (3 seats), its alias group and its place in
// the catalog order.
func TestSeatCatalogProlite(t *testing.T) {
	for _, tc := range []struct {
		provider, raw, want string
		ok                  bool
	}{
		{"codex", "prolite", "codex-prolite", true},
		{"codex", "Pro Lite", "codex-prolite", true},
		{"codex", "ChatGPT Pro Lite", "codex-prolite", true},
		{"codex", "codex-prolite", "codex-prolite", true},
		{"claude", "prolite", "", false},
	} {
		if key, ok := TierKey(tc.provider, tc.raw); ok != tc.ok || key != tc.want {
			t.Errorf("TierKey(%q,%q) = %q,%v want %q,%v", tc.provider, tc.raw, key, ok, tc.want, tc.ok)
		}
	}
	// Catalog order: prolite sits between plus and pro, as in Python.
	plus, lite, pro := -1, -1, -1
	for i, key := range SeatTierOrder {
		switch key {
		case "codex-plus":
			plus = i
		case "codex-prolite":
			lite = i
		case "codex-pro":
			pro = i
		}
	}
	if !(0 <= plus && plus < lite && lite < pro) {
		t.Errorf("SeatTierOrder = %v, want codex-plus < codex-prolite < codex-pro", SeatTierOrder)
	}
	tier, ok := DefaultSeatTiers()["codex-prolite"]
	if !ok || tier.Provider != "codex" || tier.Seats != 3 || !tier.Active {
		t.Errorf("codex-prolite = %+v present=%v, want codex/3/active", tier, ok)
	}
}
