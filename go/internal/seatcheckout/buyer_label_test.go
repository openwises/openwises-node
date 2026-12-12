package seatcheckout

import (
	"testing"

	"openwises/platform/internal/nodepath"
)

// -15x: the provider-facing seat name, per language, never a host.
func TestBuyerLabel(t *testing.T) {
	ref := nodepath.Ref{No: 3, Country: "VN", City: "河内", CityEn: "Hanoi", Host: "n3.example.com", Domain: "n3.example.com"}
	for _, c := range []struct {
		ref  nodepath.Ref
		plan string
		lang string
		want string
	}{
		{ref, "Claude Max 席位", "zh", "VN 河内 #3 · Claude Max 席位"},
		{ref, "Claude Max seat", "en", "VN Hanoi #3 · Claude Max seat"},
		{ref, "Claude Max seat", "fr", "VN Hanoi #3 · Claude Max seat"},
		{nodepath.Ref{No: 3, Host: "n3.example.com"}, "1席位", "zh", "未设位置 #3 · 1席位"},
		{nodepath.Ref{No: 3, Host: "n3.example.com"}, "1 seat", "en", "No location #3 · 1 seat"},
		{nodepath.Ref{Host: "n3.example.com"}, "1席位", "zh", "1席位"},
	} {
		if got := buyerLabel(c.ref, c.plan, c.lang); got != c.want {
			t.Errorf("buyerLabel(%+v, %q) = %q, want %q", c.ref, c.plan, got, c.want)
		}
	}
}
