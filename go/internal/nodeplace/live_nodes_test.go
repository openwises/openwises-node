package nodeplace

import "testing"

// The live listings at -18 deploy (2026-11-27) must all map to a city so
// enforcement never strands an on-sale node: 河内 #3 and 嘉林 #19.
func TestLiveListingsMap(t *testing.T) {
	for _, c := range []struct{ cc, zh, en, want string }{
		{"VN", "河内", "Hanoi", "vn-hanoi"},
		{"VN", "嘉林", "Gia Lam", "vn-gia-lam"},
	} {
		if got, ok := Match(c.cc, c.zh, c.en); !ok || got.ID != c.want {
			t.Fatalf("%s/%s: got %q want %q", c.zh, c.en, got.ID, c.want)
		}
	}
}
