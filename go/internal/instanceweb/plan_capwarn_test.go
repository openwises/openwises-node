package instanceweb

import "testing"

func TestLowCostCap(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{
		{nil, false}, {"", false}, {0.0, false}, {int64(0), false},
		{1.0, true}, {"1.0", true}, {[]byte("9.99"), true}, {int64(5), true},
		{10.0, false}, {49.47, false}, {"200", false}, {"x", false},
	} {
		if got := lowCostCap(c.v); got != c.want {
			t.Errorf("lowCostCap(%#v) = %v, want %v", c.v, got, c.want)
		}
	}
}
