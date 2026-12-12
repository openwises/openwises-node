package instanceweb

import "testing"

func TestCostMicros(t *testing.T) {
	for _, c := range []struct {
		in   any
		want int64
	}{{12.0, 12_000_000}, {int64(180), 180_000_000}, {"6.67", 6_670_000}, {nil, 0}, {0.0, 0}, {-1.0, 0}, {"x", 0}, {2e6, 0}} {
		if got := costMicros(c.in); got != c.want {
			t.Fatalf("%v: %d want %d", c.in, got, c.want)
		}
	}
}
