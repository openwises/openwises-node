package metering

import "testing"

func TestPercentNeverZeroForSpend(t *testing.T) {
	for _, c := range []struct {
		spent, cap int64
		want       int
	}{{0, 100, 0}, {1, 1000000, 1}, {99, 10000, 1}, {150, 10000, 1}, {5000, 10000, 50}, {20000, 10000, 100}, {5, 0, 0}} {
		if got := (FamilyWindowUsage{Spent: c.spent, Cap: c.cap}).Percent(); got != c.want {
			t.Fatal(c, got)
		}
	}
}
