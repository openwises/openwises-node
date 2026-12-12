package seatcheckout

import "testing"

func TestProRata(t *testing.T) {
	day := int64(86400)
	cases := []struct{ paid, paidAt, end, now, want int64 }{
		{3000, 0, 30 * day, 0, 3000},
		{3000, 0, 30 * day, 15 * day, 1500},
		{3000, 0, 30 * day, 30 * day, 0},
		{3000, 0, 30 * day, 40 * day, 0},
		{3000, 10, 10, 0, 3000}, // no span known: the whole invoice
		{0, 0, 30 * day, 0, 0},
		{3001, 0, 3, 1, 2000},
	}
	for _, c := range cases {
		if got := ProRata(c.paid, c.paidAt, c.end, c.now); got != c.want {
			t.Fatalf("ProRata(%d,%d,%d,%d) = %d, want %d", c.paid, c.paidAt, c.end, c.now, got, c.want)
		}
	}
}
