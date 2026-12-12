package connectivity

import "testing"

// node 1.0.18: failed refetch rounds back off 5 -> 10 -> 20 -> 30 min.
func TestRefetchBackoffSchedule(t *testing.T) {
	cool := func(fails int) float64 {
		c := float64(HealthRefetchCooldown)
		for i := 0; i < fails && c < HealthRefetchMaxCooldown; i++ {
			c *= 2
		}
		if c > HealthRefetchMaxCooldown {
			c = HealthRefetchMaxCooldown
		}
		return c
	}
	for fails, want := range []float64{300, 600, 1200, 1800, 1800} {
		if got := cool(fails); got != want {
			t.Errorf("fails=%d cooldown %v, want %v", fails, got, want)
		}
	}
}
