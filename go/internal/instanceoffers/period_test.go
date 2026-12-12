package instanceoffers

import "testing"

// #39 follow-up: half_year (6 months) is accepted; month/year are
// unchanged; anything else is still refused.
func TestHalfYearPeriod(t *testing.T) {
	base := func(period string) map[string]any {
		return map[string]any{"id": int64(1), "plan_id": int64(1), "name": "6 Months", "name_zh": "", "name_en": "", "ai_category": "",
			"seats": int64(1), "price_minor": int64(9900), "currency": "USD", "period": period, "enabled": true}
	}
	for _, p := range []string{"month", "half_year", "year"} {
		if o, ok := ValidateOffer(base(p)); !ok || o.Period != p {
			t.Errorf("%s refused", p)
		}
	}
	for _, p := range []string{"week", "6month", "", "HALF_YEAR"} {
		if _, ok := ValidateOffer(base(p)); ok {
			t.Errorf("%q accepted", p)
		}
	}
	for p, want := range map[string][2]any{"month": {"month", int64(1)}, "half_year": {"month", int64(6)}, "year": {"year", int64(1)}} {
		if iv, n := PeriodRecurring(p); iv != want[0] || n != want[1] {
			t.Errorf("%s -> %s/%d", p, iv, n)
		}
	}
	if PerPeriod("half_year", false) != "/6个月" || PerPeriod("half_year", true) != "/6 months" || PerPeriod("month", false) != "/月" ||
		PerPeriod("year", true) != "/year" || PeriodName("half_year", false) != "6个月" || PeriodDays("half_year") != 184 {
		t.Fatal("labels")
	}
}
