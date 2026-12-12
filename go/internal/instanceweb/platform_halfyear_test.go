package instanceweb

import (
	"context"
	"testing"
)

// #39 follow-up: 6-month plans. A subscription offer with interval
// half_year or a one-time 180-184 day plan is public as half_year; it
// is sold through the platform checkout only; a 6-month grant extends
// to the paid period end.
func TestHalfYearOffers(t *testing.T) {
	a := platformApp(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.Store.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec("INSERT INTO plans(id,name,duration_days,models,created_at) VALUES(8,'1 Seat 6 months',182,'',1),(9,'2 Seats half',181,'',1)")
	exec("INSERT INTO payment_offers(id,plan_id,amount,currency,kind,interval,enabled,updated_at) VALUES(8,8,9900,'usd','subscription','half_year',1,1),(9,9,18000,'usd','once','',1,1)")
	snap, err := a.PublicOffersSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]string{}
	for _, o := range snap.Offers {
		got[o.ID] = o.Period
	}
	if got[8] != "half_year" || got[9] != "half_year" || got[2] != "month" || got[5] != "year" {
		t.Fatalf("periods %v", got)
	}
	// The node billing page no longer lists plans (bought on openwises.com).
	// Merchant path refuses a 6-month subscription before storing anything.
	a.PlatformCheckout = PlatformCheckoutOff
	if _, _, err := a.acctCheckoutOrder(ctx, 1, 8, "stripe"); err == nil || !isPaymentError(err) {
		t.Fatalf("merchant half_year: %v", err)
	}
	var n int
	_ = a.Store.DB.QueryRow("SELECT count(*) FROM payment_orders WHERE offer_id=8").Scan(&n)
	if n != 0 {
		t.Fatal("merchant order stored")
	}
	// Grant of a 6-month platform seat: expiry = paid period end.
	exec("UPDATE users SET plan_id=8,expires_at=? WHERE id=1", a.nowUnix()+86400)
	end := a.nowUnix() + 182*86400
	o := grantOrder(seatRefN("e1"), seatRefN("e2"), 8, 8, "1", end)
	o.Period, o.PriceMinor = "half_year", 9900
	if state, err := a.ApplyPlatformOrder(ctx, o); err != nil || state != "applied" || userExpiry(t, a, 1) != end+RenewalWaitSeconds {
		t.Fatalf("grant %q %v %d", state, err, userExpiry(t, a, 1))
	}
	row, _ := a.Store.Row(ctx, "SELECT interval FROM payment_orders WHERE id=?", o.OrderRef)
	if pyStr(row["interval"]) != "half_year" {
		t.Fatalf("interval %v", row)
	}
}
