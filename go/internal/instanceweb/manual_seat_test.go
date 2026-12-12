package instanceweb

// Manually assigned seats (centre seatcheckout/manual.go, owner
// 2026-11-14): a zero-price grant with market.manual provisions the
// seat's own user like a paid seat, ends exactly at period_end (no
// renewal wait), extends with a later grant, counts as a buyer, and is
// revoked like a refunded seat. A zero-price grant without the flag is
// still a grace period (rejected for an unknown seat).

import (
	"context"
	"testing"
)

func manualGrant(ref, seat string, periodEnd int64) PlatformOrder {
	o := marketGrant(ref, seat, periodEnd)
	o.PriceMinor = 0
	o.Market.Manual = true
	return o
}

func TestManualSeatDelivery(t *testing.T) {
	a, g := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("71")
	// Without the flag a zero-price grant is a grace period: unknown seat.
	plain := marketGrant(seatRefN("a0"), seat, now+20*86400)
	plain.PriceMinor = 0
	if state, err := a.ApplyPlatformOrder(ctx, plain); err != nil || state != "rejected" {
		t.Fatalf("grace on new seat: %q %v", state, err)
	}
	end := now + 90*86400
	if state, err := a.ApplyPlatformOrder(ctx, manualGrant(seatRefN("a1"), seat, end)); err != nil || state != "applied" {
		t.Fatalf("manual grant: %q %v", state, err)
	}
	u, _ := a.Store.Row(ctx, "SELECT u.id,u.status FROM users u JOIN market_seats m ON m.user_id=u.id WHERE m.seat_ref=?", seat)
	if u == nil || pyStr(u["status"]) != "active" || len(g.keys) != 1 {
		t.Fatalf("user %v keys %d", u, len(g.keys))
	}
	uid, _ := toInt64(u["id"])
	if got := userExpiry(t, a, uid); got != end {
		t.Fatalf("expiry %d want %d (no renewal wait)", got, end)
	}
	if o, _ := a.Store.Row(ctx, "SELECT amount,provider,state FROM payment_orders WHERE id=?", seatRefN("a1")); o == nil || pyStr(o["provider"]) != "platform" {
		t.Fatalf("order %v", o)
	} else if amt, _ := toInt64(o["amount"]); amt != 0 {
		t.Fatalf("amount %v", o["amount"])
	}
	// Buyer for the owner-reserve split (market_seats).
	var buyer int
	if err := a.Store.DB.QueryRow("SELECT count(*) FROM market_seats WHERE user_id=?", uid).Scan(&buyer); err != nil || buyer != 1 {
		t.Fatalf("buyer %d %v", buyer, err)
	}
	// Extend.
	if state, _ := a.ApplyPlatformOrder(ctx, manualGrant(seatRefN("a2"), seat, end+30*86400)); state != "applied" || userExpiry(t, a, uid) != end+30*86400 {
		t.Fatalf("extend %q %d", state, userExpiry(t, a, uid))
	}
	// Revoke.
	revoke := manualGrant(seatRefN("a3"), seat, 0)
	revoke.Kind = "revoke"
	if state, _ := a.ApplyPlatformOrder(ctx, revoke); state != "revoked" || userExpiry(t, a, uid) > a.nowUnix() {
		t.Fatalf("revoke %q %d", state, userExpiry(t, a, uid))
	}
	if state, _ := a.ApplyPlatformOrder(ctx, manualGrant(seatRefN("a4"), seat, end+60*86400)); state != "rejected" {
		t.Fatalf("grant after revoke %q", state)
	}
}

func TestManualSeatMalformedDeliveryCannotProvisionOrBecomePaid(t *testing.T) {
	for _, which := range []string{"nonzero-price", "missing-secret", "wrong-buyer"} {
		t.Run(which, func(t *testing.T) {
			a, g := marketApp(t)
			ctx := context.Background()
			before := map[string]int{}
			for _, table := range []string{"users", "payment_orders", "payment_receipts", "payment_subscriptions"} {
				var beforeCount int
				if err := a.Store.DB.QueryRow("SELECT count(*) FROM " + table).Scan(&beforeCount); err != nil {
					t.Fatal(err)
				}
				before[table] = beforeCount
			}
			o := manualGrant(seatRefN("b1"), seatRefN("72"), a.nowUnix()+86400)
			switch which {
			case "nonzero-price":
				o.PriceMinor = 1
			case "missing-secret":
				o.Market.Secret = ""
			case "wrong-buyer":
				o.BuyerRef = "17"
			}
			if state, err := a.ApplyPlatformOrder(ctx, o); err != nil || state != "rejected" {
				t.Fatalf("malformed manual delivery %q %v", state, err)
			}
			if len(g.keys) != 0 {
				t.Fatal("malformed delivery created gateway credentials")
			}
			for table, expected := range before {
				var count int
				if err := a.Store.DB.QueryRow("SELECT count(*) FROM " + table).Scan(&count); err != nil || count != expected {
					t.Fatalf("malformed delivery changed %s: %d want %d %v", table, count, expected, err)
				}
			}
		})
	}
}
