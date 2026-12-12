package instanceweb

import (
	"context"
	"testing"
)

// centre 93: a main-site seat that changed plan gets a grant for the new
// plan on the same seat; the seat's user moves to that plan.
func TestMarketGrantChangesPlan(t *testing.T) {
	a, _ := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("93")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("a1"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	up := grantOrder(seatRefN("a2"), seat, 3, 3, marketBuyer, now+30*86400)
	up.Market = &PlatformMarket{Secret: marketSecret}
	if state, err := a.ApplyPlatformOrder(ctx, up); err != nil || state != "applied" {
		t.Fatalf("plan change grant: %q %v", state, err)
	}
	u, _ := a.Store.Row(ctx, "SELECT u.id,u.plan_id FROM users u JOIN market_seats m ON m.user_id=u.id WHERE m.seat_ref=?", seat)
	if pid, _ := toInt64(u["plan_id"]); pid != 3 {
		t.Fatalf("plan after change %v", u)
	}
	uid, _ := toInt64(u["id"])
	if userExpiry(t, a, uid) < now+30*86400 {
		t.Fatal("expiry shortened")
	}
}
