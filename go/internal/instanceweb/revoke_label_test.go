package instanceweb

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Node 1.0.27: a revoke is not always a refund (an administrator's 立即结束
// revokes without one). The node says 已结束 / ended unless the centre's
// delivery carries refunded=true; then 已退款 / refunded. Never the old
// 「已退款或撤销」 line.
func TestRevokeSaysEndedUnlessRefunded(t *testing.T) {
	for _, tc := range []struct {
		name     string
		refunded bool
		reason   string
		zh, en   string
	}{
		{"ended", false, "revoked", "订阅已结束，服务已停止", "This subscription has ended; the service has stopped"},
		{"refunded", true, "refunded", "订阅已退款，服务已停止", "This subscription was refunded; the service has stopped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := marketApp(t)
			ctx := context.Background()
			now := a.nowUnix()
			seat := seatRefN("7")
			a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("a1"), seat, now+30*86400))
			uid := expiryUser(t, a, seat)
			revoke := marketGrant(seatRefN("a2"), seat, 0)
			revoke.Kind = "revoke"
			revoke.Refunded = tc.refunded
			if state, err := a.ApplyPlatformOrder(ctx, revoke); err != nil || state != "revoked" {
				t.Fatalf("revoke %q %v", state, err)
			}
			u := expiryUserRow(t, a, uid)
			if pyStr(u["status"]) != "expired" || pyStr(u["reason"]) != tc.reason {
				t.Fatalf("user %v %v", u["status"], u["reason"])
			}
			_, zh := a.seatNotice(ctx, u, false)
			_, en := a.seatNotice(ctx, u, true)
			all := zh + en
			if !strings.Contains(all, tc.zh) || !strings.Contains(all, tc.en) || strings.Contains(all, "已退款或撤销") || strings.Contains(all, "refunded or revoked") {
				t.Fatalf("notice %q / %q", zh, en)
			}
			if strings.Contains(all, "续费：") {
				t.Fatalf("an ended seat offers renewal: %q", all)
			}
			// a revoked seat is never revived by a later grant of the same seat
			if state, _ := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("a3"), seat, now+60*86400)); state == "applied" && pyStr(expiryUserRow(t, a, uid)["status"]) == "active" {
				t.Fatal("revoked seat revived")
			}
		})
	}
	// The hand-off file may carry refunded (strict decoding accepts it).
	var o PlatformOrder
	if err := json.Unmarshal([]byte(`{"order_ref":"x","kind":"revoke","refunded":true}`), &o); err != nil || !o.Refunded {
		t.Fatalf("refunded field: %v %v", o.Refunded, err)
	}
}
