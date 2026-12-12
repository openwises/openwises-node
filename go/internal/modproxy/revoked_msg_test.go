package modproxy

import (
	"strings"
	"testing"
)

// Node 1.0.27: the API refusal of an ended seat says 已结束 / ended unless
// the seat was refunded (users.reason refunded); never 已退款或撤销.
func TestRevokedKeySaysEndedUnlessRefunded(t *testing.T) {
	for _, tc := range []struct{ reason, want string }{
		{"revoked", "订阅已结束，服务已停止 / This subscription has ended; the service has stopped"},
		{"refunded", "订阅已退款，服务已停止 / This subscription was refunded; the service has stopped"},
		{"", "套餐已到期，请续费 / Your plan has expired, please renew"},
	} {
		r := newRig(t, nil)
		r.warm()
		r.exec("UPDATE users SET expires_at=0, reason=? WHERE id=1", tc.reason)
		w := r.send("POST", "/v1/responses", testKey, postBody)
		b := w.Body.String()
		if w.Code != 403 || !strings.Contains(b, tc.want) || strings.Contains(b, "已退款或撤销") {
			t.Errorf("reason %q: %d %s", tc.reason, w.Code, b)
		}
	}
}
