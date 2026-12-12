package instanceweb

// Seat expiry, node side (seat_expiry.go): grace grant, restore on a
// paid grant, immediate revoke, relink of a new seat, day-30 deletion
// (dry run, refusal, success), portal notices, renew URL. Synthetic
// stores, fake gateway and host only.

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type expiryHost struct {
	usrHostOps
	deleted []string
	fail    error
}

func (h *expiryHost) DeleteSystemUser(_ context.Context, name string) error {
	if h.fail != nil {
		return h.fail
	}
	h.deleted = append(h.deleted, name)
	return nil
}

func expiryUser(t *testing.T, a *App, seat string) int64 {
	t.Helper()
	u, _ := a.Store.Row(context.Background(), "SELECT user_id FROM market_seats WHERE seat_ref=?", seat)
	if u == nil {
		t.Fatal("no market user")
	}
	uid, _ := toInt64(u["user_id"])
	return uid
}

func expiryUserRow(t *testing.T, a *App, uid int64) map[string]any {
	t.Helper()
	u, err := a.Store.Row(context.Background(), "SELECT * FROM users WHERE id=?", uid)
	if err != nil || u == nil {
		t.Fatal(err)
	}
	return u
}

// expireNow ends the user's access and runs the cutoff pass.
func expireNow(t *testing.T, a *App, uid int64) {
	t.Helper()
	if _, err := a.Store.DB.Exec("UPDATE users SET expires_at=? WHERE id=?", a.nowUnix()-10, uid); err != nil {
		t.Fatal(err)
	}
	if err := a.expireDue(context.Background(), func(string) {}); err != nil {
		t.Fatal(err)
	}
	if st := pyStr(expiryUserRow(t, a, uid)["status"]); st != "expired" {
		t.Fatalf("status %s", st)
	}
}

func liveSecret(g *marketGateway) string {
	for _, s := range g.keys {
		return s
	}
	return ""
}

func TestSeatGraceRestoreAndNotices(t *testing.T) {
	a, g := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("7")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b1"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant %q %v", state, err)
	}
	uid := expiryUser(t, a, seat)
	secret := liveSecret(g)
	// The renewal charge failed and was reported after the access end:
	// the grace grant brings the user back with the same key.
	expireNow(t, a, uid)
	if len(g.keys) != 0 {
		t.Fatal("key still in the gateway after expiry")
	}
	grace := marketGrant(seatRefN("c1"), seat, a.nowUnix()+3*86400)
	grace.PriceMinor = 0
	if state, err := a.ApplyPlatformOrder(ctx, grace); err != nil || state != "applied" {
		t.Fatalf("grace %q %v", state, err)
	}
	u := expiryUserRow(t, a, uid)
	if pyStr(u["status"]) != "active" || userExpiry(t, a, uid) != grace.PeriodEnd || liveSecret(g) != secret {
		t.Fatalf("after grace %v %d %q", u["status"], userExpiry(t, a, uid), liveSecret(g))
	}
	var orders int
	_ = a.Store.DB.QueryRow("SELECT count(*) FROM payment_orders WHERE id=?", grace.OrderRef).Scan(&orders)
	if orders != 0 {
		t.Fatal("grace recorded as a payment")
	}
	if state, _ := a.ApplyPlatformOrder(ctx, grace); state != "duplicate" {
		t.Fatalf("grace redelivery %q", state)
	}
	if err := a.Store.KVSet(ctx, kvNodeSSOCenter, "https://openwises.example", now); err != nil {
		t.Fatal(err)
	}
	a.Settings.BaseURL = "https://node1.example.com"
	if got := a.SeatRenewURL(ctx); got != "https://openwises.example/network/node/node1.example.com" {
		t.Fatalf("renew url %q", got)
	}
	if err := a.writeSeatRenewURL(ctx); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := a.Store.KVGet(ctx, KVSeatRenewURL); !ok || v != "https://openwises.example/network/node/node1.example.com" {
		t.Fatalf("kv %q", v)
	}
	gn, en := a.seatNotice(ctx, expiryUserRow(t, a, uid), false)
	if !strings.Contains(gn, "续费失败，请更新付款方式") || !strings.Contains(gn, "https://openwises.example/account/subscriptions") || en != "" {
		t.Fatalf("grace notice %q %q", gn, en)
	}
	// Grace over: expired; the notice gives the deletion date and the
	// renew page.
	expireNow(t, a, uid)
	gn, en = a.seatNotice(ctx, expiryUserRow(t, a, uid), false)
	if gn != "" || !strings.Contains(en, "套餐已到期，请续费") || !strings.Contains(en, "工作区文件保留到") || !strings.Contains(en, "/network/node/node1.example.com") {
		t.Fatalf("expired notice %q %q", gn, en)
	}
	if _, en := a.seatNotice(ctx, expiryUserRow(t, a, uid), true); !strings.Contains(en, "Your plan has expired, please renew") {
		t.Fatalf("en notice %q", en)
	}
	// Paid within the retention: restored, same key, grace cleared.
	paid := marketGrant(seatRefN("c2"), seat, a.nowUnix()+30*86400)
	if state, err := a.ApplyPlatformOrder(ctx, paid); err != nil || state != "applied" {
		t.Fatalf("renewal %q %v", state, err)
	}
	if pyStr(expiryUserRow(t, a, uid)["status"]) != "active" || liveSecret(g) != secret || userExpiry(t, a, uid) != paid.PeriodEnd+RenewalWaitSeconds {
		t.Fatalf("after renewal %v %d", expiryUserRow(t, a, uid)["status"], userExpiry(t, a, uid))
	}
	if row, _ := a.Store.Row(ctx, "SELECT grace_until FROM market_seat_life WHERE seat_ref=?", seat); row == nil || usrInt(row["grace_until"]) != 0 {
		t.Fatalf("grace not cleared %v", row)
	}
	// A stopped renewal ends at the paid end, not the renewal wait.
	cancel := marketGrant(seatRefN("c3"), seat, paid.PeriodEnd)
	cancel.Kind = "cancel_renewal"
	if state, _ := a.ApplyPlatformOrder(ctx, cancel); state != "applied" || userExpiry(t, a, uid) != paid.PeriodEnd {
		t.Fatalf("cancel %q %d", state, userExpiry(t, a, uid))
	}
}

func TestSeatRevokeStopsAtOnce(t *testing.T) {
	a, g := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("8")
	a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b1"), seat, now+30*86400))
	uid := expiryUser(t, a, seat)
	revoke := marketGrant(seatRefN("b2"), seat, 0)
	revoke.Kind = "revoke"
	if state, err := a.ApplyPlatformOrder(ctx, revoke); err != nil || state != "revoked" {
		t.Fatalf("revoke %q %v", state, err)
	}
	u := expiryUserRow(t, a, uid)
	if pyStr(u["status"]) != "expired" || pyStr(u["reason"]) != "revoked" || len(g.keys) != 0 {
		t.Fatalf("not cut at once: %v %v keys %d", u["status"], u["reason"], len(g.keys))
	}
	if _, en := a.seatNotice(ctx, u, false); !strings.Contains(en, "订阅已结束") || strings.Contains(en, "续费：") {
		t.Fatalf("revoked notice %q", en)
	}
	// A new seat of the same buyer is a fresh user (no relink after a refund).
	if state, _ := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b3"), seatRefN("9"), now+30*86400)); state != "applied" || expiryUser(t, a, seatRefN("9")) == uid {
		t.Fatalf("relinked after refund: %q", state)
	}
}

func TestSeatRelinkNewSeatSameBuyer(t *testing.T) {
	a, g := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	old := seatRefN("a")
	a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b1"), old, now+30*86400))
	uid := expiryUser(t, a, old)
	secret := liveSecret(g)
	expireNow(t, a, uid)
	fresh := seatRefN("b")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b2"), fresh, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("new seat %q %v", state, err)
	}
	if expiryUser(t, a, fresh) != uid || pyStr(expiryUserRow(t, a, uid)["status"]) != "active" || liveSecret(g) != secret {
		t.Fatalf("not relinked: %d %v", expiryUser(t, a, fresh), expiryUserRow(t, a, uid)["status"])
	}
	var users int
	_ = a.Store.DB.QueryRow("SELECT count(*) FROM users WHERE username LIKE 'mk_%'").Scan(&users)
	if users != 1 {
		t.Fatalf("users %d", users)
	}
}

func TestSeatRetentionPass(t *testing.T) {
	a, _ := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("c")
	a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b1"), seat, now+30*86400))
	uid := expiryUser(t, a, seat)
	name := pyStr(expiryUserRow(t, a, uid)["username"])
	expireNow(t, a, uid)
	var logs []string
	logf := func(s string) { logs = append(logs, s) }
	// Day 29: nothing.
	if steps, err := a.SeatRetentionPass(ctx, SeatRetentionOn, logf); err != nil || len(steps) != 0 {
		t.Fatalf("early %v %v", steps, err)
	}
	// Past 30 days; also a local (non-seat) user expired long ago, never
	// touched.
	if _, err := a.Store.DB.Exec("UPDATE users SET expires_at=? WHERE id=?", now-31*86400, uid); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store.DB.Exec("UPDATE users SET status='expired',expires_at=? WHERE id=1", now-90*86400); err != nil {
		t.Fatal(err)
	}
	host := &expiryHost{usrHostOps: a.usrHost()}
	UsrSetHostOps(a, host)
	steps, err := a.SeatRetentionPass(ctx, SeatRetentionDryRun, logf)
	if err != nil || len(steps) != 1 || steps[0].State != "would_delete" || steps[0].Username != name || len(host.deleted) != 0 ||
		pyStr(expiryUserRow(t, a, uid)["status"]) != "expired" {
		t.Fatalf("dry run %v %v %v", steps, err, host.deleted)
	}
	host.fail = errors.New("account operation refused: invalid_request")
	if steps, _ := a.SeatRetentionPass(ctx, SeatRetentionOn, logf); len(steps) != 1 || steps[0].State != "failed" || pyStr(expiryUserRow(t, a, uid)["status"]) != "expired" {
		t.Fatalf("refused delete changed the user: %v", steps)
	}
	host.fail = nil
	if steps, err := a.SeatRetentionPass(ctx, SeatRetentionOn, logf); err != nil || len(steps) != 1 || steps[0].State != "deleted" {
		t.Fatalf("delete %v %v", steps, err)
	}
	if st := pyStr(expiryUserRow(t, a, uid)["status"]); st != "deleted" || len(host.deleted) < 1 || host.deleted[0] != name {
		t.Fatalf("after delete %s %v", st, host.deleted)
	}
	if st := pyStr(expiryUserRow(t, a, 1)["status"]); st != "expired" {
		t.Fatal("local user touched")
	}
	var audits int
	_ = a.Store.DB.QueryRow("SELECT count(*) FROM audit_log WHERE action='seat.workspace_deleted' AND target=?", name).Scan(&audits)
	if audits != 1 {
		t.Fatalf("audit %d", audits)
	}
	// Idempotent: nothing left to do.
	if steps, _ := a.SeatRetentionPass(ctx, SeatRetentionOn, logf); len(steps) != 0 {
		t.Fatalf("second pass %v", steps)
	}
	// A grant for the deleted seat is not applied to a deleted user.
	if state, _ := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b9"), seat, now+30*86400)); state == "applied" {
		t.Fatal("grant applied to a deleted user")
	}
}
