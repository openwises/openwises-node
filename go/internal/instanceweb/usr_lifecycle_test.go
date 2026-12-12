package instanceweb

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Go mirror of the pilot node regression test test_user_lifecycle_billing.py
// (user delete tombstones, renewal pause/resume with per-item persistence).

type usrPayCall struct {
	Path string
	Data map[string]string
}

// usrPayScript answers Stripe subscription updates; reply(n, sid, data)
// returns the JSON object for the n-th call (1-based).
type usrPayScript struct {
	calls []usrPayCall
	reply func(n int, sid string, data map[string]string) map[string]any
}

func usrEcho(_ int, sid string, data map[string]string) map[string]any {
	return map[string]any{"id": sid, "cancel_at_period_end": data["cancel_at_period_end"] == "true"}
}

func (p *usrPayScript) RoundTrip(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	vals, _ := url.ParseQuery(string(b))
	data := map[string]string{}
	for k := range vals {
		data[k] = vals.Get(k)
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	p.calls = append(p.calls, usrPayCall{path, data})
	parts := strings.Split(path, "/")
	out, _ := json.Marshal(p.reply(len(p.calls), parts[len(parts)-1], data))
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(out)), Header: http.Header{}, Request: r}, nil
}

type usrNoopGateway struct{ usrUnwiredGateway }

func (usrNoopGateway) RemoveKey(context.Context, string) error { return nil }

func usrLifecycleApp(t *testing.T) (*App, *usrPayScript) {
	t.Helper()
	g := loadGoldenFile(t, "golden_usr.json")
	a, _ := goldenApp(t, g, "usr_plain")
	t.Cleanup(func() { UsrForget(a) })
	ctx := context.Background()
	now := a.nowUnix()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.Store.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, table := range []string{"payment_subscriptions", "payment_receipts", "payment_orders", "payment_offers",
		"hook_jobs", "ide_access", "gateway_keys", "invites", "usage_snapshots", "user_profiles", "users", "plans"} {
		exec("DELETE FROM " + table)
	}
	exec("INSERT INTO plans(id,name,duration_days,models,created_at) VALUES(1,'Mock',30,'mock/*',1)")
	for _, i := range []int64{1, 2} {
		exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(?,?,?,'active',1,?,'MOCK_HASH_123456',1)",
			i, "mock"+string(rune('0'+i)), "mock"+string(rune('0'+i))+"@example.invalid", now+5*86400)
	}
	exec("INSERT INTO payment_orders(id,user_id,offer_id,plan_id,plan_name,days,amount,currency,kind,interval,provider,provider_ref,state,created_at,updated_at) VALUES('o_paid',1,1,1,'Mock',30,1000,'usd','subscription','month','stripe','cs1','applied',1,1)")
	exec("INSERT INTO payment_orders(id,user_id,offer_id,plan_id,plan_name,days,amount,currency,kind,interval,provider,provider_ref,state,created_at,updated_at) VALUES('o_open',1,1,1,'Mock',30,1000,'usd','subscription','month','stripe','cs2','checkout',1,1)")
	exec("INSERT INTO payment_subscriptions VALUES('sub_live','o_paid',1,'cus1','active',0,1)")
	exec("INSERT INTO payment_subscriptions VALUES('sub_gone','o_paid',1,'cus1','canceled',0,1)")
	pay := &usrPayScript{reply: usrEcho}
	a.PayTransport = pay
	UsrSetGateway(a, usrNoopGateway{usrUnwiredGateway{a}})
	return a, pay
}

func usrSubFlag(t *testing.T, a *App, id string) int64 {
	t.Helper()
	row, err := a.Store.Row(context.Background(), "SELECT cancel_at_period_end FROM payment_subscriptions WHERE id=?", id)
	if err != nil || row == nil {
		t.Fatalf("subscription %s: %v", id, err)
	}
	return usrInt(row["cancel_at_period_end"])
}

func usrKV(t *testing.T, a *App, key string) (string, bool) {
	t.Helper()
	v, ok, err := a.Store.KVGet(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return v, ok
}

func TestUsrBilledDeleteTombstonesAndStopsRenewal(t *testing.T) {
	a, pay := usrLifecycleApp(t)
	ctx := context.Background()
	if _, err := UsrLifecycle(a).Delete(ctx, 1, "mockadmin"); err != nil {
		t.Fatal(err)
	}
	if len(pay.calls) != 1 || pay.calls[0].Path != "subscriptions/sub_live" || pay.calls[0].Data["cancel_at_period_end"] != "true" ||
		len(pay.calls[0].Data) != 1 {
		t.Fatalf("provider calls %+v", pay.calls) // the canceled subscription is untouched
	}
	if usrSubFlag(t, a, "sub_live") != 1 {
		t.Fatal("sub_live renewal not stopped")
	}
	u, _ := a.Store.Row(ctx, "SELECT * FROM users WHERE id=1")
	if pyStr(u["status"]) != "deleted" || !strings.HasPrefix(pyStr(u["username"]), "deleted-1-") || pyStr(u["email"]) != "" ||
		pyStr(u["password_hash"]) != "" {
		t.Fatalf("tombstone %v", u)
	}
	rows, _ := a.Store.Rows(ctx, "SELECT id,state FROM payment_orders ORDER BY id")
	if len(rows) != 2 || pyStr(rows[0]["state"]) != "cancelled" || pyStr(rows[1]["state"]) != "applied" {
		t.Fatalf("orders %v", rows)
	}
	// the name is free again and a second delete is refused
	if _, err := a.Store.DB.Exec("INSERT INTO users(id,username,status,created_at) VALUES(3,'mock1','invited',1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := UsrLifecycle(a).Delete(ctx, 1, "mockadmin"); !usrIsUserErr(err) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestUsrUnbilledDeleteIsHard(t *testing.T) {
	a, pay := usrLifecycleApp(t)
	if _, err := UsrLifecycle(a).Delete(context.Background(), 2, "mockadmin"); err != nil {
		t.Fatal(err)
	}
	if row, _ := a.Store.Row(context.Background(), "SELECT 1 FROM users WHERE id=2"); row != nil {
		t.Fatal("user 2 still present")
	}
	if len(pay.calls) != 0 {
		t.Fatalf("provider calls %+v", pay.calls)
	}
}

func TestUsrDeleteAbortsWhenProviderFails(t *testing.T) {
	a, pay := usrLifecycleApp(t)
	pay.reply = func(int, string, map[string]string) map[string]any { return map[string]any{"id": "other"} }
	if _, err := UsrLifecycle(a).Delete(context.Background(), 1, "mockadmin"); !usrIsUserErr(err) {
		t.Fatalf("delete: %v", err)
	}
	u, _ := a.Store.Row(context.Background(), "SELECT status FROM users WHERE id=1")
	if pyStr(u["status"]) != "active" {
		t.Fatalf("status %v", u["status"])
	}
}

func TestUsrPauseThenResumeOnlyWhatWasPaused(t *testing.T) {
	a, _ := usrLifecycleApp(t)
	ctx := context.Background()
	a.Store.DB.Exec("INSERT INTO payment_subscriptions VALUES('sub_user_off','o_paid',1,'cus1','active',1,1)")
	rc := UsrRenewals(a)
	done, err := rc.PauseRenewals(ctx, 1, "mockadmin")
	if err != nil || len(done) != 1 || done[0] != "sub_live" {
		t.Fatalf("pause %v %v", done, err)
	}
	if v, _ := usrKV(t, a, "pay_paused_1"); usrSubFlag(t, a, "sub_live") != 1 || v != `["sub_live"]` {
		t.Fatalf("after pause: kv %q", v)
	}
	done, err = rc.ResumeRenewals(ctx, 1, "mockadmin")
	if err != nil || len(done) != 1 || done[0] != "sub_live" {
		t.Fatalf("resume %v %v", done, err)
	}
	if usrSubFlag(t, a, "sub_live") != 0 || usrSubFlag(t, a, "sub_user_off") != 1 {
		t.Fatal("the user's own cancellation must stay")
	}
	if v, _ := usrKV(t, a, "pay_paused_1"); v != "[]" {
		t.Fatalf("kv after resume %q", v)
	}
	if done, err := rc.ResumeRenewals(ctx, 1, "mockadmin"); err != nil || len(done) != 0 {
		t.Fatalf("second resume %v %v", done, err)
	}
}

func TestUsrTombstoneCannotHoldPortalSession(t *testing.T) {
	a, _ := usrLifecycleApp(t)
	if _, err := UsrLifecycle(a).Delete(context.Background(), 1, "mockadmin"); err != nil {
		t.Fatal(err)
	}
	s := NewOMap()
	s.Set("role", "user")
	s.Set("uid", int64(1))
	s.Set("pw", "")
	val, err := a.Signer.Dumps(s, a.nowUnix())
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/portal", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: val})
	u, _, err := a.portalUser(r)
	if err != nil || u != nil {
		t.Fatalf("portal user %v %v", u, err)
	}
}

func TestUsrPartialPauseKeepsProgressAndRestoreFinishesIt(t *testing.T) {
	a, pay := usrLifecycleApp(t)
	ctx := context.Background()
	a.Store.DB.Exec("INSERT INTO payment_subscriptions VALUES('sub_b','o_paid',1,'cus1','active',0,1)")
	var seen []string
	pay.reply = func(n int, sid string, data map[string]string) map[string]any {
		seen = append(seen, sid)
		if n == 2 {
			return map[string]any{"id": "other"} // second provider call is not confirmed
		}
		return usrEcho(n, sid, data)
	}
	rc := UsrRenewals(a)
	if _, err := rc.PauseRenewals(ctx, 1, "mockadmin"); !isPaymentError(err) {
		t.Fatalf("pause: %v", err)
	}
	first := seen[0]
	if v, _ := usrKV(t, a, "pay_paused_1"); usrSubFlag(t, a, first) != 1 || v != `["`+first+`"]` {
		t.Fatalf("progress lost: kv %q", v)
	}
	pay.reply = usrEcho
	done, err := rc.ResumeRenewals(ctx, 1, "mockadmin")
	if err != nil || len(done) != 1 || done[0] != first {
		t.Fatalf("resume %v %v", done, err)
	}
	if v, _ := usrKV(t, a, "pay_paused_1"); usrSubFlag(t, a, first) != 0 || v != "[]" {
		t.Fatalf("after resume kv %q", v)
	}
}

func TestUsrPartialResumeKeepsTheRest(t *testing.T) {
	a, pay := usrLifecycleApp(t)
	ctx := context.Background()
	a.Store.DB.Exec("INSERT INTO payment_subscriptions VALUES('sub_b','o_paid',1,'cus1','active',0,1)")
	rc := UsrRenewals(a)
	done, err := rc.PauseRenewals(ctx, 1, "mockadmin")
	if err != nil || len(done) != 2 {
		t.Fatalf("pause %v %v", done, err)
	}
	base := len(pay.calls)
	pay.reply = func(n int, sid string, data map[string]string) map[string]any {
		if n-base == 2 {
			return map[string]any{"id": "other"}
		}
		return usrEcho(n, sid, data)
	}
	if _, err := rc.ResumeRenewals(ctx, 1, "mockadmin"); !isPaymentError(err) {
		t.Fatalf("resume: %v", err)
	}
	v, _ := usrKV(t, a, "pay_paused_1")
	var left []string
	if err := json.Unmarshal([]byte(v), &left); err != nil || len(left) != 1 {
		t.Fatalf("the unresumed one must stay remembered: %q", v)
	}
}

func TestUsrUnwiredSeamsFailClosed(t *testing.T) {
	a, _ := usrLifecycleApp(t)
	UsrSetGateway(a, nil)
	ctx := context.Background()
	if _, _, err := a.usrGW().AddKey(ctx, "x", ""); !usrIsGatewayErr(err) {
		t.Fatalf("unwired gateway: %v", err)
	}
	if err := a.usrHost().LockUser(ctx, "x"); err == nil {
		t.Fatal("unwired host ops must fail")
	}
	if got := a.usrHost().ServiceState(ctx, "u_x"); got != "unknown" {
		t.Fatalf("service state %q", got)
	}
	if ok, msg := a.usrExecHook(ctx, "{}"); ok || msg != "PLATFORM_HOOK_CMD is not set" {
		t.Fatalf("hook without command: %v %q", ok, msg)
	}
}

func TestUsrLimitArgs(t *testing.T) {
	cases := []struct {
		l    usrLimit
		want string
		err  string
	}{
		{usrLimit{"month", nil, nil}, "", "a limit requires a positive cap"},
		{usrLimit{"month", int64(5), 2.5}, "30d --tokens 5 --cost 2.5", ""},
		{usrLimit{"5h", nil, 40.0}, "5h --cost 40.0", ""},
		{usrLimit{"day", int64(0), 0.001}, "", "cost limits require whole cents"},
		{usrLimit{"week", 1.5, nil}, "", "invalid token limit"},
		{usrLimit{"year", int64(1), nil}, "", "bad limit period"},
		{usrLimit{"12h", int64(-1), nil}, "", "invalid limit amount"},
		{usrLimit{"7d", int64(trackOnlyTokens), nil}, "7d --tokens 1000000000000000", ""},
	}
	for _, c := range cases {
		args, err := c.l.Args()
		if c.err != "" {
			if err == nil || err.Error() != c.err {
				t.Errorf("%+v: err %v want %q", c.l, err, c.err)
			}
			continue
		}
		if err != nil || strings.Join(args, " ") != c.want {
			t.Errorf("%+v: %v %v want %q", c.l, args, err, c.want)
		}
	}
}

func TestUsrNum(t *testing.T) {
	cases := []struct {
		in    string
		float bool
		want  any
		err   string
	}{
		{"", false, nil, ""}, {"0", false, nil, ""}, {"1.5M", false, int64(1500000), ""}, {"2,000", false, int64(2000), ""},
		{"1e3", false, int64(1000), ""}, {"1_000", false, int64(1000), ""}, {"1.5", false, nil, "数量必须为有效整数"},
		{"-0", false, nil, ""}, {"-3", false, nil, "数字必须为有限的非负数"}, {"nan", false, nil, "数字必须为有限的非负数"},
		{"abcK", false, nil, "数字格式不对：abc"}, {"1e999999", false, nil, "数量必须为有效整数"},
		{"2.50", true, 2.5, ""}, {"0.005", true, nil, "费用上限必须以0.01美元为单位"}, {"1e99", true, nil, "费用上限超出有效范围"},
		{"5K", true, nil, "数字格式不对：5K"},
	}
	for _, c := range cases {
		got, err := usrNum(c.in, c.float)
		if c.err != "" {
			if err == nil || err.Error() != c.err {
				t.Errorf("_num(%q): err %v want %q", c.in, err, c.err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("_num(%q) = %v, %v want %v", c.in, got, err, c.want)
		}
	}
}
