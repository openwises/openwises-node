package instanceweb

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func fakeReserveGateway(t *testing.T, a *App, used5h float64) *[]string {
	t.Helper()
	var mu sync.Mutex
	calls := []string{}
	pct, off := 80, false
	reserveSetRunner(a, func(args ...string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, strings.Join(args, " "))
		if len(args) == 2 && args[0] == "reserve" && args[1] != "--json" {
			if args[1] == "off" {
				off = true
			} else {
				pct, off = 70, false
			}
		}
		if args[0] == "reserve" {
			o := "false"
			if off {
				o = "true"
			}
			return `{"percent":` + map[bool]string{true: "70", false: "80"}[pct == 70] + `,"off":` + o + `,"accounts":[{"user":"lu…@gmail.com","windows":[` +
				`{"name":"5 hours","used":` + strconv.FormatFloat(used5h, 'f', -1, 64) + `,"owner":30,"buyer":20,"resetsAt":"2026-11-14T09:10:00+07:00"},` +
				`{"name":"7 days","used":70,"owner":50,"buyer":20,"resetsAt":"2026-11-20T08:00:00+07:00"}]}]}`, nil
		}
		return "ok", nil
	})
	t.Cleanup(func() { reserveSetRunner(a, nil) })
	return &calls
}

func TestOwnerReserveSettingsAndStatus(t *testing.T) {
	a, ck := simpleAdmin(t)
	calls := fakeReserveGateway(t, a, 50)
	ctx := context.Background()
	conn, err := a.Store.DB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, q := range []string{
		"PRAGMA foreign_keys=OFF",
		"INSERT INTO gateway_keys (user_id, key_name, key_id, secret_enc, shown, updated_at) VALUES (901,'owner1','kOwner',x'00',0,0)",
		"INSERT INTO gateway_keys (user_id, key_name, key_id, secret_enc, shown, updated_at) VALUES (902,'mk_buyer','kBuyer',x'00',0,0)",
		"INSERT INTO market_seats (seat_ref, buyer_ref, user_id, secret, created_at) VALUES ('s1','b1',902,'x',0)",
		"INSERT INTO gateway_keys (user_id, key_name, key_id, secret_enc, shown, updated_at) VALUES (903,'invited','kInvited',x'00',0,0)",
		"INSERT INTO invites (token, user_id, expires_at, used_at, kind) VALUES ('t903',903,9999999999,1,'invite')",
		"INSERT INTO gateway_keys (user_id, key_name, key_id, secret_enc, shown, updated_at) VALUES (904,'resetonly','kReset',x'00',0,0)",
		"INSERT INTO invites (token, user_id, expires_at, used_at, kind) VALUES ('t904',904,9999999999,1,'reset')",
		"PRAGMA foreign_keys=ON",
	} {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	body := adminPage(t, a, ck, "/admin/settings", "zh")
	if !strings.Contains(body, `id="settings-reserve"`) || !strings.Contains(body, `name="percent" min="1" max="100" step="1" value="80"`) {
		t.Fatal("settings card missing or not at the 80% default")
	}
	st := adminPage(t, a, ck, "/admin/status", "zh")
	if !strings.Contains(st, `id="status-reserve"`) || !strings.Contains(st, "5 小时") || !strings.Contains(st, "每周") ||
		!strings.Contains(st, "自用 30.0%") || !strings.Contains(st, "使用者 20.0%") {
		t.Fatalf("status bars missing: %s", st[strings.Index(st, "<body"):][:200])
	}
	if strings.Contains(st, "超过 90%") {
		t.Fatal("warned below 90%")
	}
	if rec := postForm(a, "/admin/settings/reserve", url.Values{"csrf": {"c"}, "percent": {"70"}}, ck); rec.Code != 303 {
		t.Fatalf("save: %d", rec.Code)
	}
	joined := strings.Join(*calls, "\n")
	for _, want := range []string{"reserve 70", "gateway-key owner kOwner on", "gateway-key owner kBuyer off",
		"gateway-key owner kInvited off", "gateway-key owner kReset on"} {
		if !strings.Contains(joined, want) {
			t.Errorf("gateway not told %q:\n%s", want, joined)
		}
	}
	row, err := a.Store.Row(ctx, "SELECT COUNT(*) AS n FROM audit_log WHERE action='settings.reserve'")
	if err != nil || !truthy(row["n"]) {
		t.Errorf("not audited: %v %v", row, err)
	}
	if rec := postForm(a, "/admin/settings/reserve", url.Values{"csrf": {"c"}, "percent": {"70"}, "off": {"1"}}, ck); rec.Code != 303 {
		t.Fatalf("off: %d", rec.Code)
	}
	if !strings.Contains(strings.Join(*calls, "\n"), "reserve off") {
		t.Error("off not sent")
	}
	if rec := postForm(a, "/admin/settings/reserve", url.Values{"csrf": {"c"}, "percent": {"0"}}, ck); rec.Code != 303 || strings.Contains(strings.Join(*calls, "\n"), "reserve 0") {
		t.Error("0% accepted")
	}
}

func TestOwnerReserveWarnsOver90(t *testing.T) {
	a, ck := simpleAdmin(t)
	fakeReserveGateway(t, a, 93)
	st := adminPage(t, a, ck, "/admin/status", "en")
	if !strings.Contains(st, "Over 90% used") || !strings.Contains(st, "over 90%") {
		t.Fatal("no warning at 93%")
	}
}

// Without a gateway answer the pages stay as before.
func TestOwnerReserveHiddenWithoutGateway(t *testing.T) {
	a, ck := simpleAdmin(t)
	if strings.Contains(adminPage(t, a, ck, "/admin/settings", "zh"), "settings-reserve") ||
		strings.Contains(adminPage(t, a, ck, "/admin/status", "zh"), "status-reserve") {
		t.Fatal("reserve shown without a gateway")
	}
}
