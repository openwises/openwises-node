package instanceweb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const nodeTestSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func nodeDoc(rev int64, plans string) string {
	return `{"schema_version":1,"rev":` + strconv.FormatInt(rev, 10) + `,"config":{"schema_version":1,"instance_id":"inst-1","center":"https://openwises.com",` +
		`"admin_sso":{"secret":"` + nodeTestSecret + `"},"plans":[` + plans + `],` +
		`"prices":{"models":{"claude-opus-4-5":{"input":"6","output":"30","cache_read":"0.6","cache_write_5m":"7.5","cache_write_1h":"12"},"gpt-6.1-sol":{"input":"1.25","output":"10"}},"prefixes":{}}}}`
}

func nodeApp(t *testing.T) *App {
	t.Helper()
	a := platformApp(t)
	t.Setenv("PLATFORM_MODPROXY_PRICES", filepath.Join(t.TempDir(), "prices", "modproxy-prices.json"))
	return a
}

func writeNodeDoc(t *testing.T, a *App, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(a.PlatformOrdersDir, nodeConfigName), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestApplyNodeConfigPlansPricesAndKeys(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	setPlanVisibility(t, a, "after_login")
	// Plan 2 ("1 Seat", monthly offer 2) is adopted; a new plan is created.
	plans := `{"ref":"np_00000000000000a1","plan_id":2,"name":"Claude 标准版","ai_category":"Claude","seats":1,"price_minor":2500,"currency":"USD","period":"month","enabled":true,"limits":{"claude":{"h5":"5"}}},` +
		`{"ref":"np_00000000000000a2","plan_id":0,"name":"团队版","ai_category":"Claude · Codex","seats":3,"price_minor":12000,"currency":"EUR","period":"half_year","enabled":true,"limits":{}}`
	writeNodeDoc(t, a, nodeDoc(4, plans))
	applied, err := a.ApplyNodeConfig(ctx)
	if err != nil || !applied {
		t.Fatalf("apply: %v %v", applied, err)
	}
	p2, _ := a.Store.Row(ctx, "SELECT name,duration_days FROM plans WHERE id=2")
	if pyStr(p2["name"]) != "Claude 标准版" {
		t.Fatalf("adopted plan: %v", p2)
	}
	o2, _ := a.Store.Row(ctx, "SELECT amount,currency,enabled FROM payment_offers WHERE id=2")
	if v, _ := toInt64(o2["amount"]); v != 2500 || !truthy(o2["enabled"]) {
		t.Fatalf("offer 2: %v", o2)
	}
	// The yearly offer of plan 2 (disabled already) stays off.
	if o7, _ := a.Store.Row(ctx, "SELECT enabled FROM payment_offers WHERE id=7"); truthy(o7["enabled"]) {
		t.Fatal("other offer of an adopted plan left on")
	}
	team, _ := a.Store.Row(ctx, "SELECT id,duration_days,month_cost,models,ssh_access FROM plans WHERE name='团队版'")
	if team == nil {
		t.Fatal("new plan missing")
	}
	if s, _ := toInt64(team["ssh_access"]); s != 1 {
		t.Fatalf("seat plan without SSH by default: %v", team["ssh_access"])
	}
	if d, _ := toInt64(team["duration_days"]); d != 182 {
		t.Fatalf("new plan days: %v", team)
	}
	if mc, _ := team["month_cost"].(float64); mc != 20 {
		t.Fatalf("new plan monthly limit: %v", team["month_cost"])
	}
	to, _ := a.Store.Row(ctx, "SELECT amount,currency,kind,interval,enabled FROM payment_offers WHERE plan_id=?", team["id"])
	if pyStr(to["kind"]) != "subscription" || pyStr(to["interval"]) != "half_year" || pyStr(to["currency"]) != "eur" || !truthy(to["enabled"]) {
		t.Fatalf("new offer: %v", to)
	}
	mp, _ := a.Store.Row(ctx, "SELECT plan_id,seats,limits FROM market_plans WHERE ref='np_00000000000000a1'")
	if v, _ := toInt64(mp["plan_id"]); v != 2 || pyStr(mp["limits"]) != `{"claude":{"h5":"5"}}` {
		t.Fatalf("market_plans: %v", mp)
	}
	// Listed plans make the plan list public; the snapshot carries the
	// main-site seats and category (团队版 has no seat count in its name).
	snap, _ := a.PublicOffersSnapshot(ctx)
	var team3 *PublicOffer
	for i := range snap.Offers {
		if snap.Offers[i].Name == "团队版" {
			team3 = &snap.Offers[i]
		}
	}
	if snap.Visibility != "entrance" || team3 == nil || team3.Seats != 3 || team3.AICategory != "Claude · Codex" || team3.Period != "half_year" {
		t.Fatalf("snapshot: %+v", snap)
	}
	// Price file: canonical, 0600.
	raw, err := os.ReadFile(a.ModproxyPricesPath())
	if err != nil || !strings.Contains(string(raw), `"gpt-6.1-sol":{"input":"1.25","output":"10"}`) {
		t.Fatalf("prices: %s %v", raw, err)
	}
	if st, _ := os.Stat(a.ModproxyPricesPath()); st.Mode().Perm() != 0o600 {
		t.Fatalf("prices mode %v", st.Mode())
	}
	// Applied file for the agent, keys in kv, admin plans note.
	ack, _ := os.ReadFile(filepath.Join(a.PlatformOrdersDir, nodeConfigAppliedName))
	var got map[string]int64
	if json.Unmarshal(ack, &got) != nil || got["rev"] != 4 || got["schema_version"] != 1 {
		t.Fatalf("applied: %s", ack)
	}
	if c, i, s := a.nodeSSO(ctx); c != "https://openwises.com" || i != "inst-1" || s != nodeTestSecret {
		t.Fatalf("sso kv: %s %s %s", c, i, s)
	}
	if !a.NodePlansManaged(ctx) {
		t.Fatal("not managed")
	}
	// Same revision: nothing applied again.
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || applied {
		t.Fatalf("reapply: %v %v", applied, err)
	}
	// Withdrawn on the main site: the offer goes off.
	writeNodeDoc(t, a, nodeDoc(5, strings.Replace(plans, `"enabled":true,"limits":{"claude"`, `"enabled":false,"limits":{"claude"`, 1)))
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied {
		t.Fatalf("rev 5: %v %v", applied, err)
	}
	if o2, _ = a.Store.Row(ctx, "SELECT enabled FROM payment_offers WHERE id=2"); truthy(o2["enabled"]) {
		t.Fatal("withdrawn plan still listed")
	}
}

func TestApplyNodeConfigRejectsInvalid(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	good := `{"ref":"np_00000000000000a1","plan_id":0,"name":"x","ai_category":"","seats":1,"price_minor":100,"currency":"USD","period":"month","enabled":true,"limits":{}}`
	for name, body := range map[string]string{
		"short secret": strings.Replace(nodeDoc(2, good), nodeTestSecret, "abcd", 1),
		"http center":  strings.Replace(nodeDoc(2, good), "https://openwises.com", "http://openwises.com", 1),
		"bad period":   nodeDoc(2, strings.Replace(good, `"month"`, `"week"`, 1)),
		"bad currency": nodeDoc(2, strings.Replace(good, `"USD"`, `"JPY"`, 1)),
		"bad family":   nodeDoc(2, strings.Replace(good, `"limits":{}`, `"limits":{"gemini":{"h5":"1"}}`, 1)),
		"bad price":    strings.Replace(nodeDoc(2, good), `"input":"6"`, `"input":"-6"`, 1),
		"price field":  strings.Replace(nodeDoc(2, good), `"input":"6"`, `"input":"6","bogus":"1"`, 1),
		"unknown key":  strings.Replace(nodeDoc(2, good), `"rev":2`, `"rev":2,"x":1`, 1),
	} {
		writeNodeDoc(t, a, body)
		if applied, err := a.ApplyNodeConfig(ctx); err == nil || applied {
			t.Errorf("%s applied", name)
		}
	}
	if a.NodePlansManaged(ctx) {
		t.Fatal("invalid document left state")
	}
	if _, err := os.Stat(filepath.Join(a.PlatformOrdersDir, nodeConfigAppliedName)); !os.IsNotExist(err) {
		t.Fatal("invalid document acknowledged")
	}
}

func nodeReq(a *App, method, rawURL string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, rawURL, nil)
	req.RemoteAddr = "testclient:50000"
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if u, _ := url.Parse(rawURL); u != nil && u.Query().Get("lang") != "" {
		req.AddCookie(&http.Cookie{Name: "lang", Value: u.Query().Get("lang")})
	}
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}

func TestAdminSSOFlow(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	// Not configured: the login page is unchanged and start falls back.
	if out := nodeReq(a, "GET", "https://node.example.invalid/admin/login", nil).Body.String(); strings.Contains(out, "sso-login") {
		t.Fatal("SSO button before the main site sent a key")
	}
	if rec := nodeReq(a, "GET", "https://node.example.invalid"+adminSSOStartPath, nil); rec.Code != 303 || rec.Header().Get("Location") != "/admin/login" {
		t.Fatalf("start unconfigured: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	writeNodeDoc(t, a, nodeDoc(1, ""))
	if _, err := a.ApplyNodeConfig(ctx); err != nil {
		t.Fatal(err)
	}
	login := nodeReq(a, "GET", "https://node.example.invalid/admin/login?lang=zh", nil).Body.String()
	for _, want := range []string{`id="sso-login"`, `href="/admin/sso/start"`, ">用 OpenWises 账号登录</a>"} {
		if !strings.Contains(login, want) {
			t.Fatalf("login page missing %q", want)
		}
	}
	// One account (owner 2026-11-12): no local admin form.
	for _, bad := range []string{`action="/admin/login"`, `type="password"`, "local-admin"} {
		if strings.Contains(login, bad) {
			t.Fatalf("login page still has %q", bad)
		}
	}
	if en := nodeReq(a, "GET", "https://node.example.invalid/admin/login?lang=en", nil).Body.String(); !strings.Contains(en, ">Sign in with OpenWises</a>") {
		t.Fatal("en login page")
	}
	start := nodeReq(a, "GET", "https://Node.Example.invalid"+adminSSOStartPath, nil)
	loc, _ := url.Parse(start.Header().Get("Location"))
	q := loc.Query()
	if start.Code != 303 || loc.Host != "openwises.com" || loc.Path != "/account/nodes/admin-sso" || q.Get("instance_id") != "inst-1" ||
		q.Get("host") != "node.example.invalid" || len(q.Get("state")) != 32 {
		t.Fatalf("start: %d %s", start.Code, loc)
	}
	cookies := start.Result().Cookies()
	state := q.Get("state")
	assertion := func(host, st string, exp int64, nonce string) string {
		v := url.Values{"iid": {"inst-1"}, "state": {st}, "exp": {strconv.FormatInt(exp, 10)}, "n": {nonce},
			"sig": {adminSSOSig(nodeTestSecret, "inst-1", host, st, exp, nonce)}}
		return "https://node.example.invalid" + adminSSOPath + "?" + v.Encode()
	}
	now := a.nowUnix()
	nonce := strings.Repeat("ab", 16)
	// Wrong host in the signature, wrong state, expired: refused.
	for name, u := range map[string]string{
		"host":    assertion("evil.example.com", state, now+60, nonce),
		"state":   assertion("node.example.invalid", strings.Repeat("0", 32), now+60, nonce),
		"expired": assertion("node.example.invalid", state, now-1, nonce),
		"far":     assertion("node.example.invalid", state, now+3600, nonce),
	} {
		rec := nodeReq(a, "GET", u, cookies)
		if rec.Code != 303 || rec.Header().Get("Location") != "/admin/login" {
			t.Fatalf("%s accepted: %d %s", name, rec.Code, rec.Header().Get("Location"))
		}
	}
	// The failures above cleared nothing for this browser (their session
	// copies were not kept); a fresh start gives a fresh state.
	start = nodeReq(a, "GET", "https://node.example.invalid"+adminSSOStartPath, nil)
	loc, _ = url.Parse(start.Header().Get("Location"))
	cookies, state = start.Result().Cookies(), loc.Query().Get("state")
	ok := nodeReq(a, "GET", assertion("node.example.invalid", state, now+60, nonce), cookies)
	if ok.Code != 303 || ok.Header().Get("Location") != "/admin" || ok.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("sign-in: %d %s", ok.Code, ok.Header().Get("Location"))
	}
	admin := nodeReq(a, "GET", "https://node.example.invalid/admin/plans?lang=zh", ok.Result().Cookies())
	if admin.Code != 200 || !strings.Contains(admin.Body.String(), "openwises-owner") {
		t.Fatalf("admin page as owner: %d", admin.Code)
	}
	// Replay of the same assertion: refused.
	if rec := nodeReq(a, "GET", assertion("node.example.invalid", state, now+60, nonce), cookies); rec.Header().Get("Location") != "/admin/login" {
		t.Fatal("replay accepted")
	}
	// The owner row never makes the local admin look configured, and its
	// password never verifies.
	if row, reason, _ := a.admAuthenticate(ctx, "openwises-owner", adminSSOHash); row != nil {
		t.Fatalf("owner row password login: %s", reason)
	}
	if !strings.Contains(admin.Body.String(), "主站「我的节点」中管理；这里设置用量额度") {
		t.Fatal("plans page note missing")
	}
}

func TestAdminSSOOwnerRowIsNotALocalAdmin(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM admins"); err != nil {
		t.Fatal(err)
	}
	before := a.admState(ctx)
	if _, err := a.ensureSSOAdmin(ctx); err != nil {
		t.Fatal(err)
	}
	if a.admHasAdmins(ctx) || a.admState(ctx) != before {
		t.Fatalf("owner row changed the local admin state: %s -> %s", before, a.admState(ctx))
	}
	// Disabled by a local admin: the owner's next sign-in re-enables it.
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE admins SET status='disabled'"); err != nil {
		t.Fatal(err)
	}
	row, err := a.ensureSSOAdmin(ctx)
	if err != nil || pyStr(row["status"]) != "active" || pyStr(row["username"]) != adminSSOUser {
		t.Fatalf("re-enable: %v %v", row, err)
	}
}

// The centre's 「管理」 link carries ?lang=zh: the node admin the sign-in lands
// on keeps that language (lang cookie set on the start redirect).
func TestAdminSSOStartKeepsCentreLanguage(t *testing.T) {
	a := nodeApp(t)
	writeNodeDoc(t, a, nodeDoc(1, ""))
	if _, err := a.ApplyNodeConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec := nodeReq(a, "GET", "https://node.example.invalid"+adminSSOStartPath+"?lang=zh", nil)
	if rec.Code != 303 {
		t.Fatalf("start: %d", rec.Code)
	}
	found := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == "lang" && c.Value == "zh" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no lang=zh cookie: %v", rec.Header()["Set-Cookie"])
	}
}

// The centre passes the user's language on each sign-in (zh or en); the node
// admin follows it, and without it nothing is forced (Accept-Language).
func TestAdminSSOFollowsCentreLanguage(t *testing.T) {
	for _, lang := range []string{"zh", "en", ""} {
		a := nodeApp(t)
		writeNodeDoc(t, a, nodeDoc(1, ""))
		if _, err := a.ApplyNodeConfig(context.Background()); err != nil {
			t.Fatal(err)
		}
		start := nodeReq(a, "GET", "https://node.example.invalid"+adminSSOStartPath, nil)
		loc, _ := url.Parse(start.Header().Get("Location"))
		state, now, nonce := loc.Query().Get("state"), a.nowUnix(), strings.Repeat("cd", 16)
		v := url.Values{"iid": {"inst-1"}, "state": {state}, "exp": {strconv.FormatInt(now+60, 10)}, "n": {nonce},
			"sig": {adminSSOSig(nodeTestSecret, "inst-1", "node.example.invalid", state, now+60, nonce)}}
		if lang != "" {
			v.Set("lang", lang)
		}
		ok := nodeReq(a, "GET", "https://node.example.invalid"+adminSSOPath+"?"+v.Encode(), start.Result().Cookies())
		if ok.Code != 303 || ok.Header().Get("Location") != "/admin" {
			t.Fatalf("%q sign-in: %d %s", lang, ok.Code, ok.Header().Get("Location"))
		}
		got := ""
		for _, c := range ok.Result().Cookies() {
			if c.Name == "lang" {
				got = c.Value
			}
		}
		if got != lang {
			t.Fatalf("lang cookie %q, want %q", got, lang)
		}
		page := nodeReq(a, "GET", "https://node.example.invalid/admin", ok.Result().Cookies())
		if lang == "zh" && !strings.Contains(page.Body.String(), "lang=\"zh") {
			t.Fatalf("admin not in zh")
		}
	}
}

// An off-sale plan managed on the main site (only plan of the node) is
// still reported, enabled false, so the centre can grant a manual seat on it
// (the centre shows and sells enabled offers only).
func TestOffSaleManagedPlanIsReportedDisabled(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	setPlanVisibility(t, a, "after_login")
	plans := `{"ref":"np_00000000000000b1","plan_id":0,"name":"手动席位","ai_category":"Claude","seats":1,"price_minor":999,"currency":"USD","period":"month","enabled":false,"limits":{}}`
	writeNodeDoc(t, a, nodeDoc(2, plans))
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied {
		t.Fatalf("apply: %v %v", applied, err)
	}
	snap, err := a.PublicOffersSnapshot(ctx)
	if err != nil || snap.Visibility != "entrance" {
		t.Fatalf("visibility %q %v", snap.Visibility, err)
	}
	var got []PublicOffer
	for _, o := range snap.Offers {
		if o.Name == "手动席位" {
			got = append(got, o)
		}
	}
	if len(got) != 1 || got[0].Enabled || got[0].ID < 1 || got[0].PlanID < 1 || got[0].PriceMinor != 999 {
		t.Fatalf("off-sale managed plan not reported once, disabled: %+v (all %+v)", got, snap.Offers)
	}
	for _, o := range snap.Offers {
		if o.Name != "手动席位" && !o.Enabled {
			t.Fatalf("an off-sale plan the main site does not manage leaked: %+v", o)
		}
	}
	// Put on sale: one enabled offer, no extra disabled copy.
	writeNodeDoc(t, a, nodeDoc(3, strings.Replace(plans, `"enabled":false`, `"enabled":true`, 1)))
	if _, err := a.ApplyNodeConfig(ctx); err != nil {
		t.Fatal(err)
	}
	snap, _ = a.PublicOffersSnapshot(ctx)
	n := 0
	for _, o := range snap.Offers {
		if o.Name == "手动席位" {
			n++
			if !o.Enabled {
				t.Fatalf("on-sale plan reported disabled: %+v", o)
			}
		}
	}
	if n != 1 {
		t.Fatalf("on-sale plan reported %d times", n)
	}
}

// 1.0.15: an unknown key inside "config" is dropped (a newer centre key),
// seat_policy is applied to kv.
func TestApplyNodeConfigSeatPolicyAndNewKeys(t *testing.T) {
	a := nodeApp(t)
	ctx := context.Background()
	good := `{"ref":"np_00000000000000a1","plan_id":0,"name":"x","ai_category":"","seats":1,"price_minor":100,"currency":"USD","period":"month","enabled":true,"limits":{}}`
	doc := strings.Replace(nodeDoc(2, good), `"center":`, `"seat_policy":{"upstream_week_stop_pct":95,"no_h5_limit":true},"future_key":{"a":1},"center":`, 1)
	writeNodeDoc(t, a, doc)
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied {
		t.Fatalf("seat policy doc: %v %v", applied, err)
	}
	if v, _, _ := a.Store.KVGet(ctx, kvNodeWeekStopPct); v != "95" {
		t.Fatalf("stop pct %q", v)
	}
	if v, _, _ := a.Store.KVGet(ctx, kvNodeNoH5Limit); v != "1" {
		t.Fatalf("no h5 %q", v)
	}
	if a.seatPolicyStop(ctx) != 95 {
		t.Fatal("stop line not read")
	}
	writeNodeDoc(t, a, strings.Replace(nodeDoc(3, good), `"center":`, `"seat_policy":{"upstream_week_stop_pct":20},"center":`, 1))
	if applied, err := a.ApplyNodeConfig(ctx); err == nil || applied {
		t.Fatal("stop line 20 applied")
	}
	writeNodeDoc(t, a, nodeDoc(4, good))
	if applied, err := a.ApplyNodeConfig(ctx); err != nil || !applied {
		t.Fatalf("rev 4: %v %v", applied, err)
	}
	if v, _, _ := a.Store.KVGet(ctx, kvNodeNoH5Limit); v != "" {
		t.Fatalf("no h5 kept without seat_policy: %q", v)
	}
	if a.seatPolicyStop(ctx) != seatPolicyStopDefault {
		t.Fatal("default stop line")
	}
}

// 1.0.16: /admin/sso/start?next=<admin path> lands there after sign-in
// (Desktop 「打开节点管理」 through openwises.com); anything else lands on /admin.
func TestAdminSSONextLanding(t *testing.T) {
	for in, want := range map[string]string{"/admin/upstream-auth": "/admin/upstream-auth", "/admin": "/admin", "/admin/plans?x=1": "/admin/plans?x=1",
		"https://evil.example/admin": "", "//evil.example/admin": "", "/admin/../portal": "", "/portal": "", "/admin\\x": "", "/admin/a#b": ""} {
		if got := adminSSONext(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
	a := nodeApp(t)
	writeNodeDoc(t, a, nodeDoc(1, ""))
	if _, err := a.ApplyNodeConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	start := nodeReq(a, "GET", "https://node.example.invalid"+adminSSOStartPath+"?next=%2Fadmin%2Fupstream-auth", nil)
	loc, _ := url.Parse(start.Header().Get("Location"))
	state := loc.Query().Get("state")
	now := a.nowUnix()
	nonce := strings.Repeat("cd", 16)
	v := url.Values{"iid": {"inst-1"}, "state": {state}, "exp": {strconv.FormatInt(now+60, 10)}, "n": {nonce},
		"sig": {adminSSOSig(nodeTestSecret, "inst-1", "node.example.invalid", state, now+60, nonce)}}
	ok := nodeReq(a, "GET", "https://node.example.invalid"+adminSSOPath+"?"+v.Encode(), start.Result().Cookies())
	if ok.Code != 303 || ok.Header().Get("Location") != "/admin/upstream-auth" {
		t.Fatalf("landing: %d %s", ok.Code, ok.Header().Get("Location"))
	}
}
