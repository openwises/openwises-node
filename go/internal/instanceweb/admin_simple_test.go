package instanceweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func simpleAdmin(t *testing.T) (*App, *http.Cookie) {
	t.Helper()
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	owner, err := a.ensureSSOAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	oid, _ := toInt64(owner["id"])
	return a, adminCookie(t, a, oid, pyStr(owner["username"]))
}

var (
	adminNavRE  = regexp.MustCompile(`(?s)<nav class="nav">(.*?)</nav>`)
	navLinkRE   = regexp.MustCompile(`<a class="nav-link (active)?" href="([^"]+)">`)
	adminTabsRE = regexp.MustCompile(`<a class="ow-admin-tab (active)?" href="([^"]+)">`)
)

func adminPage(t *testing.T, a *App, ck *http.Cookie, path, lang string) string {
	t.Helper()
	req, _ := http.NewRequest("GET", "https://node.example.invalid"+path, nil)
	req.RemoteAddr = "testclient:50000"
	req.AddCookie(ck)
	req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
	rec := getWithReq(a, req)
	if rec.Code != 200 {
		t.Fatalf("GET %s: %d", path, rec.Code)
	}
	return rec.Body.String()
}

// Six places in the admin sidebar; the grouped pages show their tabs.
func TestAdminSidebarSix(t *testing.T) {
	a, ck := simpleAdmin(t)
	want := []string{"/admin/status", "/admin", "/admin/upstreams", "/admin/usage", "/admin/review/content", "/admin/settings"}
	for _, c := range []struct{ path, active string }{
		{"/admin/status", "/admin/status"}, {"/admin", "/admin"}, {"/admin/upstreams", "/admin/upstreams"},
		{"/admin/usage", "/admin/usage"}, {"/admin/requests", "/admin/usage"}, {"/admin/api-access", "/admin/usage"},
		{"/admin/review/content", "/admin/review/content"}, {"/admin/review/prompt", "/admin/review/content"},
		{"/admin/settings", "/admin/settings"}, {"/admin/plans", "/admin/settings"}, {"/admin/audit", "/admin/settings"},
		{"/admin/messages", "/admin/settings"},
	} {
		for _, lang := range []string{"zh", "en"} {
			body := adminPage(t, a, ck, c.path, lang)
			m := adminNavRE.FindStringSubmatch(body)
			if m == nil {
				t.Fatalf("%s: no sidebar", c.path)
			}
			var got []string
			active := ""
			for _, l := range navLinkRE.FindAllStringSubmatch(m[1], -1) {
				got = append(got, l[2])
				if l[1] != "" {
					active = l[2]
				}
			}
			if strings.Join(got, " ") != strings.Join(want, " ") || active != c.active {
				t.Errorf("%s %s: links %v active %q", c.path, lang, got, active)
			}
		}
	}
	zh := adminNavRE.FindStringSubmatch(adminPage(t, a, ck, "/admin/status", "zh"))[1]
	for _, w := range []string{"概览", "用户", "上游账号", "用量", "审核", "设置"} {
		if !strings.Contains(zh, w) {
			t.Errorf("sidebar lacks %s", w)
		}
	}
	for _, gone := range []string{"/admin/server", "/admin/guide", "/admin/settings/login"} {
		if strings.Contains(zh, gone) {
			t.Errorf("sidebar still links %s", gone)
		}
		// the pages stay reachable for old links
		if rec := getWith(a, gone, ck); rec.Code != 200 {
			t.Errorf("GET %s: %d", gone, rec.Code)
		}
	}
	tabs := func(path string) (links []string, active string) {
		for _, l := range adminTabsRE.FindAllStringSubmatch(adminPage(t, a, ck, path, "zh"), -1) {
			links = append(links, l[2])
			if l[1] != "" {
				active = l[2]
			}
		}
		return
	}
	if l, act := tabs("/admin/requests"); strings.Join(l, " ") != "/admin/usage /admin/requests /admin/api-access" || act != "/admin/requests" {
		t.Errorf("usage tabs %v %q", l, act)
	}
	if l, act := tabs("/admin/review/prompt"); strings.Join(l, " ") != "/admin/review/content /admin/review/prompt" || act != "/admin/review/prompt" {
		t.Errorf("review tabs %v %q", l, act)
	}
	if l, _ := tabs("/admin/status"); len(l) != 0 {
		t.Errorf("overview has tabs %v", l)
	}
}

// 设置 lists the few settings and keeps the rest under 「更多」.
func TestAdminSettingsHub(t *testing.T) {
	a, ck := simpleAdmin(t)
	body := adminPage(t, a, ck, "/admin/settings", "zh")
	main := body[strings.Index(body, `id="settings-main"`):strings.Index(body, `id="settings-more"`)]
	more := body[strings.Index(body, `id="settings-more"`):]
	for _, h := range []string{"/admin/plans", "/admin/settings/smtp", "/admin/settings/desktop", "/admin/settings/payments"} {
		if !strings.Contains(main, `href="`+h+`"`) {
			t.Errorf("settings lacks %s", h)
		}
	}
	for _, h := range []string{"/admin/audit", "/admin/channels", "/admin/software", "/admin/feedback", "/admin/messages", "https://center.test/help?role=sharer&amp;lang=zh"} {
		if !strings.Contains(more, `href="`+h+`"`) {
			t.Errorf("更多 lacks %s", h)
		}
	}
	if strings.Contains(body, `href="/admin/dist"`) || strings.Contains(body, "/admin/settings/login") || strings.Contains(body, "/admin/guide") {
		t.Error("settings links a retired or platform-only page")
	}
}

// Users come from openwises.com; plans are managed there.
func TestAdminUsersAndPlansPointToMainSite(t *testing.T) {
	a, ck := simpleAdmin(t)
	users := adminPage(t, a, ck, "/admin", "zh")
	if strings.Contains(users, `id="new-user-form"`) || strings.Contains(users, "创建并生成邀请链接") {
		t.Error("users page still creates users")
	}
	if !strings.Contains(users, "用户在 openwises.com 购买后自动出现在这里。") || !strings.Contains(users, `href="https://center.test/account#nodes"`) {
		t.Error("users page lacks the main-site line")
	}
	plans := adminPage(t, a, ck, "/admin/plans", "en")
	if !strings.Contains(plans, `id="plans-main-site" href="https://center.test/account/nodes/plans?instance_id=inst-a"`) || !strings.Contains(plans, "Manage plans on openwises.com") {
		t.Error("plans page lacks the main-site button")
	}
	// once the main site manages the plans: no delete, no new-plan form
	if err := a.Store.KVSet(context.Background(), kvNodeConfigRev, "3", a.nowUnix()); err != nil {
		t.Fatal(err)
	}
	plans = adminPage(t, a, ck, "/admin/plans", "zh")
	if strings.Contains(plans, "/delete\"") || strings.Contains(plans, `id="plan-edit-form"`) {
		t.Error("managed plans page still deletes or creates plans")
	}
	if !strings.Contains(plans, `href="/admin/plans?edit=`) {
		t.Error("usage limits no longer editable")
	}
	if edit := adminPage(t, a, ck, "/admin/plans?edit=1", "zh"); !strings.Contains(edit, `id="plan-edit-form"`) {
		t.Error("edit form missing while editing")
	}
}

func getWithReq(a *App, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}
