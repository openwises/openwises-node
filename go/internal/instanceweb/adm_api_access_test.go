package instanceweb

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"openwises/platform/internal/modproxy"
)

func apiAccessGet(t *testing.T, a *App) string {
	t.Helper()
	g := loadGoldenFile(t, "golden_ops.json")
	var cookie string
	for _, sc := range g.Scenarios {
		if sc.Name == "apply_none" {
			cookie = sc.Headers["cookie"]
		}
	}
	req := httptest.NewRequest("GET", "https://node.example.invalid/admin/api-access", nil)
	req.Header.Set("Cookie", cookie)
	req.RemoteAddr = "testclient:50000"
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return rec.Body.String()
}

func TestAdminAPIAccessSettingAndCounts(t *testing.T) {
	a := opsTestApp(t, "base")
	ctx := context.Background()
	body := apiAccessGet(t, a)
	// never saved: on, record only
	if !strings.Contains(body, `value="report" checked`) || strings.Contains(body, `value="enforce" checked`) {
		t.Fatalf("default not report-only:\n%s", body)
	}
	if _, err := a.Store.DB.ExecContext(ctx, modproxy.OriginSchema); err != nil {
		t.Fatal(err)
	}
	day := a.Now().UTC().Unix() / 86400
	if _, err := a.Store.DB.ExecContext(ctx, `INSERT INTO api_origin_counts VALUES(1,'fp','external',?,7,0,?,'CN')`,
		day, a.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	body = apiAccessGet(t, a)
	if !strings.Contains(body, "<td>7</td>") || !strings.Contains(body, "<td>CN</td>") || !strings.Contains(body, "：1 个") {
		t.Fatalf("counts missing:\n%s", body)
	}
	rec := opsAdminPost(t, a, "/admin/api-access", url.Values{"mode": {"enforce"}})
	if rec.Code != 303 && rec.Code != 302 {
		t.Fatal(rec.Code, rec.Body)
	}
	if v, ok, _ := a.Store.KVGet(ctx, modproxy.WorkspaceOnlyKey); !ok || v != "enforce" {
		t.Fatal(v, ok)
	}
	opsAdminPost(t, a, "/admin/api-access", url.Values{"mode": {"bogus"}})
	if v, _, _ := a.Store.KVGet(ctx, modproxy.WorkspaceOnlyKey); v != "enforce" {
		t.Fatal("invalid value saved", v)
	}
}
