package instanceweb

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutoUpdateCard(t *testing.T) {
	a, ck := simpleAdmin(t)
	dir := filepath.Join(a.Settings.DataDir, "node-update")
	// no status.json (pilot layouts, older installs): not available
	body := adminPage(t, a, ck, "/admin/settings", "zh")
	if !strings.Contains(body, `id="settings-auto-update"`) || !strings.Contains(body, "这台节点暂不支持") || strings.Contains(body, `id="auto-update-check-now"`) {
		t.Fatal("unavailable card")
	}
	if rec := postForm(a, "/admin/settings/auto-update/check", url.Values{"csrf": {"c"}}, ck); rec.Code != 303 {
		t.Fatalf("check: %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "check-now")); err == nil {
		t.Fatal("check-now written on a node without the updater")
	}
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "status.json"), []byte(`{"schema_version":1,"installed":true,"auto_update":true,"current":"1.0.5","running":false,
"check":{"at":1763100000,"result":"up_to_date","latest":"1.0.5"},
"last":{"result":"rolled_back","from":"1.0.5","to":"1.0.6","at":1763100000,"reason":"healthz"}}`), 0o600)
	body = adminPage(t, a, ck, "/admin/settings", "zh")
	for _, want := range []string{`id="auto-update-switch">关闭`, "1.0.5", "已是最新版本", "已回滚", "节点网页无响应", `value="03:00"`, `value="05:00"`, "立即检查"} {
		if !strings.Contains(body, want) {
			t.Errorf("zh card lacks %q", want)
		}
	}
	if !strings.Contains(adminPage(t, a, ck, "/admin/settings", "en"), "Check now") {
		t.Error("en card")
	}
	// turn off, then a window
	postForm(a, "/admin/settings/auto-update", url.Values{"csrf": {"c"}, "on": {"0"}}, ck)
	postForm(a, "/admin/settings/auto-update", url.Values{"csrf": {"c"}, "window_start": {"01:30"}, "window_end": {"02:15"}}, ck)
	var set updateSettings
	raw, _ := os.ReadFile(filepath.Join(dir, "settings.json"))
	if json.Unmarshal(raw, &set) != nil || set.Enabled || set.WindowStart != "01:30" || set.WindowEnd != "02:15" {
		t.Fatalf("settings %s", raw)
	}
	// a bad window is refused and changes nothing
	postForm(a, "/admin/settings/auto-update", url.Values{"csrf": {"c"}, "window_start": {"05:00"}, "window_end": {"03:00"}}, ck)
	if s := a.updateSettings(); s.WindowStart != "01:30" {
		t.Fatalf("bad window applied: %+v", s)
	}
	// 立即检查 leaves the request for the root .path unit
	postForm(a, "/admin/settings/auto-update/check", url.Values{"csrf": {"c"}}, ck)
	if _, err := os.Stat(filepath.Join(dir, "check-now")); err != nil {
		t.Fatal("no check-now")
	}
	if n := countRows(t, a, "SELECT count(*) FROM audit_log WHERE action='settings.auto_update'"); n != 3 {
		t.Fatalf("audit rows %d", n)
	}
	// container edition
	os.WriteFile(filepath.Join(dir, "status.json"), []byte(`{"schema_version":1,"installed":false,"mode":"container","current":"1.0.5"}`), 0o600)
	if !strings.Contains(adminPage(t, a, ck, "/admin/settings", "zh"), "容器版") {
		t.Error("container card")
	}
}
