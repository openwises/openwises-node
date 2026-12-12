package instanceweb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestChromePreviewDump writes rendered node pages for the cross visual
// check preview (deploy/site-check/preview-server.mjs) when
// OW_CHROME_DUMP=<dir> is set. Skipped otherwise.
func TestChromePreviewDump(t *testing.T) {
	dir := os.Getenv("OW_CHROME_DUMP")
	if dir == "" {
		t.Skip("set OW_CHROME_DUMP to write the preview pages")
	}
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	old := nodeDirectoryFetch
	nodeDirectoryFetch = func(_ *App, center, host string) (*nodeDirInfo, bool) {
		return &nodeDirInfo{TitleZh: "河内", TitleEn: "Hanoi", CityZh: "河内", CityEn: "Hanoi", CountryZh: "越南", CountryEn: "Vietnam", Country: "VN", Online: true, SeatsLeft: 3, SeatsKnown: true}, true
	}
	t.Cleanup(func() { nodeDirectoryFetch = old })
	nodeDir.Lock()
	nodeDir.key = ""
	nodeDir.Unlock()
	pageFor(a, "/", "zh")
	for i := 0; i < 200; i++ {
		nodeDir.Lock()
		done := nodeDir.ok
		nodeDir.Unlock()
		if done {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	out := filepath.Join(dir, "out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]map[string]string{}
	for _, lang := range []string{"zh", "en"} {
		manifest[lang] = map[string]string{}
		for _, path := range []string{"/", "/portal/login", "/admin/login", "/invite/site-check-invalid"} {
			rec := pageFor(a, path, lang)
			name := lang + "-" + url.PathEscape(strings.Trim(path, "/")) + ".html"
			if err := os.WriteFile(filepath.Join(out, name), rec.Body.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			manifest[lang][path] = name
		}
	}
	raw, _ := json.MarshalIndent(manifest, "", " ")
	if err := os.WriteFile(filepath.Join(out, "manifest.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	// Signed in: the node owner on /admin/* and a member on /portal/*.
	ctx := context.Background()
	owner, err := a.ensureSSOAdmin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oid, _ := toInt64(owner["id"])
	if _, err := a.Store.DB.Exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(7,'preview','preview@example.invalid','active',NULL,9999999999,'MOCK_HASH_654321',1)"); err != nil {
		t.Fatal(err)
	}
	for _, w := range []struct {
		name   string
		cookie *http.Cookie
		paths  []string
	}{
		{"admin", adminCookie(t, a, oid, pyStr(owner["username"])), []string{"/admin", "/admin/settings", "/admin/settings/smtp", "/admin/plans", "/admin/upstreams", "/admin/users", "/admin/status",
			"/admin/usage", "/admin/requests", "/admin/settings/login", "/admin/admins", "/admin/software", "/admin/guide", "/admin/messages"}},
		{"portal", userCookie(t, a, 7), []string{"/portal", "/portal/profile", "/portal/billing", "/portal/messages", "/portal/desktop/devices"}},
	} {
		dir := filepath.Join(dir, w.name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		m := map[string]map[string]string{}
		for _, lang := range []string{"zh", "en"} {
			m[lang] = map[string]string{}
			for _, path := range w.paths {
				req := httptest.NewRequest("GET", "https://node.example.invalid"+path, nil)
				req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
				req.AddCookie(w.cookie)
				rec := httptest.NewRecorder()
				a.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Logf("%s %s %s: %d", w.name, lang, path, rec.Code)
					continue
				}
				name := lang + "-" + url.PathEscape(strings.Trim(path, "/")) + ".html"
				if err := os.WriteFile(filepath.Join(dir, name), rec.Body.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				m[lang][path] = name
			}
		}
		raw, _ := json.MarshalIndent(m, "", " ")
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
