package instanceweb

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

var l8Call = regexp.MustCompile(`l8(?:at [$.\w]+)? "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"`)

var goNodeTextCall = regexp.MustCompile(`a\.nodeText\(r, "(?:[^"\\]|\\.)*", ("(?:[^"\\]|\\.)*")\)`)

var goMailfCall = regexp.MustCompile(`mailf\([^,()]+, ("(?:[^"\\]|\\.)*")`)

var goStringLit = regexp.MustCompile("\"(?:[^\"\\\\\n]|\\\\.)*\"|`[^`]*`")

func hasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

var tCall = regexp.MustCompile(`\bt "((?:[^"\\]|\\.)*)"`)

// t() keys reach the other site languages through their English text. These
// templates are done: every t() key in them must have all six languages.
var ui8TKeyTemplates = map[string]bool{
	"templates/base.tmpl": true, "templates/portal.tmpl": true, "templates/_share.tmpl": true,
	"templates/_portal_key.tmpl": true, "templates/portal_messages.tmpl": true,
	"templates/_key_usage_windows.tmpl": true, "templates/_api_tools.tmpl": true,
	"templates/portal_self_service.tmpl": true, "templates/portal_profile.tmpl": true,
	"templates/portal_billing.tmpl": true,
	"templates/admin_user.tmpl":     true, "templates/admin_upstreams.tmpl": true, "templates/admin_plans.tmpl": true,
	"templates/admin_status.tmpl": true, "templates/admin_users.tmpl": true, "templates/admin_usage.tmpl": true,
	"templates/admin_messages.tmpl": true, "templates/admin_message_thread.tmpl": true,
	"templates/admin_registrations.tmpl": true, "templates/admin_payments.tmpl": true,
	"templates/admin_login_settings.tmpl": true, "templates/admin_smtp.tmpl": true, "templates/admin_api_access.tmpl": true,
	"templates/admin_audit.tmpl": true, "templates/admin_channels.tmpl": true, "templates/admin_dist.tmpl": true,
	"templates/admin_dist_detail.tmpl": true, "templates/admin_feedback.tmpl": true, "templates/admin_moderation.tmpl": true,
	"templates/admin_requests.tmpl": true, "templates/admin_software.tmpl": true, "templates/admin_upstream_auth.tmpl": true,
}

func ui8EnglishTable(t *testing.T) map[string]string {
	raw, err := langFS.ReadFile("langdata/en.json")
	if err != nil {
		t.Fatal(err)
	}
	en := map[string]string{}
	if err := json.Unmarshal(raw, &en); err != nil {
		t.Fatal(err)
	}
	return en
}

// CI check: every l8 text in the templates has all six other
// site languages in langdata/ui8.json; table entries nobody uses are flagged.
func TestUI8TableCoversTemplates(t *testing.T) {
	table := ui8Table()
	enT := ui8EnglishTable(t)
	used := map[string]bool{}
	err := fs.WalkDir(templateFS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".tmpl") {
			return err
		}
		raw, err := templateFS.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range tCall.FindAllStringSubmatch(string(raw), -1) {
			en := enT[strings.ReplaceAll(m[1], `\"`, `"`)]
			if en == "" {
				continue
			}
			if _, ok := table[en]; ok {
				used[en] = true
			} else if ui8TKeyTemplates[p] {
				t.Errorf("%s: t key %q (%q) has no ui8.json row", p, m[1], en)
			}
		}
		for _, m := range l8Call.FindAllStringSubmatch(string(raw), -1) {
			en := strings.ReplaceAll(m[1], `\"`, `"`)
			used[en] = true
			row := table[en]
			for _, l := range SiteLanguages {
				if l == "en" || l == "zh" {
					continue
				}
				if strings.TrimSpace(row[l]) == "" {
					t.Errorf("%s: %q has no %s text", p, en, l)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Go-built texts (1.0.16): every Chinese string literal in the Go
	// sources that is a translation key (langdata/en.json) is shown to
	// people through tr/emsg/t, so it must have all six extra languages.
	goFiles, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range goFiles {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		// node texts (1.0.17): a.nodeText(r, "<zh>", "<en>")
		for _, m := range goNodeTextCall.FindAllStringSubmatch(string(raw), -1) {
			en, err := strconv.Unquote(m[1])
			if err != nil {
				continue
			}
			row := table[en]
			used[en] = true
			for _, l := range SiteLanguages {
				if l != "en" && l != "zh" && strings.TrimSpace(row[l]) == "" {
					t.Errorf("%s: node text %q has no %s text", f, en, l)
				}
			}
		}
		// mail templates (1.0.17): mailf(code, "<English template>", …)
		for _, m := range goMailfCall.FindAllStringSubmatch(string(raw), -1) {
			en, err := strconv.Unquote(m[1])
			if err != nil {
				continue
			}
			row := table[en]
			used[en] = true
			for _, l := range SiteLanguages {
				if l != "en" && l != "zh" && strings.TrimSpace(row[l]) == "" {
					t.Errorf("%s: mail text %q has no %s text", f, en, l)
				}
			}
		}
		for _, lit := range goStringLit.FindAllString(string(raw), -1) {
			s, err := strconv.Unquote(lit)
			if err != nil || !hasHan(s) {
				continue
			}
			en := enT[s]
			if en == "" {
				continue
			}
			if _, ok := table[en]; ok {
				used[en] = true
				continue
			}
			t.Errorf("%s: Go text %q (%q) has no ui8.json row", f, s, en)
		}
	}
	// texts built from Go data (1.0.35): the Desktop connections labels and
	// the gateway importer's credential names (rendered through t)
	for _, v := range deskLabelsEN {
		if s, ok := v.(string); ok {
			used[s] = true
		}
	}
	for _, s := range []string{"Claude login credentials", "Codex login credentials", "Antigravity login credentials"} {
		used[s] = true
	}
	// the header account menu (site_chrome.go nodeChrome, 1.0.38): it
	// replaced the sidebar sign-out, so it speaks all eight languages
	for _, s := range []string{"Sign out", "Node admin", "Settings", "My panel", "Personal profile", "Subscriptions and orders", "Connected devices", "My account"} {
		used[s] = true
		for _, l := range SiteLanguages {
			if l != "en" && l != "zh" && strings.TrimSpace(table[s][l]) == "" {
				t.Errorf("site_chrome.go: menu text %q has no %s text", s, l)
			}
		}
	}
	for en := range table {
		if !used[en] {
			t.Errorf("ui8.json: %q is not used by any template", en)
		}
	}
}

// The agreed core terms (i18n/glossary.json) are used: a text whose English
// has the term as a word and whose Chinese has the term must carry the
// glossary term in every other language.
func TestUI8FollowsGlossary(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "i18n", "glossary.json"))
	if os.IsNotExist(err) {
		t.Skip("i18n/glossary.json not in this tree yet")
	}
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Terms map[string]map[string]string `json:"terms"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	zhOf := map[string]string{}
	err = fs.WalkDir(templateFS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".tmpl") {
			return err
		}
		b, _ := templateFS.ReadFile(p)
		for _, m := range l8Call.FindAllStringSubmatch(string(b), -1) {
			zhOf[m[1]] = m[2]
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for en, row := range ui8Table() {
		for name, term := range g.Terms {
			word := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(term["en"]) + `\b`)
			if !word.MatchString(en) || !strings.Contains(zhOf[en], term["zh"]) {
				continue
			}
			for _, l := range SiteLanguages {
				if l == "en" || l == "zh" || term[l] == "" {
					continue
				}
				if !strings.Contains(strings.ToLower(row[l]), strings.ToLower(term[l])) {
					t.Errorf("%q (%s): %s text %q lacks the glossary term %q", en, name, l, row[l], term[l])
				}
			}
		}
	}
}

// A user whose openwises.com language is French sees the portal's shared
// parts in French; zh and en pages are unchanged.
func TestPortalInUserLanguage(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	a.PortalDesktopOnly = true
	if err := a.Store.KVSet(context.Background(), kvUILang(31), "fr", 1); err != nil {
		t.Fatal(err)
	}
	uc := userCookie(t, a, 31)
	fr := nodeReq(a, "GET", "https://node.example.invalid/portal?lang=en", []*http.Cookie{uc}).Body.String()
	if !strings.Contains(fr, "Aperçu du compte") || strings.Contains(fr, ">Account overview<") {
		t.Fatal("portal not in French for a French account")
	}
	if !strings.Contains(fr, `<html lang="fr">`) {
		t.Fatal("html lang does not follow the account language")
	}
	if strings.Contains(fr, ">Sign Out<") || !strings.Contains(fr, "Se déconnecter") {
		t.Fatal("t() chrome text still English for a French account")
	}
	// a flash made on a request of a French browser is French
	frReq, _ := http.NewRequest("GET", "https://node.example.invalid/portal", nil)
	frReq.AddCookie(&http.Cookie{Name: "lang", Value: "en"})
	frReq.AddCookie(&http.Cookie{Name: "ui_lang", Value: "fr"})
	if got := a.tr(frReq, "个人资料已保存。"); got != "Profil enregistré." {
		t.Fatalf("flash %q", got)
	}
	if got := a.trf(frReq, "已续期 {days} 天。", "days", "30"); got != "Renouvelé pour 30 jours." {
		t.Fatalf("flash params %q", got)
	}
	zh := nodeReq(a, "GET", "https://node.example.invalid/portal?lang=zh", []*http.Cookie{uc}).Body.String()
	if !strings.Contains(zh, "账户概览") || !strings.Contains(zh, `<html lang="zh-CN">`) {
		t.Fatal("zh page changed")
	}
}

// /lang/vi keeps vi in ui_lang; the sign-in page then speaks Vietnamese
// (also for t() keys that ui8.json covers); /lang/zh clears it.
func TestLangCookieSiteLanguages(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	rec := nodeReq(a, "GET", "https://node.example.invalid/lang/vi", nil)
	var ck []*http.Cookie
	for _, c := range rec.Result().Cookies() {
		ck = append(ck, c)
	}
	got := map[string]string{}
	for _, c := range ck {
		got[c.Name] = c.Value
	}
	if got["lang"] != "en" || got["ui_lang"] != "vi" {
		t.Fatalf("cookies %v", got)
	}
	page := nodeReq(a, "GET", "https://node.example.invalid/admin/login", ck).Body.String()
	if !strings.Contains(page, "Đăng nhập chủ nút") {
		t.Fatal("admin login not in Vietnamese")
	}
}
