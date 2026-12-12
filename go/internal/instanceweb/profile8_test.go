package instanceweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// 1.0.17: the profile offers all 8 site languages; a choice outside zh/en
// keeps users.lang=en and stores the exact code for the account.
func TestProfileEightLanguages(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	uc := userCookie(t, a, 31)
	page := nodeReq(a, "GET", "https://node.example.invalid/portal/profile?lang=en", []*http.Cookie{uc}).Body.String()
	for _, want := range []string{`<option value="th"`, `>Bahasa Indonesia</option>`, `<option value="en" selected>`} {
		if !strings.Contains(page, want) {
			t.Fatalf("profile select lacks %q", want)
		}
	}
	save := func(lang string) *httptest.ResponseRecorder {
		form := url.Values{"csrf": {"c"}, "display_name": {"A"}, "language": {lang}, "timezone": {"UTC"}}
		req := httptest.NewRequest("POST", "https://node.example.invalid/portal/profile/save", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "testclient:50000"
		req.AddCookie(uc)
		req.AddCookie(&http.Cookie{Name: "lang", Value: "en"})
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec
	}
	rec := save("fr")
	if rec.Code != 303 {
		t.Fatalf("save: %d", rec.Code)
	}
	got := map[string]string{}
	for _, c := range rec.Result().Cookies() {
		got[c.Name] = c.Value
	}
	if got["lang"] != "en" || got["ui_lang"] != "fr" {
		t.Fatalf("cookies %v", got)
	}
	if ul := a.UILang(context.Background(), 31); ul != "fr" {
		t.Fatalf("ui_lang %q", ul)
	}
	u, _ := a.Store.Row(context.Background(), "SELECT lang FROM users WHERE id=31")
	if pyStr(u["lang"]) != "en" {
		t.Fatalf("users.lang %v", u["lang"])
	}
	fr := nodeReq(a, "GET", "https://node.example.invalid/portal/profile?lang=en", []*http.Cookie{uc}).Body.String()
	if !strings.Contains(fr, `<option value="fr" selected>`) || !strings.Contains(fr, `<html lang="fr">`) {
		t.Fatal("profile not French after saving fr")
	}
	if save("zh").Code != 303 || a.UILang(context.Background(), 31) != "" {
		t.Fatal("zh does not clear the extra language")
	}
	save("xx") // refused: the error rides in the session flash
	u, _ = a.Store.Row(context.Background(), "SELECT lang FROM users WHERE id=31")
	if pyStr(u["lang"]) != "zh" {
		t.Fatalf("bad language changed users.lang to %v", u["lang"])
	}
}
