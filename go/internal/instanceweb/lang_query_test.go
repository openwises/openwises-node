package instanceweb

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// ?lang=zh|en picks the page language (over cookie and Accept-Language) and
// is kept as the lang cookie; unknown values are ignored.
func TestLangQueryParameter(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	for _, tc := range []struct{ query, cookie, want string }{
		{"?lang=zh", "en", "zh"},
		{"?lang=en", "zh", "en"},
		{"?lang=fr", "zh", "zh"},
	} {
		req := httptest.NewRequest("GET", "http://x/"+tc.query, nil)
		req.Header.Set("Cookie", "lang="+tc.cookie)
		if got := a.lang(req); got != tc.want {
			t.Errorf("%s cookie %s: %s", tc.query, tc.cookie, got)
		}
	}
	req := httptest.NewRequest("GET", "http://x/portal/login?lang=zh", nil)
	req.Header.Set("Accept-Language", "en")
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if c := strings.Join(rec.Header().Values("Set-Cookie"), "|"); !strings.Contains(c, "lang=zh") {
		t.Errorf("cookie not kept: %q", c)
	}
}
