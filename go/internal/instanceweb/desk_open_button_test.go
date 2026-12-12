package instanceweb

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// deskOpenApp is a node with desktop connections on (golden world desk_on),
// the site policy allowed and one active buyer (id 31) plus one disabled
// account (id 32).
func deskOpenApp(t *testing.T, world string, allow bool) *App {
	t.Helper()
	a, _ := goldenApp(t, loadGoldenFile(t, "golden_desk.json"), world)
	hash, _ := bcrypt.GenerateFromPassword([]byte("Synthetic-pass-1"), bcrypt.MinCost)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO plans(id,name,duration_days,models,created_at) VALUES(901,'Seat',30,'',1)", nil},
		{"INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(31,'buyer','','active',901,9999999999,?,1)", []any{string(hash)}},
		{"INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(32,'paused','','disabled',901,9999999999,?,1)", []any{string(hash)}},
	} {
		if _, err := a.Store.DB.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	// the golden world issues short fixed tokens; pairing needs real ones
	a.Token = func(n int) string {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	if allow {
		ctx, err := a.deskContext(true)
		if err != nil {
			t.Fatal(err)
		}
		if err := ctx.store.SetSiteAllowed(true, 1); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

func deskPortal(t *testing.T, a *App, uid int64, lang string) string {
	t.Helper()
	req := httptest.NewRequest("GET", "https://node.example.invalid/portal", nil)
	req.RemoteAddr = "testclient:50000"
	req.AddCookie(userCookie(t, a, uid))
	req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("/portal: %d", rec.Code)
	}
	return rec.Body.String()
}

const deskOpenLink = `openwises://connect?site=https%3A%2F%2Fnode.example.invalid`

func TestDeskOpenButtonOnPortal(t *testing.T) {
	a := deskOpenApp(t, "desk_on", true)
	for _, c := range []struct{ lang, open, download string }{
		{"zh", "在 OpenWises Desktop 中打开", "还没安装？下载桌面端"},
		{"en", "Open in OpenWises Desktop", "Not installed yet? Download the desktop app"},
	} {
		body := deskPortal(t, a, 31, c.lang)
		// portal home card + the desktop access option
		if n := strings.Count(body, `href="`+deskOpenLink+`">`+c.open+`</a>`); n != 2 {
			t.Errorf("%s: %d open buttons, want 2", c.lang, n)
		}
		if !strings.Contains(body, `id="desktop-open-btn" href="`+deskOpenLink+`"`) {
			t.Errorf("%s: no home button", c.lang)
		}
		if n := strings.Count(body, `href="https://openwises.com/desktop/" target="_blank" rel="noopener">`+c.download+`</a>`); n != 2 {
			t.Errorf("%s: %d download links, want 2", c.lang, n)
		}
		if strings.Contains(body, "Connect installed development client") || strings.Contains(body, "连接已安装的开发版客户端") {
			t.Errorf("%s: old development wording left", c.lang)
		}
	}
	// a disabled account gets no home card (pairing would refuse it)
	if body := deskPortal(t, a, 32, "zh"); strings.Contains(body, `id="desktop-open-btn"`) {
		t.Error("disabled account shows the home button")
	}
}

func TestDeskOpenButtonHiddenWhenOff(t *testing.T) {
	a := deskOpenApp(t, "desk_off", false)
	body := deskPortal(t, a, 31, "zh")
	if strings.Contains(body, "openwises://") || strings.Contains(body, "在 OpenWises Desktop 中打开") {
		t.Fatal("button shown while desktop connections are off")
	}
	if !strings.Contains(body, "本站还没开启桌面端连接") || !strings.Contains(body, "还没安装？下载桌面端") {
		t.Fatal("off notice or download link missing in the desktop option")
	}
}

var deskOpenHref = regexp.MustCompile(`id="desktop-open-btn" href="([^"]+)"`)

func deskRand43(t *testing.T) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// TestDeskOpenButtonConnectFlow follows the button the way OpenWises
// Desktop 0.1.1 does (src/connect-flow.cjs bootstrap, metadata, begin):
// the deep link, the service info, the browser authorization request and
// the "allow" answer that hands the code back to the app.
func TestDeskOpenButtonConnectFlow(t *testing.T) {
	a := deskOpenApp(t, "desk_on", true)
	cookie := userCookie(t, a, 31)
	m := deskOpenHref.FindStringSubmatch(deskPortal(t, a, 31, "zh"))
	if m == nil {
		t.Fatal("no button")
	}
	// bootstrap(): openwises://connect, no path/hash/user, exactly one "site"
	link, err := url.Parse(html.UnescapeString(m[1]))
	if err != nil || link.Scheme != "openwises" || link.Host != "connect" || link.Path != "" || link.Fragment != "" ||
		link.User != nil || len(link.Query()) != 1 || len(link.Query()["site"]) != 1 {
		t.Fatalf("launch link %q", m[1])
	}
	site := link.Query().Get("site")
	su, err := url.Parse(site)
	if err != nil || su.Scheme != "https" || su.Path != "" || su.RawQuery != "" || su.Host != "node.example.invalid" {
		t.Fatalf("site %q", site)
	}

	// metadata()
	rec := getWith(a, "/desktop/v1/metadata", nil)
	var md struct {
		Enabled   bool   `json:"enabled"`
		Site      string `json:"site"`
		SiteID    string `json:"site_id"`
		Nonce     bool   `json:"nonce_required"`
		Endpoints map[string]string
		Clients   []struct {
			ID       string `json:"client_id"`
			Redirect string `json:"redirect_uri"`
		} `json:"clients"`
		Caps   map[string]any `json:"capabilities"`
		S256   []string       `json:"code_challenge_methods_supported"`
		ES256  []string       `json:"dpop_signing_alg_values_supported"`
		TimeMS int64          `json:"server_time_ms"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &md); err != nil || rec.Code != 200 {
		t.Fatalf("metadata %d %s", rec.Code, rec.Body)
	}
	own := false
	for _, c := range md.Clients {
		own = own || (c.ID == "openwises-desktop" && c.Redirect == "com.openwises.desktop:/connect")
	}
	if !md.Enabled || md.Site != site || !own || !md.Nonce || md.Caps["pairing"] != true ||
		!regexp.MustCompile(`^[-a-zA-Z0-9]{16,64}$`).MatchString(md.SiteID) ||
		md.Endpoints["token"] != "/desktop/v1/token" || md.Endpoints["status"] != "/desktop/v1/status" ||
		md.Endpoints["revoke"] != "/desktop/v1/revoke" || md.Endpoints["authorize"] != "/portal/desktop/authorize" ||
		len(md.S256) == 0 || md.S256[0] != "S256" || len(md.ES256) == 0 || md.ES256[0] != "ES256" {
		t.Fatalf("metadata not accepted by 0.1.1: %s", rec.Body)
	}

	// begin(): the browser opens site + authorize with PKCE and the DPoP key
	verifier, state, jkt := deskRand43(t), deskRand43(t), deskRand43(t)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {"openwises-desktop"}, "redirect_uri": {"com.openwises.desktop:/connect"},
		"state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}, "dpop_jkt": {jkt}, "scope": {"profile billing ai:chat"}}
	auth := md.Endpoints["authorize"] + "?" + q.Encode()

	// signed out: kept for after the login
	if rec := getWith(a, auth, nil); rec.Code != 303 || rec.Header().Get("Location") != "/portal/login" {
		t.Fatalf("signed out authorize: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = getWith(a, auth, cookie)
	page := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(page, `action="/portal/desktop/authorize"`) {
		t.Fatalf("authorize: %d %s", rec.Code, page)
	}
	consent := regexp.MustCompile(`name="consent" value="([^"]+)"`).FindStringSubmatch(page)
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if consent == nil || csrf == nil {
		t.Fatal("consent form fields missing")
	}
	if c := sessionFrom(rec); c != nil {
		cookie = c
	}
	rec = postForm(a, "/portal/desktop/authorize", url.Values{"csrf": {html.UnescapeString(csrf[1])},
		"consent": {html.UnescapeString(consent[1])}, "action": {"allow"}}, cookie)
	back, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != 303 || err != nil || back.Scheme != "com.openwises.desktop" || back.Path != "/connect" ||
		back.Query().Get("site") != site || back.Query().Get("state") != state || back.Query().Get("code") == "" {
		t.Fatalf("allow: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
}

func sessionFrom(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	return nil
}
