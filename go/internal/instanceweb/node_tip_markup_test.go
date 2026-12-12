package instanceweb

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// P0 12-11 (reported twice): the 「云端存储」 card on the node's
// /admin/users/<id> showed 「<style>.ow-tip{…}</style><span class="ow-tip">…」
// as text. Node pages render with text/template + Safe (render.go); an
// html/template.HTML value in the page data is escaped like any string.
// Every node page in all 8 languages must carry real ? tips, never their
// escaped markup.

var nodeTipLangs = []string{"zh", "en", "vi", "fr", "de", "es", "id", "th"}

// escapedTipMarkup lists the signs of tip/help markup that reached the page
// as text: escaped tags in the HTML, or tags/classes in the visible text.
func escapedTipMarkup(body string) []string {
	var bad []string
	for _, p := range []string{"&lt;style", "&lt;/style&gt;", "&lt;span class=&#34;ow-tip", "&lt;button type=&#34;button&#34; class=&#34;ow-tip",
		"&lt;span class=&#34;guide-help", "&lt;span class=\"ow-tip", "&amp;lt;span", "&amp;lt;style"} {
		if strings.Contains(body, p) {
			bad = append(bad, "html has "+p)
		}
	}
	text := node8Strip.ReplaceAllString(body, " ")
	for _, s := range node8Tag.Split(text, -1) {
		s = html.UnescapeString(s)
		for _, p := range []string{"<style", ".ow-tip{", `class="ow-tip`, `class="guide-help`, "</span>", "<button"} {
			if strings.Contains(s, p) {
				bad = append(bad, "text has "+p)
			}
		}
	}
	return bad
}

func TestEscapedTipMarkupDetector(t *testing.T) {
	raw := "<div class=\"card-title\">云端存储" + Escape(`<style>.ow-tip{x}</style><span class="ow-tip"><button type="button" class="ow-tip-btn">?</button></span>`) + "</div>"
	if len(escapedTipMarkup(raw)) == 0 {
		t.Fatal("detector misses the 12-11 escaped tip")
	}
	ok := `<div class="card-title">云端存储<style>.ow-tip{x}</style><span class="ow-tip"><button type="button" class="ow-tip-btn">?</button><span class="ow-tip-text">t</span></span></div>`
	if b := escapedTipMarkup(ok); len(b) != 0 {
		t.Fatalf("detector flags a real tip: %v", b)
	}
}

// TestNodePagesRenderTipsNotMarkup renders every node page (visitor, owner
// admin incl. a market seat's user page, member portal) in the 8 site
// languages and fails on escaped tip markup; the user page of a seat must
// show one real ? tip with its style once, in the page language.
func TestNodePagesRenderTipsNotMarkup(t *testing.T) {
	a, _ := marketApp(t)
	nodeSSOConfigure(t, a)
	ctx := context.Background()
	now := a.nowUnix()
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("e"), seatRefN("c"), now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	rows, _ := wsUsageTargets(ctx, a.Store.DB)
	if len(rows) == 0 {
		t.Fatal("no market seat user")
	}
	seatUID := usrInt(rows[0]["id"])
	owner, err := a.ensureSSOAdmin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oid, _ := toInt64(owner["id"])
	if _, err := a.Store.DB.Exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(97,'preview','preview@example.invalid','active',NULL,9999999999,'MOCK_HASH_654321',1)"); err != nil {
		t.Fatal(err)
	}
	ac, uc := adminCookie(t, a, oid, pyStr(owner["username"])), userCookie(t, a, 97)
	get := func(path, lang string, c *http.Cookie) (int, string) {
		req := httptest.NewRequest("GET", "https://node.example.invalid"+path, nil)
		req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
		if c != nil {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	seatPage := "/admin/users/" + strconv.FormatInt(seatUID, 10)
	admin := append(append([]string(nil), node8Pages.admin...), seatPage, "/admin/users/97")
	rendered := 0
	for _, g := range []struct {
		paths []string
		c     *http.Cookie
	}{{node8Pages.public, nil}, {admin, ac}, {node8Pages.portal, uc}} {
		for _, p := range g.paths {
			for _, l := range nodeTipLangs {
				code, body := get(p, l, g.c)
				if code != 200 {
					if p == seatPage {
						t.Fatalf("%s %s: %d", p, l, code)
					}
					continue
				}
				rendered++
				for _, b := range escapedTipMarkup(body) {
					t.Errorf("%s [%s]: %s", p, l, b)
				}
			}
		}
	}
	if rendered < 8*25 {
		t.Fatalf("rendered only %d page/language pairs", rendered)
	}
	tipText := regexp.MustCompile(`(?s)<div class="card-title">[^<]*<style>\.ow-tip\{.*?</style><span class="ow-tip"><button type="button" class="ow-tip-btn" aria-label="([^"]+)" aria-describedby="(owtip[0-9a-z]+)">\?</button><span class="ow-tip-text" role="tooltip" id="(owtip[0-9a-z]+)">([^<]+)</span></span></div>`)
	for _, l := range nodeTipLangs {
		_, body := get(seatPage, l, ac)
		i := strings.Index(body, `id="ws-storage"`)
		if i < 0 {
			t.Fatalf("%s: no storage card", l)
		}
		m := tipText.FindStringSubmatch(body[i:])
		if m == nil || m[2] != m[3] {
			t.Fatalf("%s: storage card has no real ? tip: %.600s", l, body[i:])
		}
		if n := strings.Count(body, "<style>.ow-tip{"); n != 1 {
			t.Errorf("%s: tip style %d times", l, n)
		}
		zh := strings.Contains(m[4], "每个买家账号")
		if (l == "zh") != zh {
			t.Errorf("%s: tip text in the wrong language: %q", l, m[4])
		}
		if l != "zh" && l != "en" && strings.HasPrefix(m[4], "One storage space per buyer account") {
			t.Errorf("%s: tip text still English: %q", l, m[4])
		}
		if l == "zh" && m[1] != "说明" || l == "de" && m[1] != "Erklären" {
			t.Errorf("%s: tip label %q", l, m[1])
		}
	}
}

// TestNodeCodeHasNoHTMLTemplateValues: the node renderer only trusts Safe;
// an html/template.HTML value built in node code would be escaped on the
// page (the 12-11 bug). Build tips with the helptip template function.
func TestNodeCodeHasNoHTMLTemplateValues(t *testing.T) {
	re := regexp.MustCompile(`template\.HTML\(|template\.HTMLAttr\(|sitekit\.HelpTip(Style|More)?\b`)
	files, _ := filepath.Glob("*.go")
	allowed := map[string]bool{"render.go": true, "owner_page.go": true} // owner_page.go renders with html/template itself
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || allowed[f] {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := re.Find(b); m != nil {
			t.Errorf("%s: %s in node page code; use Safe via a template function (helptip)", f, m)
		}
	}
}
