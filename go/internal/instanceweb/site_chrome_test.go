package instanceweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// The shared site chrome (site_chrome.go, sitekit) replaced the Python
// header, footer and topbar language menus on every node page; the golden
// comparisons drop the chrome on both sides and these tests pin it.
var (
	chromeHeadRE   = regexp.MustCompile(`<style data-ow-chrome="css">[\s\S]*?</style><script data-ow-chrome="js">[\s\S]*?</script>(?:<style data-ow-ds="css">[\s\S]*?</style>)?\n?`)
	chromeHeaderRE = regexp.MustCompile(`<header class="(?:openwises-site-header|ow-chrome)[^"]*"[\s\S]*?</header>\n?`)
	chromeFooterRE = regexp.MustCompile(`<footer class="(?:(?:ow|wpi|openwises)-site-footer|ow-chrome)[\s\S]*?</footer>`)
	footerCSSRE    = regexp.MustCompile(`<link rel="stylesheet" href="/static/site-footer\.css\?v=[^"]*">`)
	topbarLangRE   = regexp.MustCompile(`\n *<span class="lang-switch"><details class="site-language-menu">[\s\S]*?</details></span>`)
)

// Node buyer billing (owner 2026-11-12: plans live only on openwises.com):
// the local plan cards gave way to a link to the main site.
var billingBuyRE = regexp.MustCompile(`(?s)<h1>(?:Plans and billing|套餐购买与订阅|Subscriptions and orders|订阅与订单)</h1>.*?(<div class="card"><div class="card-title">(?:My subscriptions|我的订阅|My seats|我的席位)</div>)`)

// normBrand: the product name is the literal OpenWises in every language
// (owner 2026-11-13); the Python goldens say 「AI智慧平台」 with its own
// spacing, so the brand and the blanks around it compare as one token.
var brandRE = regexp.MustCompile(`[ \t]*(?:「AI智慧平台」|AI智慧平台|OpenWises)[ \t]*`)

func normBrand(s string) string { return brandRE.ReplaceAllString(s, "OpenWises") }

var chromeNoticeRE = regexp.MustCompile(`<div class="ow-chrome owc-notice" data-ow-chrome="notice"[^>]*>.*?</button></div>`)

func stripChrome(s string) string {
	s = normBrand(s)
	s = billingBuyRE.ReplaceAllString(s, "$1")
	s = strings.NewReplacer("Plans and billing", "Subscriptions and orders", "套餐购买与订阅", "订阅与订单", "My subscriptions", "My seats", "我的订阅", "我的席位", "on the admin sign-in", "on this node's sign-in",
		// Sidebar brand is the literal OpenWises wordmark (owner 2026-11-13).
		`<span class="brand-name">「AI智慧平台」</span>`, `<span class="brand-name">OpenWises</span>`,
		`<span class="brand-name">AI智慧平台</span>`, `<span class="brand-name">OpenWises</span>`,
		"需要此功能请联系官方，", "需要此功能请联系节点管理员，", "OpenWises Key，请联系官方。", "OpenWises Key，请联系节点管理员。").Replace(s)
	s = chromeHeadRE.ReplaceAllString(s, "")
	s = footerCSSRE.ReplaceAllString(s, "")
	s = chromeNoticeRE.ReplaceAllString(s, "") // node 1.0.27 self-hosting notice, nodesitekit selfhost_test.go
	s = chromeHeaderRE.ReplaceAllString(s, "")
	s = chromeFooterRE.ReplaceAllString(s, "<FOOTER>")
	return topbarLangRE.ReplaceAllString(s, "")
}

func TestNodePagesCarrySiteChrome(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	deny := regexp.MustCompile(`(?i)admin sign|管理登录|contact our team|customization|客制化|请联系官方|` + legacybrand.Word + `|api\.wises\.me`)
	for _, lang := range []string{"zh", "en"} {
		for _, path := range []string{"/admin/login", "/invite/nope"} { // / and /portal/login redirect (node_entry.go)
			body := pageFor(a, path, lang).Body.String()
			if strings.Count(body, `data-ow-chrome="header"`) != 1 || strings.Count(body, `data-ow-chrome="footer"`) != 1 || !strings.Contains(body, `<style data-ow-chrome="css">`) {
				t.Fatalf("%s %s: one shared header, footer and chrome style", lang, path)
			}
			chrome := chromeHeaderRE.FindString(body) + chromeFooterRE.FindString(body)
			if m := deny.FindString(chrome); m != "" {
				t.Errorf("%s %s: chrome contains %q", lang, path, m)
			}
			for _, want := range []string{`href="https://center.test/network/"`, `href="https://center.test/desktop/"`, `<a href="/portal/login">`, `href="/lang/en"`, `href="/lang/vi"`, `>English</a>`, `>中文</a>`, `<details class="owc-lang owc-footer-lang"`} {
				if !strings.Contains(chrome, want) {
					t.Errorf("%s %s: chrome lacks %s", lang, path, want)
				}
			}
			if strings.Contains(chrome, `href="/admin`) {
				t.Errorf("%s %s: admin link in the chrome", lang, path)
			}
		}
	}
}

// Signed-in node admin and member pages: the shared footer only (no
// 当前站点管理登录, no 请联系官方), one brand (the header's) and the tab row.
func TestNodeAppPagesChrome(t *testing.T) {
	a := portalUsersApp(t)
	nodeSSOConfigure(t, a)
	owner, err := a.ensureSSOAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	oid, _ := toInt64(owner["id"])
	if _, err := a.Store.DB.Exec("INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(7,'m','m@example.invalid','active',NULL,9999999999,'MOCK_HASH_654321',1)"); err != nil {
		t.Fatal(err)
	}
	deny := regexp.MustCompile(`当前站点管理登录|官网管理登录|请联系官方|更多客制化|(?i)admin sign in \(this site\)|contact our team|AI智慧平台</span>`)
	for _, w := range []struct {
		cookie *http.Cookie
		paths  []string
	}{
		{adminCookie(t, a, oid, pyStr(owner["username"])), []string{"/admin", "/admin/plans", "/admin/upstreams", "/admin/status", "/admin/settings/login", "/admin/software"}},
		{userCookie(t, a, 7), []string{"/portal", "/portal/profile", "/portal/billing"}},
	} {
		for _, lang := range []string{"zh", "en"} {
			for _, path := range w.paths {
				req := httptest.NewRequest("GET", "https://node.example.invalid"+path, nil)
				req.AddCookie(&http.Cookie{Name: "lang", Value: lang})
				req.AddCookie(w.cookie)
				rec := httptest.NewRecorder()
				a.ServeHTTP(rec, req)
				body := rec.Body.String()
				if rec.Code != 200 {
					t.Fatalf("%s %s: %d", lang, path, rec.Code)
				}
				if strings.Count(body, `data-ow-chrome="header"`) != 1 || strings.Count(body, `data-ow-chrome="footer"`) != 1 {
					t.Errorf("%s %s: one shared header and footer", lang, path)
				}
				if m := deny.FindString(body); m != "" {
					t.Errorf("%s %s: contains %q", lang, path, m)
				}
				// node 1.0.38 redesign: the header carries the one OpenWises
				// brand; the admin and member places are a row of tabs under it.
				if strings.Contains(body, `class="brand-name"`) || strings.Contains(body, `class="brand-logo"`) || strings.Count(body, `<div class="ow-node-tabs">`) != 1 {
					t.Errorf("%s %s: second brand or no tab row under the header", lang, path)
				}
			}
		}
	}
}
