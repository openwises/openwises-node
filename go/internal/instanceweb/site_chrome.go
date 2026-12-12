package instanceweb

import (
	"html"
	"html/template"
	"strings"

	"openwises/platform/internal/nodesitekit"
)

// site_chrome.go — node pages carry the one OpenWises header and footer
// (owner 2026-11-12: 全站统一页脚/页头), rendered by sitekit like every
// centre page: brand and fixed links go to the main site, 登录 is the
// node's SSO sign-in, 注册 is on the main site. No admin link, no local
// password sign-in, no contact line in the chrome.

func init() {
	templateFuncHooks = append(templateFuncHooks, func(*Renderer, string) template.FuncMap {
		return template.FuncMap{
			"chrome_head":   func() Safe { return Safe(sitekit.ChromeHead()) },
			"chrome_header": func(data map[string]any) Safe { return Safe(nodeChrome(data).Header()) },
			"chrome_footer": func(data map[string]any) Safe { return Safe(nodeChrome(data).Footer()) },
		}
	})
}

// nodeChrome is the chrome of a node page from its template data.
func nodeChrome(data map[string]any) sitekit.Chrome {
	lang, _ := data["lang"].(string)
	path, _ := data["path"].(string)
	center, _ := data["ow_center"].(string)
	if center = strings.TrimRight(center, "/"); center == "" {
		center = DefaultCenterOrigin
	}
	ui, _ := data["ui_lang"].(string)
	// The account menu speaks the site language of the page (8 languages, ui8.json).
	code := "zh"
	if lang == "en" {
		code = "en"
	}
	if lang == "en" && ui != "" && ui != "zh" && SiteLanguage(ui) {
		code = ui
	}
	t := func(zh, enS string) string { return l8(code, enS, zh) }
	c := sitekit.Chrome{Lang: lang, UILang: ui, Center: center, LangURL: func(code string) string { return "/lang/" + code }, LoginURL: "/portal/login"}
	csrf, _ := data["csrf"].(string)
	logout := `<form method="post" action="/logout"><input type="hidden" name="csrf" value="` + html.EscapeString(csrf) + `"><button type="submit">` + t("退出登录", "Sign out") + `</button></form>`
	menu := func(label string, links [][2]string) string {
		var b strings.Builder
		// the chrome's own popover (sitekit .site-language-list), as on the centre
		b.WriteString(`<details class="owc-user" data-ow-nav="user"><summary>` + html.EscapeString(label) + `</summary><span class="site-language-list">`)
		for _, l := range links {
			b.WriteString(`<a href="` + l[0] + `">` + l[1] + `</a>`)
		}
		b.WriteString(logout + `</span></details>`)
		return b.String()
	}
	switch {
	case strings.HasPrefix(path, "/admin") && !strings.HasPrefix(path, "/admin/login") && path != "/admin/init-password":
		label := t("节点管理", "Node admin")
		if sess, _ := data["sess"].(map[string]any); sess != nil {
			if v, _ := sess["admin_user"].(string); strings.TrimSpace(v) != "" {
				label = strings.TrimSpace(v)
			}
		}
		c.Account = menu(label, [][2]string{{"/admin/status", t("节点管理", "Node admin")}, {"/admin/settings", t("设置", "Settings")}})
	case strings.HasPrefix(path, "/portal") && !strings.HasPrefix(path, "/portal/login") && !strings.HasPrefix(path, "/portal/register") &&
		!strings.HasPrefix(path, "/portal/forgot") && !strings.HasPrefix(path, "/portal/recovery/") && !strings.HasPrefix(path, "/portal/sso"):
		c.Account = menu(accountLabel(data, t("我的账号", "My account")), [][2]string{
			{"/portal", t("我的面板", "My panel")}, {"/portal/profile", t("个人资料", "Personal profile")},
			{"/portal/billing", t("订阅与订单", "Subscriptions and orders")}, {"/portal/desktop/devices", t("已连接设备", "Connected devices")}})
	}
	return c
}

// accountLabel is what the header shows for the signed-in buyer: the
// display name, else the e-mail, else fallback; never the internal node
// user name (mk_… for main-site seats).
func accountLabel(data map[string]any, fallback string) string {
	meta, _ := data["profile_meta"].(map[string]any)
	if meta == nil {
		return fallback
	}
	for _, k := range []string{"display_name", "email"} {
		if v, _ := meta[k].(string); strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return fallback
}
