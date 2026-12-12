package instanceweb

import (
	"regexp"
	"strings"
)

// Page headings follow the sidebar (用户, 套餐, 上游账号, 概览).
func init() {
	heading := func(old, new string) [][2]string {
		return [][2]string{{"<title>" + old + " - 「AI智慧平台」</title>", "<title>" + new + " - 「AI智慧平台」</title>"},
			{`<span class="topbar-title">` + old + "</span>", `<span class="topbar-title">` + new + "</span>"},
			{"<h1>" + old + "</h1>", "<h1>" + new + "</h1>"}}
	}
	headingEN := func(old, new string) [][2]string {
		return [][2]string{{"<title>" + old + " - OpenWises</title>", "<title>" + new + " - OpenWises</title>"},
			{`<span class="topbar-title">` + old + "</span>", `<span class="topbar-title">` + new + "</span>"},
			{"<h1>" + old + "</h1>", "<h1>" + new + "</h1>"}}
	}
	add := func(f string, p ...[][2]string) {
		for _, x := range p {
			goldenDivergences[f] = append(goldenDivergences[f], x...)
		}
	}
	add("golden_adm.json", heading("仪表盘", "概览"), headingEN("Dashboard", "Overview"))
	add("golden_gwa.json", heading("上游配置", "上游账号"), headingEN("Upstreams", "Upstream accounts"))
	add("golden_usr.json", heading("用户管理", "用户"), heading("套餐管理", "套餐"))
}

// The node admin, simple (admin_simple.go): the admin sidebar has six
// places and the grouped pages carry tabs. The Python goldens show the old
// sidebar on every admin page, so both bodies compare with the admin
// sidebar and the tabs taken out (and the one tab style line); the new
// sidebar and tabs are pinned by admin_simple_test.go.
const adminTabsStyle = ".ow-admin-tabs{display:flex;gap:6px;flex-wrap:wrap;margin:0 0 16px;border-bottom:1px solid var(--border,#e5e7eb)}.ow-admin-tab{padding:8px 14px;border-bottom:2px solid transparent;color:var(--text-2);font-weight:500;margin-bottom:-1px}.ow-admin-tab:hover{text-decoration:none;color:var(--text)}.ow-admin-tab.active{border-bottom-color:#5b8def;color:var(--text);font-weight:600}\n"

func goldenAdminChrome(s string) string {
	s = goldenNodeShell(s)
	s = strings.Replace(s, adminTabsStyle, "", 1)
	s = goldenOneHeader(s)
	s = goldenUsageTabs(s)
	var b strings.Builder
	for {
		i := strings.Index(s, `<nav class="nav">`)
		if i < 0 {
			break
		}
		j := strings.Index(s[i:], "</nav>")
		if j < 0 {
			break
		}
		seg := s[i : i+j+len("</nav>")]
		b.WriteString(s[:i])
		if strings.Contains(seg, `href="/admin`) {
			b.WriteString(`<nav class="nav">[admin sidebar]</nav>`)
		} else {
			b.WriteString(seg)
		}
		s = s[i+j+len("</nav>"):]
	}
	b.WriteString(s)
	out := b.String()
	for {
		i := strings.Index(out, `<div class="ow-admin-tabs" role="tablist">`)
		if i < 0 {
			break
		}
		j := strings.Index(out[i:], "</div>")
		if j < 0 {
			break
		}
		out = out[:i] + out[i+j+len("</div>"):]
	}
	return out
}

// goldenOneHeader: signed-in portal/admin pages keep only the site header
// (owner 2026-11-14: no second top bar, no second theme toggle). The
// Python goldens carry the old .topbar; both bodies compare without the
// old top bar, the in-page heading row and its style lines. The new
// layout is pinned by one_header_test.go.
func goldenOneHeader(s string) string {
	if i := strings.Index(s, ".ow-page-head{"); i >= 0 {
		const end = ".owc-user>summary{cursor:pointer;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n"
		if j := strings.Index(s[i:], end); j >= 0 {
			s = s[:i] + s[i+j+len(end):]
		}
	}
	for {
		i := strings.Index(s, `<div class="topbar">`)
		if i < 0 {
			break
		}
		j := strings.Index(s[i:], `<div class="content">`)
		if j < 0 {
			break
		}
		s = s[:i] + s[i+j:]
	}
	for {
		i := strings.Index(s, `<div class="ow-page-head">`)
		if i < 0 {
			break
		}
		j := strings.Index(s[i:], "</h1></div>\n")
		if j < 0 {
			break
		}
		k := i
		for k > 0 && s[k-1] == ' ' {
			k--
		}
		s = s[:k] + s[i+j+len("</h1></div>\n"):]
	}
	return s
}

// goldenUsageTabs: the portal's four method cards became one text tab row
// (owner 2026-11-14); both bodies compare without that block, the row is
// pinned by usage_tabs_test.go.
func goldenUsageTabs(s string) string {
	if i := strings.Index(s, "\n<div class=\"card\" id=\"claude-cli-setup\">"); i >= 0 {
		if j := strings.Index(s[i:], "</p></div>"); j >= 0 {
			s = s[:i] + s[i+j+len("</p></div>"):]
		}
	}
	if i := strings.Index(s, `<p class="claude-mode-note"`); i >= 0 {
		if j := strings.Index(s[i:], "</p>"); j >= 0 {
			s = s[:i] + s[i+j+len("</p>"):]
		}
	}
	if i := strings.Index(s, `<p class="api-region-notice"`); i >= 0 {
		if j := strings.Index(s[i:], "</p>"); j >= 0 {
			s = s[:i] + s[i+j+len("</p>"):]
		}
	}
	s = strings.ReplaceAll(s, `.ow-tabrow [role="tab"]`, `.usage-tabs [role="tab"]`)
	i := strings.Index(s, `<div class="usage-intro" id="usage-choice">`)
	j := strings.Index(s, `<section class="usage-panel" role="tabpanel" id="panel-web"`)
	if i < 0 || j < i {
		return s
	}
	return s[:i] + s[j:]
}

// Node admin redesign (2026-12-11, node 1.0.38): the signed-in shell
// (sidebar with its own logo, hamburger, scrim) became one row of tabs
// under the site header, the legacy inline design block in base.tmpl lost
// its dead rules and the summary cards lost their gradient icons. The page
// bodies are unchanged, so both bodies compare with the shell, the inline
// design block and the stat icons taken out; the new shell is pinned by
// node_design_test.go and TestAdminSidebarSix.
var (
	goldenShellStyleRE = regexp.MustCompile(`(?s)<style>
/\* =+ [^
]*=+ \*/
.*?</style>`)
	goldenShellRE = regexp.MustCompile(`(?s)<div class="app[^"]*">
.*?<div class="content">`)
	goldenHamburgerRE = regexp.MustCompile(`(?s)<button class="hamburger".*?</button>`)
	goldenScrimRE     = regexp.MustCompile(`<div class="scrim" id="scrim" onclick="toggleNav\(\)"></div>
`)
	goldenToggleRE = regexp.MustCompile(`(?s)<script>
function toggleNav\(\).*?</script>
`)
	goldenStatIconRE = regexp.MustCompile(`(?s)<div class="stat-icon si-\w+"><svg.*?</svg></div>\s*`)
)

func goldenNodeShell(s string) string {
	s = goldenShellStyleRE.ReplaceAllString(s, "<style>[base design]</style>")
	s = goldenShellRE.ReplaceAllString(s, "[node shell]")
	s = goldenHamburgerRE.ReplaceAllString(s, "")
	s = goldenScrimRE.ReplaceAllString(s, "")
	s = goldenToggleRE.ReplaceAllString(s, "")
	return goldenStatIconRE.ReplaceAllString(s, "")
}
