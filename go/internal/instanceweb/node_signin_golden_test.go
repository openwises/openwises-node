package instanceweb

import (
	"regexp"
	"strings"
	"testing"
)

// owLinkCardRE is the user page's 「关联 OpenWises 账号」 card
// (node_admins.go), which the Python pages never had.
var owLinkCardRE = regexp.MustCompile(`(?s)\n<div class="card" id="ow-link">.*?<!--/ow-link-->`)

// The admin sidebar loses 「修改密码」 and the admin pages lose the
// server-terminal password recovery help (no node passwords).
func init() {
	nav := goldenRegexPair{regexp.MustCompile(`      <a class="nav-link (?:active)?" href="/admin/password">[^\n]*?</a>\n`), ""}
	// no admins page: only the node owner administers (co-admins cancelled
	// 2026-11-13, node_admins.go)
	admins := goldenRegexPair{regexp.MustCompile(`      <a class="nav-link (?:active)?" href="/admin/admins">[^\n]*?</a>\n`), ""}
	for _, f := range []string{"golden_adm.json", "golden_desk.json", "golden_gwa.json", "golden_mdp.json", "golden_misc.json", "golden_ops.json", "golden_usr.json"} {
		goldenRegexDivergences[f] = append(goldenRegexDivergences[f], nav, admins)
	}
	help := goldenRegexPair{regexp.MustCompile(`(?s)<details class="card" style="margin-bottom:16px"><summary style="cursor:pointer;font-weight:600">(?:Server-owner password recovery \(server terminal\)|服务器所有者本机恢复（服务器终端）)</summary>.*?</details>\n`), ""}
	for _, f := range []string{"golden_ops.json", "golden_usr.json"} {
		goldenRegexDivergences[f] = append(goldenRegexDivergences[f], help)
	}
}

// applyNodeSignIn adapts the Python goldens to the owner's 2026-11-12
// decision (node_signin.go, node_home.go): every sign-in is verified on
// openwises.com and the node's public pages use the main site's shell.
//
//   - Scenarios of retired or redesigned entry points are not replayed:
//     GET / (node home), GET /portal/login and GET /admin/login (one
//     main-site sign-in button), the admins page (removed with the
//     co-admins, node_admins.go), invites (accepted with the main-site
//     sign-in, node_invite.go), and everything retiredSignInRoute answers
//     (password and Google/GitHub sign-in, registration, initial and own
//     admin password). Their new behaviour is pinned by node_signin_test.go.
//   - Admin sessions that still had to change their initial password are
//     sent to /admin/login (was /admin/password).
//   - Any remaining page that rendered in the old centred auth card keeps
//     its logic: status, headers, cookies, database effects and side calls
//     are still compared with Python; only the body is not.
func applyNodeSignIn(t *testing.T, file string, g *golden) {
	t.Helper()
	kept := g.Scenarios[:0]
	for _, sc := range g.Scenarios {
		p := sc.Path
		if i := strings.IndexByte(p, '?'); i >= 0 {
			p = p[:i]
		}
		get := sc.Method == "GET" || sc.Method == "HEAD"
		if retiredSignInRoute(sc.Method, p) != "" || strings.HasPrefix(p, "/invite/") || p == "/admin/admins" || strings.HasPrefix(p, "/admin/admins/") || (get && (p == "/" || p == "/portal/login" || p == "/admin/login")) {
			continue
		}
		if sc.ResponseHeaders["location"] == "/admin/password" {
			// The own-password page is gone: a session that still had to
			// change its initial password is sent to the sign-in instead;
			// the admins page's "reset yourself" now explains the main site.
			if len(sc.SetCookies) > 0 {
				continue
			}
			sc.ResponseHeaders["location"] = "/admin/login"
		}
		if sc.Status == 200 && strings.Contains(sc.Body, `<div class="auth-wrap ow-auth-page">`) {
			sc.shellRedesigned = true
		}
		kept = append(kept, sc)
	}
	g.Scenarios = kept
}
