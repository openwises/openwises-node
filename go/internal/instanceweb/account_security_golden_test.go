package instanceweb

import (
	"regexp"
	"strings"
	"testing"
)

// One account for the whole platform (owner 2026-11-12): every
// verification happens on openwises.com. The Python goldens still show the
// node's own password reset, recovery email and passkey pieces; these
// rewrites remove exactly those pieces, and goldenSuperseded drops the
// scenarios of the removed pages. account_security_test.go covers the new
// behaviour.

type goldenRegexPair struct {
	re   *regexp.Regexp
	repl string
}

// goldenRegexDivergences are applied to the Python bodies like
// goldenDivergences, for pieces that carry per-scenario values (CSRF
// tokens, user ids). Each must match at least once per file.
var goldenRegexDivergences = map[string][]goldenRegexPair{}

// goldenSuperseded lists scenarios (a trailing * matches a name prefix)
// whose page or action no longer exists on the node.
var goldenSuperseded = map[string][]string{
	// checkout_*: the node no longer sells (seats on openwises.com only, 2026-11-13).
	"golden_acct.json": {"forgot_*", "passkeys_*", "pk_*", "checkout_*",
		"profile_alice_zh", "profile_alice_en_flash", "profile_alice_verified", "profile_avatar_shown", "profile_bob_unready",
		"profile_erin_no_profile", "profile_password_*"},
	// alice has an open reset link in the fixture: its share card is gone.
	"golden_usr.json": {"reset_*", "user_alice_reset_link", "user_alice_zh", "user_alice_en_usage_fail"},
}

func init() {
	dropdown := "\n        <a href=\"/portal/passkeys\">Passkey</a>"
	for _, f := range []string{"golden.json", "golden_acct.json", "golden_desk.json", "golden_misc.json"} {
		goldenDivergences[f] = append(goldenDivergences[f], [2]string{dropdown, ""})
	}
	passkeyLogin := goldenRegexPair{regexp.MustCompile(`<form id="passkey-login" onsubmit="[^"]*"><input type="hidden" name="csrf" value="[^"]*"><button class="btn btn-secondary" value="platform" style="width:100%;margin-top:10px">[^<]*</button></form><p id="passkey-message" role="status"></p><script src="/static/passkeys.js"></script>`), ""}
	goldenRegexDivergences["golden.json"] = append(goldenRegexDivergences["golden.json"], passkeyLogin)
	goldenRegexDivergences["golden_usr.json"] = append(goldenRegexDivergences["golden_usr.json"],
		goldenRegexPair{regexp.MustCompile(`<form class="inline" method="post" action="/admin/users/\d+/reset_link">\n<input type="hidden" name="csrf" value="[^"]*">\n<button [^\n]*</button>\n</form>\n`), ""})
	goldenRegexDivergences["golden_adm.json"] = append(goldenRegexDivergences["golden_adm.json"],
		goldenRegexPair{regexp.MustCompile(`<p><label><input type="checkbox" name="passkey_enabled" value="1" (checked)?> [^<]*</label></p>\n<p class="muted">[^<]*</p>\n`), ""})
	goldenDivergences["golden_adm.json"] = append(goldenDivergences["golden_adm.json"],
		[2]string{"<div class=\"card\" style=\"max-width:520px\"><a href=\"/admin/recovery/settings\">设置管理员恢复邮箱与发送额度</a></div>\n", ""},
		[2]string{"<div class=\"card\" style=\"max-width:520px\"><a href=\"/admin/recovery/settings\">Administrator recovery email and send limits</a></div>\n", ""})
}

// dropSupersededScenarios removes the named scenarios; every entry must
// match so a stale one fails loudly.
func dropSupersededScenarios(t *testing.T, g *golden, names []string) {
	t.Helper()
	hit := map[string]bool{}
	match := func(name string) bool {
		for _, n := range names {
			if n == name || (strings.HasSuffix(n, "*") && strings.HasPrefix(name, strings.TrimSuffix(n, "*"))) {
				hit[n] = true
				return true
			}
		}
		return false
	}
	kept := g.Scenarios[:0]
	for _, sc := range g.Scenarios {
		if !match(sc.Name) {
			kept = append(kept, sc)
		}
	}
	g.Scenarios = kept
	for _, n := range names {
		if !hit[n] {
			t.Fatalf("superseded scenario %q not in the golden file", n)
		}
	}
}
