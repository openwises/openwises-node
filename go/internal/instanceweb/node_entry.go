package instanceweb

// Node entry (owner 2026-11-14): the node has no public landing or login
// card any more. A visitor of / or /portal/login without a node session is
// checked once, silently, against the main site (buyer-sso mode=silent):
//
//   - signed in there with a seat on this node → signed in here, /portal;
//   - signed in without a seat, or not signed in → the node's page on the
//     main site (/network/node/<host>), which has the info, 购买 and 登录;
//   - 登录 there comes back as /portal/login?go=1: the normal sign-in.
//
// At most one silent check per browser session (cookie ow_entry_probe);
// after it the visitor goes straight to the main-site page, so nothing
// bounces back and forth. /admin, health, proof, /v1, IDE hosts, /desktop,
// /market and /invite are not touched. Without main-site settings the old
// page is shown.

import (
	"net/http"
	"net/url"
)

const (
	entryProbeCookie = "ow_entry_probe"
	entryProbeTTL    = 600
)

// nodeEntry handles / and /portal/login for a visitor without a node
// session; ok=false falls back to the page.
func (a *App) nodeEntry(r *http.Request, sess *OMap) (*response, bool, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return nil, false, nil
	}
	center, instance, secret := a.nodeSSO(r.Context())
	if center == "" || instance == "" || secret == "" {
		return nil, false, nil
	}
	sess.SetDefault("csrf", a.Token(16))
	if r.URL.Query().Get("go") == "1" {
		sess.Pop("buyer_sso_silent")
		sess.Pop("buyer_sso_retried")
		resp, err := a.buyerSSORedirect(r, sess, true, "/portal/login")
		return resp, true, err
	}
	if c, err := r.Cookie(entryProbeCookie); err == nil && c.Value != "" {
		return a.nodeDetailRedirect(r, sess, ""), true, nil
	}
	sess.Set("buyer_sso_silent", int64(1))
	sess.Pop("buyer_sso_retried")
	resp, err := a.buyerSSORedirect(r, sess, true, "/portal/login")
	if err != nil {
		return nil, true, err
	}
	resp.setCookie(entryProbeCookie, "1", cookieOpts{maxAge: intp(entryProbeTTL), path: "/", sameSite: "lax", httpOnly: true, secure: true})
	return resp, true, nil
}

// nodeDetailRedirect sends the visitor to this node's page on the main site
// (notice: "" | noseat | error).
func (a *App) nodeDetailRedirect(r *http.Request, sess *OMap, notice string) *response {
	v := url.Values{"lang": {a.lang(r)}}
	if notice != "" {
		v.Set("sso", notice)
	}
	resp := a.redirect(a.accountCenterURL(r.Context(), "/network/node/"+url.PathEscape(requestHost(r))+"?"+v.Encode()), sess, "", "")
	resp.header.Set("Cache-Control", "no-store")
	return resp
}
