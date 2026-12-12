package instanceweb

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"

	"openwises/platform/internal/nodeidentity"
)

const deskFormType = "application/x-www-form-urlencoded"

var deskAuthorizeParams = map[string]bool{"client_id": true, "redirect_uri": true, "state": true,
	"code_challenge": true, "code_challenge_method": true, "dpop_jkt": true, "scope": true}

func deskSHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// deskMediaType mirrors headers.get("content-type","").split(";")[0].strip().
func deskMediaType(r *http.Request) string {
	return strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0])
}

// deskReadBody reads at most limit bytes; tooLarge reports a longer body.
func deskReadBody(r *http.Request, limit int) (body []byte, tooLarge bool, err error) {
	if r.Body == nil {
		return nil, false, nil
	}
	body, err = io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil {
		return nil, false, err
	}
	return body, len(body) > limit, nil
}

// deskPairingResponse renders a PairingError as the consent routes do.
func deskPairingResponse(err error) (*response, bool) {
	var pe *identity.PairingError
	if errors.As(err, &pe) {
		return deskSecure(jsonResponse(pe.Status, deskErrBody(pe.Code))), true
	}
	return nil, false
}

// GET /portal/desktop/authorize
func (a *App) deskAuthorizeGet(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	ctx, err := a.deskAvailable()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		return deskSecure(jsonResponse(404, deskErrBody("not_found"))), nil
	}
	resp, err := a.deskAuthorizeGetInner(r, ctx)
	if pr, ok := deskPairingResponse(err); ok {
		return pr, nil
	}
	return resp, err
}

func (a *App) deskAuthorizeGetInner(r *http.Request, ctx *deskCtx) (*response, error) {
	if err := ctx.store.Limit("authorize", clientIP(r)); err != nil {
		return nil, err
	}
	raw := r.URL.RawQuery
	pairs, _ := deskParseQSL(raw, false, -1, false)
	params := NewOMap()
	for _, p := range pairs {
		params.Set(p[0], p[1])
	}
	if len(raw) > 2048 || len(pairs) != params.Len() {
		return nil, deskPairingErr("invalid_request", 400)
	}
	for _, k := range params.Keys() {
		if !deskAuthorizeParams[k] {
			return nil, deskPairingErr("invalid_request", 400)
		}
	}
	parsed, err := identity.AuthorizationParameters(params.Map(), nil)
	if err != nil {
		return nil, err
	}
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	now := a.nowUnix()
	if u == nil {
		pending := NewOMap()
		pending.Set("params", params)
		value, err := ctx.signer.Dumps(pending, now)
		if err != nil {
			return nil, err
		}
		resp := deskSecure(redirectResponse("/portal/login", 303))
		resp.setCookie(deskPendingCookie, value, cookieOpts{maxAge: intp(180), path: "/portal", secure: true,
			httpOnly: true, sameSite: "lax"})
		return resp, nil
	}
	if st := pyStr(u["status"]); st != "active" && st != "expired" {
		return nil, deskPairingErr("account_inactive", 403)
	}
	s = s.Copy()
	s.SetDefault("csrf", a.Token(24)) // setdefault evaluates its argument: always one token
	consent := NewOMap()
	consent.Set("params", params)
	consent.Set("uid", u["id"])
	consent.Set("csrf", deskSHA256Hex(s.Str("csrf")))
	consent.Set("consent_id", a.Token(24))
	signed, err := ctx.signer.Dumps(consent, now)
	if err != nil {
		return nil, err
	}
	scopes := make([]any, len(parsed.Scopes))
	for i, sc := range parsed.Scopes {
		scopes[i] = sc
	}
	resp, err := a.render(r, "desktop_authorize", s, map[string]any{"desktop_site": ctx.store.Origin,
		"desktop_scopes": scopes, "desktop_consent": signed})
	if err != nil {
		return nil, err
	}
	a.setSession(resp, s)
	return deskSecure(resp), nil
}

// POST /portal/desktop/authorize
func (a *App) deskAuthorizePost(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	ctx, err := a.deskAvailable()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		return deskSecure(jsonResponse(404, deskErrBody("not_found"))), nil
	}
	resp, err := a.deskAuthorizePostInner(r, ctx)
	var perm errPermission
	switch {
	case errors.As(err, &perm):
		return deskSecure(jsonResponse(403, deskErrBody("csrf_failed"))), nil
	case errors.Is(err, errDeskKeyType):
		return deskSecure(jsonResponse(400, deskErrBody("invalid_request"))), nil
	}
	if pr, ok := deskPairingResponse(err); ok {
		return pr, nil
	}
	return resp, err
}

// errDeskKeyType stands for the KeyError / TypeError the Python handler
// answers with 400 invalid_request.
var errDeskKeyType = errors.New("desktop consent: missing or mistyped field")

func (a *App) deskAuthorizePostInner(r *http.Request, ctx *deskCtx) (*response, error) {
	if err := ctx.store.Limit("authorize", clientIP(r)); err != nil {
		return nil, err
	}
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, deskPairingErr("login_required", 401)
	}
	if origin, ok := r.Header["Origin"]; ok && len(origin) > 0 && origin[0] != ctx.store.Origin {
		return nil, deskPairingErr("invalid_request", 403)
	}
	if deskMediaType(r) != deskFormType {
		return nil, deskPairingErr("invalid_request", 400)
	}
	body, tooLarge, err := deskReadBody(r, 8192)
	if err != nil {
		return nil, err
	}
	if tooLarge {
		return nil, deskPairingErr("invalid_request", 413)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	form, err := a.form(r, s)
	if err != nil {
		return nil, err
	}
	for _, vs := range form {
		if len(vs) > 1 {
			return nil, deskPairingErr("invalid_request", 400)
		}
	}
	consentValue, _ := formGet(form, "consent")
	data, err := a.deskDecode(ctx, consentValue)
	if err != nil {
		return nil, err
	}
	if !pyEq(data.Value("uid"), u["id"]) {
		return nil, deskPairingErr("invalid_request", 403)
	}
	want := ""
	if v, ok := data.Get("csrf"); ok {
		str, isStr := v.(string)
		if !isStr || !isASCIIString(str) {
			return nil, errDeskKeyType // hmac.compare_digest TypeError
		}
		want = str
	}
	if subtle.ConstantTimeCompare([]byte(want), []byte(deskSHA256Hex(s.Str("csrf")))) != 1 {
		return nil, deskPairingErr("invalid_request", 403)
	}
	pv, ok := data.Get("params")
	if !ok {
		return nil, errDeskKeyType
	}
	pm, ok := pv.(*OMap)
	if !ok {
		return nil, errDeskKeyType
	}
	parsed, err := identity.AuthorizationParameters(pm.Map(), nil)
	if err != nil {
		return nil, err
	}
	action, _ := formGet(form, "action")
	var target string
	switch action {
	case "deny":
		consentID, ok := data.Get("consent_id")
		if !ok {
			return nil, errDeskKeyType
		}
		if err := ctx.store.Cancel(u["id"], consentID); err != nil {
			return nil, err
		}
		target = parsed.RedirectURI + "?" + pyURLEncode([][2]string{{"site", ctx.store.Origin}, {"state", parsed.State},
			{"error", "access_denied"}})
	case "allow":
		consentID, ok := data.Get("consent_id")
		if !ok {
			return nil, errDeskKeyType
		}
		issued, err := ctx.store.Issue(u["id"], pm.Map(), consentID)
		if err != nil {
			return nil, err
		}
		target = identity.CallbackURLFor(parsed.RedirectURI, ctx.store.Origin, parsed.State, issued.Code)
	default:
		return nil, deskPairingErr("invalid_request", 400)
	}
	return deskSecure(redirectResponse(target, 303)), nil
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
