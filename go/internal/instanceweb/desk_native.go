package instanceweb

import (
	"errors"
	"net/http"
	"strings"

	"openwises/platform/internal/nodeidentity"
)

// Native pairing router (the Python identity package desktop_http.router): metadata,
// token, status and revoke. JSON bodies, status codes, the DPoP-Nonce and
// WWW-Authenticate headers are wire-identical with Python.

var deskNativePaths = map[string]string{"token": "/desktop/v1/token", "status": "/desktop/v1/status",
	"revoke": "/desktop/v1/revoke"}

// GET /desktop/v1/metadata
func (a *App) deskMetadata(_ http.ResponseWriter, _ *http.Request, _ map[string]string) (*response, error) {
	ctx, err := a.deskAvailable()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		m := NewOMap()
		m.Set("enabled", false)
		return deskReply(200, m), nil
	}
	resources := a.deskResourcesEnabled()
	endpoints := NewOMap()
	for _, k := range []string{"token", "status", "revoke"} {
		endpoints.Set(k, deskNativePaths[k])
	}
	if resources {
		for _, k := range []string{"models", "chat", "usage"} {
			endpoints.Set(k, deskResourcePaths[k])
		}
	}
	endpoints.Set("authorize", "/portal/desktop/authorize")
	caps := NewOMap()
	caps.Set("pairing", true)
	caps.Set("ai_transport", resources)
	caps.Set("workspace_transport", false)
	if resources {
		caps.Set("usage", true)
	}
	m := NewOMap()
	m.Set("enabled", true)
	m.Set("site", ctx.store.Origin)
	m.Set("site_id", ctx.store.SiteID)
	m.Set("client_id", identity.RenamedClientID)
	m.Set("redirect_uri", identity.RenamedCallback)
	// Accepted client pairs (the pre-rename pair for one more release; the
	// desktop app accepts its own pair at the top level or here).
	m.Set("clients", []any{deskClient(identity.RenamedClientID, identity.RenamedCallback), deskClient(deskClientID, deskCallback)})
	m.Set("endpoints", endpoints)
	m.Set("scopes", deskStrings(identity.DesktopProfile.Scopes))
	m.Set("default_scopes", deskStrings(identity.DefaultScopes))
	m.Set("code_challenge_methods_supported", []any{"S256"})
	m.Set("dpop_signing_alg_values_supported", []any{"ES256"})
	m.Set("nonce_required", true)
	m.Set("server_time_ms", a.nowUnix()*1000)
	m.Set("capabilities", caps)
	return deskReply(200, m), nil
}

func deskClient(id, callback string) *OMap {
	c := NewOMap()
	c.Set("client_id", id)
	c.Set("redirect_uri", callback)
	return c
}

func deskStrings(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// deskAccessToken parses the single "DPoP <token>" Authorization header.
func deskAccessToken(r *http.Request) (string, error) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", deskPairingErr("invalid_token", 401)
	}
	kind, access, sep := strings.Cut(values[0], " ")
	if strings.ToLower(kind) != "dpop" || !sep || access == "" || len(access) > 256 {
		return "", deskPairingErr("invalid_token", 401)
	}
	return access, nil
}

func (a *App) deskNative(r *http.Request, op string) (*response, error) {
	ctx, err := a.deskAvailable()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		return deskReply(404, deskErrBody("not_found")), nil
	}
	resource := op != "token"
	resp, err := a.deskNativeInner(r, ctx, op, resource)
	var pr *identity.ProofError
	var pe *identity.PairingError
	switch {
	case errors.As(err, &pr):
		status := 400
		var extra []string
		if pr.Code == "use_dpop_nonce" {
			nonce, err := ctx.nonces.Issue(pr.Thumbprint, a.nowUnix())
			if err != nil {
				return nil, err
			}
			extra = append(extra, "DPoP-Nonce", nonce)
		}
		if resource {
			status = 401
			extra = append(extra, "WWW-Authenticate", `DPoP error="`+pr.Code+`"`)
		}
		return deskReply(status, deskErrBody(pr.Code), extra...), nil
	case errors.As(err, &pe):
		var extra []string
		if resource && pe.Status == 401 {
			extra = []string{"WWW-Authenticate", `DPoP error="invalid_token"`}
		}
		return deskReply(pe.Status, deskErrBody(pe.Code), extra...), nil
	}
	return resp, err
}

func (a *App) deskNativeInner(r *http.Request, ctx *deskCtx, op string, resource bool) (*response, error) {
	store := ctx.store
	kind := "token"
	if resource {
		kind = "resource"
	}
	if err := store.Limit(kind, clientIP(r)); err != nil {
		return nil, err
	}
	if r.URL.RawQuery != "" {
		return nil, deskPairingErr("invalid_request", 400)
	}
	dpop := r.Header.Values("Dpop")
	if len(dpop) != 1 {
		return nil, identity.NewProofError()
	}
	var access *string
	if resource {
		tok, err := deskAccessToken(r)
		if err != nil {
			return nil, err
		}
		access = &tok
	}
	proof, err := identity.Verify(dpop[0], r.Method, store.Origin+deskNativePaths[op], a.nowUnix(), ctx.nonces, access)
	if err != nil {
		return nil, err
	}
	switch op {
	case "token":
		fields, err := deskBodyForm(r)
		if err != nil {
			return nil, err
		}
		var res *identity.TokenResult
		switch fields.Value("grant_type") {
		case "authorization_code":
			if !deskExactFields(fields, "grant_type", "code", "code_verifier", "client_id", "redirect_uri") {
				return nil, deskPairingErr("invalid_request", 400)
			}
			res, err = store.Exchange(fields.Str("code"), fields.Str("code_verifier"), fields.Str("client_id"),
				fields.Str("redirect_uri"), proof)
		case "refresh_token":
			if !deskExactFields(fields, "grant_type", "refresh_token", "client_id") {
				return nil, deskPairingErr("invalid_request", 400)
			}
			res, err = store.Refresh(fields.Str("refresh_token"), fields.Str("client_id"), proof)
		default:
			return nil, deskPairingErr("unsupported_grant_type", 400)
		}
		if err != nil {
			return nil, err
		}
		return deskReply(200, deskTokenMap(res)), nil
	case "status":
		res, err := store.Status(*access, proof)
		if err != nil {
			return nil, err
		}
		return deskReply(200, deskStatusMap(res)), nil
	}
	body, _, err := deskReadBody(r, 0)
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		return nil, deskPairingErr("invalid_request", 400)
	}
	if err := store.Revoke(*access, proof); err != nil {
		return nil, err
	}
	m := NewOMap()
	m.Set("revoked", true)
	return deskReply(200, m), nil
}

// deskBodyForm mirrors desktop_http.body_form: exact form media type,
// 8 KiB cap (413), ASCII body, strict parse_qsl (max 8 fields, strict
// UTF-8 percent decoding), no repeated field.
func deskBodyForm(r *http.Request) (*OMap, error) {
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
	if !isASCIIString(string(body)) {
		return nil, deskPairingErr("invalid_request", 400)
	}
	pairs, err := deskParseQSL(string(body), true, 8, true)
	if err != nil {
		return nil, deskPairingErr("invalid_request", 400)
	}
	fields := NewOMap()
	for _, p := range pairs {
		fields.Set(p[0], p[1])
	}
	if fields.Len() != len(pairs) {
		return nil, deskPairingErr("invalid_request", 400)
	}
	return fields, nil
}

func deskExactFields(m *OMap, names ...string) bool {
	if m.Len() != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := m.Get(n); !ok {
			return false
		}
	}
	return true
}

func deskTokenMap(t *identity.TokenResult) *OMap {
	m := NewOMap()
	m.Set("site", t.Site)
	m.Set("site_id", t.SiteID)
	m.Set("subject", t.Subject)
	m.Set("token_type", t.TokenType)
	m.Set("access_token", t.AccessToken)
	m.Set("refresh_token", t.RefreshToken)
	m.Set("expires_at", t.ExpiresAt)
	m.Set("scope", deskStrings(t.Scope))
	return m
}

func deskStatusMap(s *identity.StatusResult) *OMap {
	account := NewOMap()
	account.Set("status", s.Account.Status)
	if s.Account.ExpiresAt != nil {
		account.Set("expires_at", *s.Account.ExpiresAt)
	} else {
		account.Set("expires_at", nil)
	}
	plan := NewOMap()
	plan.Set("name", s.Plan.Name)
	plan.Set("expired", s.Plan.Expired)
	ent := NewOMap()
	ent.Set("ai_chat", s.Entitlements.AIChat)
	ent.Set("remote_workspace", s.Entitlements.RemoteWorkspace)
	m := NewOMap()
	m.Set("site", s.Site)
	m.Set("site_id", s.SiteID)
	m.Set("subject", s.Subject)
	m.Set("account", account)
	m.Set("plan", plan)
	m.Set("balance", nil)
	m.Set("entitlements", ent)
	return m
}
