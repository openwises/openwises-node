package cfprovider

// Q19/CW06 (issue #25): periodic Cloudflare credential health check.
//
// 2026-11-03..11-11 the live centre ran on a token Cloudflare answered
// with "Invalid API Token"; the only check (VerifyScope) ran at process
// start, so no alert was raised and scheduler cleanups failed for eight
// days. CheckToken is the runtime check the worker repeats: it proves
// the token is valid and active (tokens/verify), reads its expiry, and
// proves the four permissions the provider needs on the configured
// account and zone:
//
//	tunnel_edit  Account · Cloudflare Tunnel · Edit
//	dns_edit     Zone · DNS · Edit
//	ssl_edit     Zone · SSL and Certificates · Edit
//	zone_read    Zone · Zone · Read
//
// Permissions are read from the token's own policies when the token
// may read itself (GET .../tokens/{id}); otherwise each one is probed
// with a read-only GET against the configured account/zone, which
// proves at least read access (Cloudflare has no side-effect-free way
// to prove Edit). The check only ever issues GET requests.
//
// Result codes are fixed strings; nothing from a response body, the
// credential or a URL is ever returned.

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Token check problems (TokenCheck.Problem).
const (
	TokenOK                = ""
	TokenInvalid           = "token_invalid"      // Cloudflare rejects the token
	TokenExpired           = "token_expired"      // status expired or expires_on passed
	TokenInactive          = "token_inactive"     // disabled / not yet valid
	TokenPermissionMissing = "permission_missing" // one or more required permissions absent
	TokenCheckUnavailable  = "check_unavailable"  // network / 5xx / 429: no verdict
	// TokenCheckFailing is an alert detail (never a CheckToken
	// result): CheckFailingAfter consecutive passes without a verdict.
	TokenCheckFailing = "check_failing"
)

// CheckFailingAfter is how many consecutive no-verdict passes open the
// check_failing alert (hourly passes: 3 h).
const CheckFailingAfter = 3

// codeAuthThrottled is Cloudflare's "Too many authentication failures"
// (10502). It only follows repeated refusals of the credential in use,
// so it is a refusal, not an outage (2026-11-24..27 the check read it
// as no verdict and never alerted).
const codeAuthThrottled = 10502

// Required permission codes (TokenCheck.Missing).
const (
	PermTunnelEdit = "tunnel_edit"
	PermDNSEdit    = "dns_edit"
	PermSSLEdit    = "ssl_edit"
	PermZoneRead   = "zone_read"
)

// RequiredPermissions is the fixed order the codes are reported in.
var RequiredPermissions = []string{PermTunnelEdit, PermDNSEdit, PermSSLEdit, PermZoneRead}

// requiredGroups maps each permission code to the Cloudflare
// permission group names that satisfy it (API names use "Write" for
// the dashboard's "Edit") and whether it is account- or zone-scoped.
var requiredGroups = map[string]struct {
	names []string
	zone  bool
}{
	PermTunnelEdit: {[]string{"Cloudflare Tunnel Write", "Cloudflare Tunnel Edit", "Argo Tunnel Write"}, false},
	PermDNSEdit:    {[]string{"DNS Write", "DNS Edit"}, true},
	PermSSLEdit:    {[]string{"SSL and Certificates Write", "SSL and Certificates Edit"}, true},
	PermZoneRead:   {[]string{"Zone Read", "Zone Write", "Zone Edit"}, true},
}

// ExpiryWarning is how long before expires_on the check starts warning.
const ExpiryWarning = 14 * 24 * time.Hour

// TokenCheck is one check outcome.
type TokenCheck struct {
	Problem string
	// Missing lists the absent permission codes (RequiredPermissions
	// order) when Problem is TokenPermissionMissing.
	Missing []string
	// ExpiresAt is the token's expires_on (unix seconds), 0 when the
	// token has no expiry or it is unknown.
	ExpiresAt int64
	// Policies is true when permissions were read from the token's
	// policies, false when they were proved by read-only probes.
	Policies bool
}

// ExpiringSoon reports whether a valid token expires within
// ExpiryWarning of now.
func (c TokenCheck) ExpiringSoon(now time.Time) bool {
	return c.ExpiresAt > 0 && time.Unix(c.ExpiresAt, 0).Sub(now) <= ExpiryWarning
}

var (
	checkPathRe = regexp.MustCompile(`^/(?:user/tokens/(?:verify|[a-f0-9]{32})|accounts/[a-f0-9]{32}/(?:tokens/(?:verify|[a-f0-9]{32})|cfd_tunnel)|zones/[a-f0-9]{32}(?:/dns_records|/ssl/certificate_packs)?)$`)
	tokenIDRe   = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

// probe outcome classes.
const (
	probeOK = iota
	probeDenied
	probeUnavailable
)

// probe performs one bounded GET for the health check and classifies
// it: probeOK (200 + success), probeDenied (Cloudflare refused the
// credential or its permissions: 400 with an authentication error
// code, 401, 403, or any 4xx carrying 10502 "Too many authentication
// failures"), or probeUnavailable (anything else).
func (a *API) probe(path string, params map[string]string) (any, int) {
	if !a.Enabled || !apiTokenRe.MatchString(a.cred) || !checkPathRe.MatchString(path) {
		return nil, probeUnavailable
	}
	deadline := a.now().Add(3 * time.Second)
	u := apiBase + path
	if len(params) > 0 {
		q := url.Values{}
		for k, v := range params {
			q.Set(k, v)
		}
		u += "?" + q.Encode()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, probeUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+a.cred)
	rt := a.Transport
	if rt == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		rt = tr
	}
	client := &http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, probeUnavailable
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 131072+1))
	if err != nil || len(data) > 131072 || a.now().After(deadline) {
		return nil, probeUnavailable
	}
	var obj map[string]any
	if parsed, err := parseStrictJSON(data); err == nil {
		obj, _ = parsed.(map[string]any)
	}
	switch {
	case resp.StatusCode == 200 && obj != nil && obj["success"] == true && !truthy(obj["errors"]):
		return obj["result"], probeOK
	case resp.StatusCode >= 400 && resp.StatusCode < 500 && hasErrorCode(obj, codeAuthThrottled):
		return nil, probeDenied
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return nil, probeDenied
	case resp.StatusCode == 400 && authErrorCode(obj):
		return nil, probeDenied
	}
	return nil, probeUnavailable
}

// authErrorCode reports whether a 400 body carries a Cloudflare
// authentication error (1000 invalid token, 6003/6111 malformed
// authorization header, 9106/9109 unauthorized, 10000/10001
// authentication error, 10502 too many authentication failures).
func authErrorCode(obj map[string]any) bool {
	errs, _ := obj["errors"].([]any)
	for _, e := range errs {
		m, _ := e.(map[string]any)
		switch m["code"] {
		case int64(1000), int64(6003), int64(6111), int64(9106), int64(9109), int64(10000), int64(10001), int64(codeAuthThrottled):
			return true
		}
	}
	return false
}

// hasErrorCode reports whether a Cloudflare error array carries code.
func hasErrorCode(obj map[string]any, code int64) bool {
	errs, _ := obj["errors"].([]any)
	for _, e := range errs {
		if m, _ := e.(map[string]any); m["code"] == code {
			return true
		}
	}
	return false
}

// CheckToken runs the runtime credential health check (see the file
// comment). It never returns an error: an indeterminate outcome is
// TokenCheckUnavailable.
func (p *Provider) CheckToken() TokenCheck {
	if !p.Enabled || p.API == nil {
		return TokenCheck{Problem: TokenCheckUnavailable}
	}
	// 1. Validity: user tokens verify at /user/tokens/verify, account
	// tokens at /accounts/{id}/tokens/verify; try both.
	base := "/user/tokens/"
	res, outcome := p.API.probe(base+"verify", nil)
	if outcome == probeDenied {
		base = "/accounts/" + p.Account + "/tokens/"
		res, outcome = p.API.probe(base+"verify", nil)
	}
	switch outcome {
	case probeDenied:
		return TokenCheck{Problem: TokenInvalid}
	case probeUnavailable:
		return TokenCheck{Problem: TokenCheckUnavailable}
	}
	info, _ := res.(map[string]any)
	out := TokenCheck{}
	if s, _ := info["expires_on"].(string); s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			out.ExpiresAt = t.Unix()
		}
	}
	status, _ := info["status"].(string)
	switch {
	case status == "expired" || (out.ExpiresAt > 0 && !time.Unix(out.ExpiresAt, 0).After(p.now())):
		out.Problem = TokenExpired
		return out
	case status != "active":
		out.Problem = TokenInactive
		return out
	}
	// 2. Permissions: the token's own policies when readable.
	id, _ := info["id"].(string)
	if tokenIDRe.MatchString(id) {
		if res, outcome := p.API.probe(base+id, nil); outcome == probeOK {
			if tok, ok := res.(map[string]any); ok {
				if policies, ok := tok["policies"].([]any); ok {
					out.Policies = true
					out.Missing = p.missingFromPolicies(policies)
				}
			}
		} else if outcome == probeUnavailable {
			return TokenCheck{Problem: TokenCheckUnavailable, ExpiresAt: out.ExpiresAt}
		}
	}
	// 3. Otherwise read-only probes against the configured scope.
	if !out.Policies {
		probes := []struct {
			perm, path string
			params     map[string]string
		}{
			{PermTunnelEdit, "/accounts/" + p.Account + "/cfd_tunnel", map[string]string{"per_page": "1"}},
			{PermDNSEdit, "/zones/" + p.ZoneID + "/dns_records", map[string]string{"per_page": "1"}},
			{PermSSLEdit, "/zones/" + p.ZoneID + "/ssl/certificate_packs", map[string]string{"per_page": "1"}},
			{PermZoneRead, "/zones/" + p.ZoneID, nil},
		}
		for _, pr := range probes {
			_, outcome := p.API.probe(pr.path, pr.params)
			switch outcome {
			case probeDenied:
				out.Missing = append(out.Missing, pr.perm)
			case probeUnavailable:
				return TokenCheck{Problem: TokenCheckUnavailable, ExpiresAt: out.ExpiresAt}
			}
		}
	}
	if len(out.Missing) > 0 {
		out.Problem = TokenPermissionMissing
	}
	return out
}

// missingFromPolicies evaluates the token's policies: a permission is
// granted by an allow policy naming one of its groups over a resource
// set covering the configured account (tunnel) or zone (zone perms),
// and revoked by a deny policy that would grant it.
func (p *Provider) missingFromPolicies(policies []any) []string {
	allowed := map[string]bool{}
	denied := map[string]bool{}
	for _, raw := range policies {
		pol, _ := raw.(map[string]any)
		effect, _ := pol["effect"].(string)
		groups, _ := pol["permission_groups"].([]any)
		keys := map[string]bool{}
		flattenResourceKeys(pol["resources"], keys)
		for perm, req := range requiredGroups {
			if !p.coversScope(keys, req.zone) || !namesGroup(groups, req.names) {
				continue
			}
			if effect == "deny" {
				denied[perm] = true
			} else if effect == "allow" {
				allowed[perm] = true
			}
		}
	}
	var missing []string
	for _, perm := range RequiredPermissions {
		if !allowed[perm] || denied[perm] {
			missing = append(missing, perm)
		}
	}
	return missing
}

func flattenResourceKeys(v any, into map[string]bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	for k, inner := range m {
		into[k] = true
		flattenResourceKeys(inner, into)
	}
}

func (p *Provider) coversScope(keys map[string]bool, zone bool) bool {
	const acct, zn = "com.cloudflare.api.account.", "com.cloudflare.api.account.zone."
	if zone {
		return keys[zn+p.ZoneID] || keys[zn+"*"]
	}
	return keys[acct+p.Account] || keys[acct+"*"]
}

func namesGroup(groups []any, names []string) bool {
	for _, g := range groups {
		m, _ := g.(map[string]any)
		name, _ := m["name"].(string)
		for _, want := range names {
			if strings.EqualFold(strings.TrimSpace(name), want) {
				return true
			}
		}
	}
	return false
}

// AlertDetail renders the fixed-format runtime alert detail for a
// check outcome at now, or "" when nothing needs attention:
//
//	<problem>[:<perm>,<perm>...][;expires=YYYY-MM-DD]
//	token_expiring;expires=YYYY-MM-DD   (valid token, ≤ 14 days left)
//
// TokenCheckUnavailable also renders "" (no verdict: callers keep
// the current alert state).
func (c TokenCheck) AlertDetail(now time.Time) string {
	expires := ""
	if c.ExpiresAt > 0 {
		expires = ";expires=" + time.Unix(c.ExpiresAt, 0).UTC().Format("2006-01-02")
	}
	switch c.Problem {
	case TokenCheckUnavailable:
		return ""
	case TokenOK:
		if c.ExpiringSoon(now) {
			return "token_expiring" + expires
		}
		return ""
	case TokenPermissionMissing:
		missing := append([]string(nil), c.Missing...)
		sort.SliceStable(missing, func(i, j int) bool { return permIndex(missing[i]) < permIndex(missing[j]) })
		return c.Problem + ":" + strings.Join(missing, ",") + expires
	}
	return c.Problem + expires
}

func permIndex(p string) int {
	for i, q := range RequiredPermissions {
		if q == p {
			return i
		}
	}
	return len(RequiredPermissions)
}
