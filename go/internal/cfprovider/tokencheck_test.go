package cfprovider

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// routeTransport answers each Cloudflare path with a fixed status and
// body; unknown paths fail the test. It records the methods seen.
type routeTransport struct {
	t       *testing.T
	routes  map[string]route
	methods []string
}

type route struct {
	status int
	body   string
	err    bool
}

func (rt *routeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.methods = append(rt.methods, req.Method)
	path := strings.TrimPrefix(req.URL.Path, "/client/v4")
	r, ok := rt.routes[path]
	if !ok {
		rt.t.Errorf("unexpected Cloudflare call %s %s", req.Method, path)
		r = route{status: 500, body: `{}`}
	}
	if r.err {
		return nil, errors.New("dial tcp: network unreachable")
	}
	return &http.Response{StatusCode: r.status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(r.body)), Request: req}, nil
}

var (
	tcAcct = strings.Repeat("a", 32)
	tcZone = strings.Repeat("b", 32)
	tcID   = strings.Repeat("c", 32)
	tcNow  = time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
)

const (
	okList   = `{"success":true,"errors":[],"result":[]}`
	okObj    = `{"success":true,"errors":[],"result":{"id":"` + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" + `"}}`
	invalid  = `{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}],"messages":[],"result":null}`
	denied   = `{"success":false,"errors":[{"code":9109,"message":"Unauthorized to access requested resource"}],"result":null}`
	allPerms = `[{"id":"p1","effect":"allow","resources":{"com.cloudflare.api.account.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":"*"},"permission_groups":[{"id":"g1","name":"Cloudflare Tunnel Write"}]},` +
		`{"id":"p2","effect":"allow","resources":{"com.cloudflare.api.account.zone.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb":"*"},"permission_groups":[{"id":"g2","name":"DNS Write"},{"id":"g3","name":"SSL and Certificates Write"},{"id":"g4","name":"Zone Read"}]}]`
)

func verifyBody(status, expires string) string {
	exp := ""
	if expires != "" {
		exp = `,"expires_on":"` + expires + `"`
	}
	return `{"success":true,"errors":[],"result":{"id":"` + tcID + `","status":"` + status + `"` + exp + `}}`
}

func tokenBody(policies string) string {
	return `{"success":true,"errors":[],"result":{"id":"` + tcID + `","name":"centre","status":"active","policies":` + policies + `}}`
}

func checkProvider(t *testing.T, routes map[string]route) (*Provider, *routeTransport) {
	t.Helper()
	rt := &routeTransport{t: t, routes: routes}
	dir := filepath.Join(t.TempDir(), "locks")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p, err := NewProvider(testStore(t), NewAPI(strings.Repeat("T", 40), rt, true), tcAcct, tcZone, "openwises.com", dir, true)
	if err != nil {
		t.Fatal(err)
	}
	p.Now = func() time.Time { return tcNow }
	return p, rt
}

func TestCheckTokenInvalid(t *testing.T) {
	p, rt := checkProvider(t, map[string]route{
		"/user/tokens/verify":                    {401, invalid, false},
		"/accounts/" + tcAcct + "/tokens/verify": {401, invalid, false},
	})
	c := p.CheckToken()
	if c.Problem != TokenInvalid || c.AlertDetail(tcNow) != "token_invalid" {
		t.Fatalf("check = %+v detail %q", c, c.AlertDetail(tcNow))
	}
	for _, m := range rt.methods {
		if m != "GET" {
			t.Fatalf("check issued %s", m)
		}
	}
	// A 400 carrying the 1000 code (Cloudflare's answer to a malformed
	// token) is the same verdict.
	p, _ = checkProvider(t, map[string]route{
		"/user/tokens/verify":                    {400, invalid, false},
		"/accounts/" + tcAcct + "/tokens/verify": {400, invalid, false},
	})
	if c := p.CheckToken(); c.Problem != TokenInvalid {
		t.Fatalf("400/1000 check = %+v", c)
	}
}

func TestCheckTokenAllPermissionsViaPolicies(t *testing.T) {
	p, _ := checkProvider(t, map[string]route{
		"/user/tokens/verify":  {200, verifyBody("active", ""), false},
		"/user/tokens/" + tcID: {200, tokenBody(allPerms), false},
	})
	c := p.CheckToken()
	if c.Problem != TokenOK || !c.Policies || len(c.Missing) != 0 || c.AlertDetail(tcNow) != "" {
		t.Fatalf("check = %+v", c)
	}
}

// Account-owned tokens verify under the account; nested and wildcard
// resource forms count.
func TestCheckTokenAccountTokenNestedResources(t *testing.T) {
	nested := `[{"id":"p","effect":"allow","resources":{"com.cloudflare.api.account.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":{"com.cloudflare.api.account.zone.*":"*"}},"permission_groups":[{"name":"DNS Write"},{"name":"SSL and Certificates Write"},{"name":"Zone Read"}]},` +
		`{"id":"q","effect":"allow","resources":{"com.cloudflare.api.account.*":"*"},"permission_groups":[{"name":"Cloudflare Tunnel Write"}]}]`
	p, _ := checkProvider(t, map[string]route{
		"/user/tokens/verify":                     {401, invalid, false},
		"/accounts/" + tcAcct + "/tokens/verify":  {200, verifyBody("active", ""), false},
		"/accounts/" + tcAcct + "/tokens/" + tcID: {200, tokenBody(nested), false},
	})
	if c := p.CheckToken(); c.Problem != TokenOK || !c.Policies {
		t.Fatalf("check = %+v", c)
	}
}

func TestCheckTokenMissingPermissionFromPolicies(t *testing.T) {
	// SSL missing; DNS granted on another zone only; a deny on tunnel.
	pol := `[{"id":"p","effect":"allow","resources":{"com.cloudflare.api.account.zone.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb":"*"},"permission_groups":[{"name":"Zone Read"}]},` +
		`{"id":"q","effect":"allow","resources":{"com.cloudflare.api.account.zone.dddddddddddddddddddddddddddddddd":"*"},"permission_groups":[{"name":"DNS Write"}]},` +
		`{"id":"r","effect":"allow","resources":{"com.cloudflare.api.account.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":"*"},"permission_groups":[{"name":"Cloudflare Tunnel Write"}]},` +
		`{"id":"s","effect":"deny","resources":{"com.cloudflare.api.account.*":"*"},"permission_groups":[{"name":"Cloudflare Tunnel Write"}]}]`
	p, _ := checkProvider(t, map[string]route{
		"/user/tokens/verify":  {200, verifyBody("active", "2027-06-01T00:00:00Z"), false},
		"/user/tokens/" + tcID: {200, tokenBody(pol), false},
	})
	c := p.CheckToken()
	want := "permission_missing:tunnel_edit,dns_edit,ssl_edit;expires=2027-06-01"
	if c.Problem != TokenPermissionMissing || c.AlertDetail(tcNow) != want {
		t.Fatalf("check = %+v detail %q want %q", c, c.AlertDetail(tcNow), want)
	}
}

// A token that may not read itself is proved by read-only probes on
// the configured account and zone.
func TestCheckTokenMissingPermissionFromProbes(t *testing.T) {
	p, rt := checkProvider(t, map[string]route{
		"/user/tokens/verify":                         {200, verifyBody("active", ""), false},
		"/user/tokens/" + tcID:                        {403, denied, false},
		"/accounts/" + tcAcct + "/cfd_tunnel":         {200, okList, false},
		"/zones/" + tcZone + "/dns_records":           {200, okList, false},
		"/zones/" + tcZone + "/ssl/certificate_packs": {403, denied, false},
		"/zones/" + tcZone:                            {200, okObj, false},
	})
	c := p.CheckToken()
	if c.Problem != TokenPermissionMissing || c.Policies || c.AlertDetail(tcNow) != "permission_missing:ssl_edit" {
		t.Fatalf("check = %+v detail %q", c, c.AlertDetail(tcNow))
	}
	for _, m := range rt.methods {
		if m != "GET" {
			t.Fatalf("check issued %s", m)
		}
	}
}

func TestCheckTokenExpiry(t *testing.T) {
	soon := tcNow.Add(5 * 24 * time.Hour).Format(time.RFC3339)
	p, _ := checkProvider(t, map[string]route{
		"/user/tokens/verify":  {200, verifyBody("active", soon), false},
		"/user/tokens/" + tcID: {200, tokenBody(allPerms), false},
	})
	c := p.CheckToken()
	if c.Problem != TokenOK || !c.ExpiringSoon(tcNow) || c.AlertDetail(tcNow) != "token_expiring;expires=2026-11-16" {
		t.Fatalf("expiring check = %+v detail %q", c, c.AlertDetail(tcNow))
	}
	far := tcNow.Add(15 * 24 * time.Hour).Format(time.RFC3339)
	p, _ = checkProvider(t, map[string]route{
		"/user/tokens/verify":  {200, verifyBody("active", far), false},
		"/user/tokens/" + tcID: {200, tokenBody(allPerms), false},
	})
	if c := p.CheckToken(); c.AlertDetail(tcNow) != "" {
		t.Fatalf("15 days left must not warn: %+v", c)
	}
	// Cloudflare reports status expired, or expires_on already passed.
	for _, body := range []string{verifyBody("expired", "2026-11-03T00:00:00Z"), verifyBody("active", "2026-11-03T00:00:00Z")} {
		p, _ = checkProvider(t, map[string]route{"/user/tokens/verify": {200, body, false}})
		if c := p.CheckToken(); c.Problem != TokenExpired || c.AlertDetail(tcNow) != "token_expired;expires=2026-11-03" {
			t.Fatalf("expired check = %+v detail %q", c, c.AlertDetail(tcNow))
		}
	}
	p, _ = checkProvider(t, map[string]route{"/user/tokens/verify": {200, verifyBody("disabled", ""), false}})
	if c := p.CheckToken(); c.Problem != TokenInactive {
		t.Fatalf("disabled check = %+v", c)
	}
}

// No verdict (network, 5xx, rate limit) is never reported as a token
// problem.
func TestCheckTokenUnavailable(t *testing.T) {
	for _, r := range []route{{0, "", true}, {500, `{}`, false}, {429, `{"success":false,"errors":[{"code":10000}]}`, false}} {
		p, _ := checkProvider(t, map[string]route{"/user/tokens/verify": r})
		c := p.CheckToken()
		if c.Problem != TokenCheckUnavailable || c.AlertDetail(tcNow) != "" {
			t.Fatalf("route %+v: check = %+v", r, c)
		}
	}
}

func TestDescribeAlert(t *testing.T) {
	en, zh := DescribeAlert("permission_missing:dns_edit,ssl_edit;expires=2026-12-01")
	for _, want := range []string{"Zone · DNS · Edit", "Zone · SSL and Certificates · Edit", "2026-12-01"} {
		if !strings.Contains(en, want) || !strings.Contains(zh, want) {
			t.Fatalf("text misses %q:\n%s\n%s", want, en, zh)
		}
	}
	en, _ = DescribeAlert("token_scope_mismatch")
	if !strings.HasPrefix(en, "Cloudflare token scope check failed") {
		t.Fatalf("startup text changed: %s", en)
	}
	en, _ = DescribeAlert("token_expiring;expires=2026-11-20")
	if !strings.Contains(en, "expires on 2026-11-20") {
		t.Fatalf("expiring text: %s", en)
	}
}
