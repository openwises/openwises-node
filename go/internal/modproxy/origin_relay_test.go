package modproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

// Public traffic relayed by a local front (cloudflared reaching the proxy
// from the docker bridge as root; a node's instance web relaying /v1 from
// 127.0.0.1 as the proxy's own account) is classified by the tunnel's
// client address, never as another local account or as a workspace.
func TestWorkspaceOnlyTunnelAndRelayAreExternal(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.ServerPublicIPs = []netip.Addr{netip.MustParseAddr("203.0.113.9")}
		c.RelayAccounts = []string{"cloudflared"}
	})
	setWorkspaceOnly(t, r, WorkspaceOnlyEnforce)
	var account string
	r.p.PeerAccount = func(netip.AddrPort, netip.AddrPort) (string, bool) { return account, account != "" }
	srv := httptest.NewServer(r.p)
	defer srv.Close()
	post := func(cf string) int {
		q, _ := http.NewRequest("POST", srv.URL+"/v1/responses", strings.NewReader(postBody))
		q.Header.Set("Authorization", "Bearer "+testKey)
		if cf != "" {
			q.Header.Set("Cf-Connecting-Ip", cf)
		}
		resp, err := http.DefaultClient.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	cases := []struct {
		account, cf, want string
	}{
		{"root", "198.51.100.7", OriginExternal},           // cloudflared -> docker bridge, as root
		{"root", "", OriginExternal},                       // root socket without tunnel header
		{selfAccount(), "198.51.100.7", OriginExternal},    // node relay from 127.0.0.1
		{selfAccount(), "203.0.113.9", OriginServerPublic}, // a workspace using the public URL
		{"cloudflared", "", OriginExternal},                // MODPROXY_RELAY_ACCOUNTS
		{"u_synthetic-user-2", "198.51.100.7", OriginExternal},
		{"u_synthetic-user-2", "", OriginOtherAccount},
		{"", "", OriginOtherAccount}, // owner unknown, no tunnel header
	}
	for _, c := range cases {
		account = c.account
		if code := post(c.cf); code != 403 {
			t.Fatalf("%+v: %d", c, code)
		}
		rows := originRows(t, r)
		found := false
		for _, o := range rows {
			if o.Origin == c.want {
				found = true
			}
		}
		if !found {
			t.Fatalf("%+v: %+v", c, rows)
		}
		r.db.Exec("DELETE FROM api_origin_counts")
	}
	// the key owner's own workspace stays a workspace, tunnel header or not
	for _, cf := range []string{"", "198.51.100.7"} {
		account = "u_synthetic-user-1"
		if code := post(cf); code != 200 {
			t.Fatalf("own workspace with cf=%q refused: %d", cf, code)
		}
	}
}

func TestDotSegmentsRefusedBeforePrefixCheck(t *testing.T) {
	r := newRig(t, nil)
	for _, p := range []string{"/v1/models/../x", "/v1/responses/../../admin", "/v1/chat/./completions",
		"/v1/models/%2e%2e/x", "/v1/models/%2E%2E/x", "/v1//responses", "/v1/models%2f..%2fx", "/x/../v1/responses",
		"/v1beta/models/../../x"} {
		q := httptest.NewRequest("POST", p, strings.NewReader(postBody))
		q.Header.Set("Authorization", "Bearer "+testKey)
		q.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.p.ServeHTTP(w, q)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "invalid request path") {
			t.Errorf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	if r.hits.Load() != 0 {
		t.Fatalf("upstream reached %d times", r.hits.Load())
	}
	if w := sendFrom(r, "198.51.100.7:5000", nil); w.Code != 200 {
		t.Fatal("clean path refused", w.Code, w.Body)
	}
}
