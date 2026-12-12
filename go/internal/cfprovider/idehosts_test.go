package cfprovider

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// fakeCF is a stateful in-memory Cloudflare API (tunnels, tunnel
// configurations, DNS records) for the IDE hostname tests.
type fakeCF struct {
	t        *testing.T
	account  string
	zoneID   string
	tunnels  map[string]map[string]any
	configs  map[string]any
	dns      map[string]map[string]any
	seq      int
	loseNext string // "POST dns": create the record but answer 500
	calls    []string
}

func newFakeCF(t *testing.T, account, zoneID string) *fakeCF {
	return &fakeCF{t: t, account: account, zoneID: zoneID, tunnels: map[string]map[string]any{},
		configs: map[string]any{}, dns: map[string]map[string]any{}}
}

func (f *fakeCF) respond(req *http.Request, status int, result any) (*http.Response, error) {
	body, _ := json.Marshal(map[string]any{"success": status == 200, "errors": []any{}, "messages": []any{}, "result": result})
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}},
		Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
}

func (f *fakeCF) RoundTrip(req *http.Request) (*http.Response, error) {
	path := strings.TrimPrefix(req.URL.Path, "/client/v4")
	f.calls = append(f.calls, req.Method+" "+path)
	var payload map[string]any
	if req.Body != nil {
		raw, _ := io.ReadAll(req.Body)
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &payload); err != nil {
				f.t.Fatalf("bad body: %v", err)
			}
		}
	}
	q := req.URL.Query()
	tunnelBase := "/accounts/" + f.account + "/cfd_tunnel"
	dnsBase := "/zones/" + f.zoneID + "/dns_records"
	switch {
	case path == tunnelBase && req.Method == "GET":
		out := []any{}
		for _, tn := range f.tunnels {
			if tn["name"] == q.Get("name") {
				out = append(out, tn)
			}
		}
		return f.respond(req, 200, out)
	case path == tunnelBase && req.Method == "POST":
		f.seq++
		id := fmt.Sprintf("%08x-0000-4000-8000-%012x", f.seq, f.seq)
		f.tunnels[id] = map[string]any{"id": id, "account_tag": f.account, "name": payload["name"],
			"config_src": "cloudflare", "deleted_at": nil, "status": "healthy"}
		return f.respond(req, 200, f.tunnels[id])
	case strings.HasPrefix(path, tunnelBase+"/"):
		rest := strings.Split(strings.TrimPrefix(path, tunnelBase+"/"), "/")
		tn, ok := f.tunnels[rest[0]]
		if !ok {
			return f.respond(req, 404, nil)
		}
		switch {
		case len(rest) == 1 && req.Method == "DELETE":
			delete(f.tunnels, rest[0])
			return f.respond(req, 200, tn)
		case len(rest) == 1 && (req.Method == "GET" || req.Method == "PATCH"):
			return f.respond(req, 200, tn)
		case len(rest) == 2 && rest[1] == "connections" && req.Method == "DELETE":
			return f.respond(req, 200, []any{})
		case len(rest) == 2 && rest[1] == "configurations" && req.Method == "PUT":
			f.configs[rest[0]] = payload["config"]
			return f.respond(req, 200, map[string]any{"tunnel_id": rest[0]})
		case len(rest) == 2 && rest[1] == "token" && req.Method == "GET":
			return f.respond(req, 200, "connectortoken0123456789abcdef")
		}
	case path == dnsBase && req.Method == "GET":
		out := []any{}
		for _, id := range sortedKeys(f.dns) {
			if f.dns[id]["name"] == q.Get("name") {
				out = append(out, f.dns[id])
			}
		}
		return f.respond(req, 200, out)
	case path == dnsBase && req.Method == "POST":
		f.seq++
		id := fmt.Sprintf("%032x", f.seq)
		rec := map[string]any{"id": id}
		for k, v := range payload {
			if k != "ttl" {
				rec[k] = v
			}
		}
		f.dns[id] = rec
		if f.loseNext == "POST dns" {
			f.loseNext = ""
			return f.respond(req, 500, nil)
		}
		return f.respond(req, 200, rec)
	case strings.HasPrefix(path, dnsBase+"/") && req.Method == "DELETE":
		id := strings.TrimPrefix(path, dnsBase+"/")
		if _, ok := f.dns[id]; !ok {
			return f.respond(req, 404, nil)
		}
		delete(f.dns, id)
		return f.respond(req, 200, map[string]any{"id": id})
	}
	f.t.Fatalf("unexpected call %s %s", req.Method, path)
	return nil, nil
}

func (f *fakeCF) names() []string {
	var out []string
	for _, id := range sortedKeys(f.dns) {
		out = append(out, f.dns[id]["name"].(string))
	}
	return out
}

func (f *fakeCF) ingressHosts(tunnel string) []string {
	cfg, _ := f.configs[tunnel].(map[string]any)
	rules, _ := cfg["ingress"].([]any)
	var out []string
	for _, r := range rules {
		m := r.(map[string]any)
		h, _ := m["hostname"].(string)
		out = append(out, h+"->"+m["service"].(string))
	}
	return out
}

func TestSyncIDEHosts(t *testing.T) {
	const (
		account = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		zoneID  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		zone    = "openwises.com"
		alloc   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		host    = "nvn11111111111111111111111111111111.openwises.com"
		origin  = "http://127.0.0.1:8765"
		op      = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	)
	a := "ide-" + strings.Repeat("a", 24)
	b := "ide-" + strings.Repeat("b", 24)
	c := "ide-" + strings.Repeat("c", 24)
	d := "ide-" + strings.Repeat("d", 24)

	tmp := t.TempDir()
	lockDir := filepath.Join(tmp, "locks")
	if err := os.Mkdir(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(tmp, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cf := newFakeCF(t, account, zoneID)
	p, err := NewProvider(stubStore{db: db}, NewAPI("TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT", cf, true), account, zoneID, zone, lockDir, true)
	if err != nil {
		t.Fatal(err)
	}
	p.Rand = fixedRand()
	if err := p.Initialize(); err != nil {
		t.Fatal(err)
	}

	// Not ready yet: nothing is created.
	if err := p.SyncIDEHosts(alloc, []string{a}); CodeOf(err) != "tunnel_not_ready" {
		t.Fatalf("sync before ensure: %v", err)
	}
	if len(cf.calls) != 0 {
		t.Fatalf("calls before ensure: %v", cf.calls)
	}
	// Bad input never reaches the API.
	for _, bad := range [][]string{{"ide-xyz"}, {a, a}, {"nvn11111111111111111111111111111111"}, {a + ".openwises.com"}} {
		if err := p.SyncIDEHosts(alloc, bad); CodeOf(err) != "invalid_provider_context" {
			t.Fatalf("bad labels %v: %v", bad, err)
		}
	}
	many := make([]string, MaxIDEHosts+1)
	for i := range many {
		many[i] = fmt.Sprintf("ide-%024x", i)
	}
	if err := p.SyncIDEHosts(alloc, many); CodeOf(err) != "invalid_provider_context" {
		t.Fatalf("too many: %v", err)
	}

	out, err := p.Ensure(alloc, host, "device-1", origin, op)
	if err != nil || out["connected"] != true {
		t.Fatalf("ensure: %v %v", out, err)
	}
	tunnel := out["tunnel_id"].(string)
	if got := strings.Join(cf.ingressHosts(tunnel), " "); got != host+"->"+origin+" ->http_status:404" {
		t.Fatalf("initial ingress: %s", got)
	}

	// Two IDE users: two proxied CNAMEs to this tunnel + two relay rules.
	if err := p.SyncIDEHosts(alloc, []string{b, a}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cf.names(), " "); got != host+" "+a+"."+zone+" "+b+"."+zone {
		t.Fatalf("records: %s", got)
	}
	for _, rec := range cf.dns {
		if rec["type"] != "CNAME" || rec["content"] != tunnel+".cfargotunnel.com" || rec["proxied"] != true {
			t.Fatalf("record shape: %v", rec)
		}
	}
	want := host + "->" + origin + " " + a + "." + zone + "->" + IDEOrigin + " " + b + "." + zone + "->" + IDEOrigin + " ->http_status:404"
	if got := strings.Join(cf.ingressHosts(tunnel), " "); got != want {
		t.Fatalf("ingress: %s", got)
	}
	if hosts, _ := p.IDEHosts(alloc); strings.Join(hosts, ",") != a+","+b {
		t.Fatalf("IDEHosts: %v", hosts)
	}
	// Idempotent: same set, no new records.
	before := len(cf.dns)
	if err := p.SyncIDEHosts(alloc, []string{a, b}); err != nil || len(cf.dns) != before {
		t.Fatalf("repeat: %v %d", err, len(cf.dns))
	}
	// The node tunnel keeps converging with IDE hosts present.
	if _, err := p.Ensure(alloc, host, "device-1", origin, op); err != nil {
		t.Fatalf("ensure ready with ide: %v", err)
	}

	// A user leaves: its record and rule go.
	if err := p.SyncIDEHosts(alloc, []string{b}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cf.names(), " "); got != host+" "+b+"."+zone {
		t.Fatalf("after removal: %s", got)
	}

	// A foreign record on a wanted name is never touched.
	cf.dns[strings.Repeat("f", 32)] = map[string]any{"id": strings.Repeat("f", 32), "type": "A", "name": c + "." + zone,
		"content": "192.0.2.1", "proxied": true}
	if err := p.SyncIDEHosts(alloc, []string{b, c}); CodeOf(err) != "provider_dns_conflict" {
		t.Fatalf("conflict: %v", err)
	}
	if rec := cf.dns[strings.Repeat("f", 32)]; rec == nil || rec["type"] != "A" {
		t.Fatal("foreign record changed")
	}
	if hosts, _ := p.IDEHosts(alloc); strings.Join(hosts, ",") != b {
		t.Fatalf("hosts after conflict: %v", hosts)
	}

	// A create whose answer was lost is adopted on the retry, not duplicated.
	cf.loseNext = "POST dns"
	if err := p.SyncIDEHosts(alloc, []string{b, d}); err == nil {
		t.Fatal("lost create must fail")
	}
	if err := p.SyncIDEHosts(alloc, []string{b, d}); err != nil {
		t.Fatalf("adopt: %v", err)
	}
	count := 0
	for _, rec := range cf.dns {
		if rec["name"] == d+"."+zone {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("records for d: %d", count)
	}

	// Withdraw / revoke: the tunnel is disabled and every IDE name goes.
	if err := p.Disable(alloc); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cf.names(), " "); got != host+" "+c+"."+zone {
		t.Fatalf("after disable: %s", got)
	}
	if got := strings.Join(cf.ingressHosts(tunnel), " "); got != "->http_status:404" {
		t.Fatalf("disabled ingress: %s", got)
	}
	value, err := p.read(alloc)
	if err != nil || value["phase"] != "disabled" {
		t.Fatalf("envelope: %v %v", value, err)
	}
	if _, has := value[ideKey]; has {
		t.Fatalf("ide state kept: %v", value[ideKey])
	}
	// Sync on a disabled tunnel creates nothing.
	if err := p.SyncIDEHosts(alloc, []string{b}); CodeOf(err) != "tunnel_not_ready" {
		t.Fatalf("sync disabled: %v", err)
	}
	// Re-enabled: the plain two-rule ingress; the node reports again.
	if _, err := p.Ensure(alloc, host, "device-1", origin, op); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cf.ingressHosts(tunnel), " "); got != host+"->"+origin+" ->http_status:404" {
		t.Fatalf("re-enabled ingress: %s", got)
	}
	if err := p.SyncIDEHosts(alloc, []string{b}); err != nil {
		t.Fatal(err)
	}
	if hosts, _ := p.IDEHosts(alloc); strings.Join(hosts, ",") != b {
		t.Fatalf("hosts after re-enable: %v", hosts)
	}
}
