package cfprovider

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func resolveFixture(t *testing.T) (*Provider, *scriptedTransport) {
	t.Helper()
	tmp := t.TempDir()
	lockDir := filepath.Join(tmp, "locks")
	if err := os.Mkdir(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(tmp, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	tr := &scriptedTransport{t: t}
	acct, zone := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	p, err := NewProvider(stubStore{db: db}, NewAPI("tok-0123456789abcdef0123456789abcdef0123", tr, true), acct, zone, "openwises.com", lockDir, true)
	if err != nil {
		t.Fatal(err)
	}
	p.Rand = fixedRand()
	if err := p.Initialize(); err != nil {
		t.Fatal(err)
	}
	return p, tr
}

func ok(result string) string { return `{"success": true, "errors": [], "result": ` + result + `}` }

func TestResolveCreateIntentAdoptsTunnelByName(t *testing.T) {
	p, tr := resolveFixture(t)
	v := map[string]any{"allocation": "x1", "name": "openwises-x1", "phase": "create_intent", "hostname": "h.openwises.com", "secret": "s"}
	tr.queue = []goldenCall{{Method: "GET", Path: "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/cfd_tunnel", Params: map[string]string{"name": "openwises-x1", "is_deleted": "false"},
		RespondStatus: 200, RespondText: ok(`[{"id":"11111111-1111-4111-8111-111111111111","name":"openwises-x1"}]`)}}
	if err := p.resolveIntent(v, "dev-1", p.deadline()); err != nil {
		t.Fatal(err)
	}
	if v["id"] != "11111111-1111-4111-8111-111111111111" || v["phase"] != "rotate" || v["next_device"] != "dev-1" || v["secret"] == "s" {
		t.Fatalf("%v", v)
	}
}

func TestResolveCreateIntentRecreatesWhenMissing(t *testing.T) {
	p, tr := resolveFixture(t)
	v := map[string]any{"allocation": "x2", "name": "openwises-x2", "phase": "create_intent", "hostname": "h.openwises.com", "secret": "s2"}
	tr.queue = []goldenCall{
		{Method: "GET", Path: "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/cfd_tunnel", Params: map[string]string{"name": "openwises-x2", "is_deleted": "false"}, RespondStatus: 200, RespondText: ok(`[]`)},
		{Method: "POST", Path: "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/cfd_tunnel", Params: map[string]string{},
			Payload: map[string]any{"name": "openwises-x2", "config_src": "cloudflare", "tunnel_secret": "s2"}, RespondStatus: 200, RespondText: ok(`{"id":"22222222-2222-4222-8222-222222222222"}`)},
	}
	if err := p.resolveIntent(v, "dev-1", p.deadline()); err != nil {
		t.Fatal(err)
	}
	if v["id"] != "22222222-2222-4222-8222-222222222222" || v["phase"] != "configure" {
		t.Fatalf("%v", v)
	}
}

func TestResolveDNSIntent(t *testing.T) {
	p, tr := resolveFixture(t)
	id := "33333333-3333-4333-8333-333333333333"
	v := map[string]any{"allocation": "x3", "id": id, "phase": "dns_intent", "hostname": "h.openwises.com"}
	tr.queue = []goldenCall{{Method: "GET", Path: "/zones/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/dns_records", Params: map[string]string{"name": "h.openwises.com"},
		RespondStatus: 200, RespondText: ok(`[{"id":"0123456789abcdef0123456789abcdef","type":"CNAME","name":"h.openwises.com","content":"` + id + `.cfargotunnel.com"}]`)}}
	if err := p.resolveIntent(v, "dev-1", p.deadline()); err != nil || v["phase"] != "ready" || v["dns_id"] != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("%v %v", v, err)
	}
	v = map[string]any{"allocation": "x4", "id": id, "phase": "dns_intent", "hostname": "h.openwises.com"}
	tr.queue = []goldenCall{{Method: "GET", Path: "/zones/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/dns_records", Params: map[string]string{"name": "h.openwises.com"}, RespondStatus: 200, RespondText: ok(`[]`)}}
	if err := p.resolveIntent(v, "dev-1", p.deadline()); err != nil || v["phase"] != "dns" {
		t.Fatalf("%v %v", v, err)
	}
}
