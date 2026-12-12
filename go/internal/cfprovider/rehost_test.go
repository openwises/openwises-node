package cfprovider

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRehostAndRetire(t *testing.T) {
	const (
		account = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		zoneID  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		zone    = "openwises.com"
		alloc   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		oldHost = "nxx11111111111111111111111111111111.openwises.com"
		newHost = "ows11111111111111111111111111111111.openwises.com"
		origin  = "http://127.0.0.1:8765"
		op      = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	)
	ide := "ide-" + strings.Repeat("a", 24)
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
	if err := p.Rehost(alloc, newHost); CodeOf(err) != "tunnel_not_ready" {
		t.Fatalf("rehost before ensure: %v", err)
	}
	out, err := p.Ensure(alloc, oldHost, "device-1", origin, op)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := out["tunnel_id"].(string)
	if err := p.SyncIDEHosts(alloc, []string{ide}); err != nil {
		t.Fatal(err)
	}
	// Only the node's own ows name is accepted.
	for _, bad := range []string{"ows22222222222222222222222222222222.openwises.com", "nus11111111111111111111111111111111.openwises.com", "x.openwises.com"} {
		if err := p.Rehost(alloc, bad); CodeOf(err) != "invalid_provider_context" {
			t.Fatalf("rehost %s: %v", bad, err)
		}
	}
	// A foreign record on the new name is never touched.
	cf.dns["f0000000000000000000000000000000"] = map[string]any{"id": "f0000000000000000000000000000000", "type": "A", "name": newHost, "content": "192.0.2.1", "proxied": true}
	if err := p.Rehost(alloc, newHost); CodeOf(err) != "provider_dns_conflict" {
		t.Fatalf("conflict: %v", err)
	}
	delete(cf.dns, "f0000000000000000000000000000000")
	// A lost create answer is adopted on retry.
	cf.loseNext = "POST dns"
	if err := p.Rehost(alloc, newHost); err == nil {
		t.Fatal("lost create reported success")
	}
	if err := p.Rehost(alloc, newHost); err != nil {
		t.Fatalf("rehost: %v", err)
	}
	if got := strings.Join(cf.names(), " "); strings.Count(got, newHost) != 1 || strings.Count(got, oldHost) != 1 {
		t.Fatalf("records: %s", got)
	}
	want := newHost + "->" + origin + " " + oldHost + "->" + origin + " " + ide + "." + zone + "->" + IDEOrigin + " ->http_status:404"
	if got := strings.Join(cf.ingressHosts(tunnel), " "); got != want {
		t.Fatalf("ingress: %s", got)
	}
	if err := p.Rehost(alloc, newHost); err != nil { // idempotent
		t.Fatal(err)
	}
	// Ensure works with the new name and, until the registry moved, the old one.
	for _, h := range []string{newHost, oldHost} {
		out, err := p.Ensure(alloc, h, "device-1", origin, op)
		if err != nil || out["hostname"] != h || out["tunnel_id"] != tunnel {
			t.Fatalf("ensure %s: %v %v", h, out, err)
		}
	}
	// IDE sync keeps both node names routed.
	if err := p.SyncIDEHosts(alloc, nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cf.ingressHosts(tunnel), " "); got != newHost+"->"+origin+" "+oldHost+"->"+origin+" ->http_status:404" {
		t.Fatalf("ingress after ide sync: %s", got)
	}
	if l, _ := p.LegacyHostnames(alloc); strings.Join(l, ",") != oldHost {
		t.Fatalf("legacy: %v", l)
	}
	// Retire the old name: rule and record go, the new name stays.
	if err := p.RetireLegacyHostname(alloc, oldHost); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cf.names(), " "); got != newHost {
		t.Fatalf("records after retire: %s", got)
	}
	if got := strings.Join(cf.ingressHosts(tunnel), " "); got != newHost+"->"+origin+" ->http_status:404" {
		t.Fatalf("ingress after retire: %s", got)
	}
	if _, err := p.Ensure(alloc, oldHost, "device-1", origin, op); CodeOf(err) != "provider_scope_changed" {
		t.Fatalf("ensure old after retire: %v", err)
	}
	if err := p.RetireLegacyHostname(alloc, oldHost); err != nil { // idempotent
		t.Fatal(err)
	}
}
