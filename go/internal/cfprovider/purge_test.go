package cfprovider

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPurgeRemovesTunnelRecordsAndState(t *testing.T) {
	const (
		account = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		zoneID  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		zone    = "openwises.com"
		alloc   = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		oldHost = "nxx11111111111111111111111111111111.openwises.com"
		newHost = "ows11111111111111111111111111111111.openwises.com"
		op      = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	)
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
	if done, err := p.Purge(alloc); err != nil || len(done) != 0 {
		t.Fatalf("purge unknown: %v %v", done, err)
	}
	if _, err := p.Ensure(alloc, oldHost, "device-1", "http://127.0.0.1:8765", op); err != nil {
		t.Fatal(err)
	}
	if err := p.Rehost(alloc, newHost); err != nil {
		t.Fatal(err)
	}
	foreign := "f0000000000000000000000000000000"
	cf.dns[foreign] = map[string]any{"id": foreign, "type": "A", "name": "other.openwises.com", "content": "192.0.2.1", "proxied": true}
	done, err := p.Purge(alloc)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(done, ", ")
	if !strings.Contains(got, "dns "+newHost) || !strings.Contains(got, "dns "+oldHost) || !strings.Contains(got, "tunnel ") {
		t.Fatalf("removed: %s", got)
	}
	if len(cf.tunnels) != 0 || len(cf.dns) != 1 || cf.dns[foreign] == nil {
		t.Fatalf("left: tunnels %d dns %v", len(cf.tunnels), cf.names())
	}
	if v, err := p.read(alloc); err != nil || v != nil {
		t.Fatalf("state left: %v %v", v, err)
	}
	if done, err := p.Purge(alloc); err != nil || len(done) != 0 {
		t.Fatalf("second purge: %v %v", done, err)
	}
}
