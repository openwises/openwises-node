package cfprovider

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

// A disable interrupted after it saved phase "disabling" (e.g. the
// Cloudflare token expired mid-way, Hanoi 11-24) must not wedge the
// allocation: the next Ensure re-enables it like a finished disable.
func TestEnsureRecoversInterruptedDisable(t *testing.T) {
	const (
		account = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		zoneID  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		zone    = "openwises.com"
		alloc   = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		host    = "nvn22222222222222222222222222222222.openwises.com"
		origin  = "http://127.0.0.1:8765"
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
	if _, err := p.Ensure(alloc, host, "device-1", origin, op); err != nil {
		t.Fatal(err)
	}
	value, err := p.read(alloc)
	if err != nil || value["phase"] != "ready" {
		t.Fatalf("after ensure: %v %v", value["phase"], err)
	}
	value["phase"] = "disabling"
	if err := p.save(value); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Ensure(alloc, host, "device-1", origin, op); err != nil {
		t.Fatalf("ensure after interrupted disable: %v", err)
	}
	if value, err = p.read(alloc); err != nil || value["phase"] != "ready" {
		t.Fatalf("phase after recovery: %v %v", value["phase"], err)
	}
}
