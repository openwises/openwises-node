package cfprovider

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func testStore(t *testing.T) stubStore {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return stubStore{db: db}
}

// The lock directory posture is fail-closed: a world-readable or
// wrong-mode lock directory refuses before any remote call.
func TestLockDirectoryPosture(t *testing.T) {
	store := testStore(t)
	api := NewAPI(strings.Repeat("T", 40), nil, true)
	bad := t.TempDir() // 0755 by default under a normal umask
	if err := os.Chmod(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	p, err := NewProvider(store, api, strings.Repeat("a", 32), strings.Repeat("b", 32), "openwises.com", bad, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Initialize(); err != nil {
		t.Fatal(err)
	}
	_, err = p.Ensure(strings.Repeat("a", 64), "nvn"+strings.Repeat("1", 32)+".openwises.com", "dev", "http://127.0.0.1:8765", strings.Repeat("e", 64))
	if CodeOf(err) != "private_lock_directory_required" {
		t.Fatalf("ensure error = %v, want private_lock_directory_required", err)
	}
}

// A held allocation lock reports provider_busy instead of waiting
// or proceeding.
func TestLockBusy(t *testing.T) {
	store := testStore(t)
	api := NewAPI(strings.Repeat("T", 40), nil, true)
	dir := filepath.Join(t.TempDir(), "locks")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p, err := NewProvider(store, api, strings.Repeat("a", 32), strings.Repeat("b", 32), "openwises.com", dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Initialize(); err != nil {
		t.Fatal(err)
	}
	alloc := strings.Repeat("a", 64)
	held := make(chan struct{})
	release := make(chan struct{})
	go func() {
		_ = p.locked(alloc, func() error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	_, err = p.Ensure(alloc, "nvn"+strings.Repeat("1", 32)+".openwises.com", "dev", "http://127.0.0.1:8765", strings.Repeat("e", 64))
	close(release)
	if CodeOf(err) != "provider_busy" {
		t.Fatalf("ensure error = %v, want provider_busy", err)
	}
}
