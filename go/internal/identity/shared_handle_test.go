package identity

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// sharedStore builds a store with a long-lived handle on its own file.
func sharedStore(t *testing.T, path, origin, site string, profile *ProtocolProfile) *Store {
	t.Helper()
	consent := false
	s, err := NewStore(StoreConfig{
		DB: func() (*sql.DB, error) {
			return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)")
		},
		Now:         func() int64 { return testNow },
		LoadAccount: func(c *Conn, uid any) (*Account, error) { return nil, nil },
		Audit:       func(c *Conn, kind, device string, uid any) error { return nil },
		Origin:      origin, SiteID: site, RateKey: testRateKey,
		RequireSiteConsent: &consent, Profile: profile, SharedHandle: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	return s
}

func tableCount(t *testing.T, path, query string, args ...any) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func connFile(t *testing.T, s *Store) string {
	t.Helper()
	var file string
	if err := s.WithConn(func(c *Conn) error {
		rows, err := c.conn.QueryContext(t.Context(), "PRAGMA database_list")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var seq int
			var name, f string
			if err := rows.Scan(&seq, &name, &f); err != nil {
				return err
			}
			if name == "main" {
				file = f
			}
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	return file
}

// TestSharedHandleNeverCrossesDatabases: two stores with long-lived
// handles on two databases (instance profile and desktop profile, as
// two planes would be) under concurrent load only ever reach their own
// file, and a replaced file is followed exactly like a fresh handle.
func TestSharedHandleNeverCrossesDatabases(t *testing.T) {
	dir := t.TempDir()
	pathA, pathB := filepath.Join(dir, "customer.db"), filepath.Join(dir, "admin.db")
	a := sharedStore(t, pathA, "https://a.mock.test", testSiteA, InstanceProfile)
	b := sharedStore(t, pathB, "https://b.mock.test", testSiteB, DesktopProfile)
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_ = a.Limit("authorize", fmt.Sprintf("198.51.100.%d", w*50+i))
				_ = b.Limit("authorize", fmt.Sprintf("203.0.113.%d", w*50+i))
			}
		}(w)
	}
	wg.Wait()
	if n := tableCount(t, pathA, "SELECT count(*) FROM instance_identity_rate_limits"); n != 200 {
		t.Fatalf("store A buckets = %d, want 200", n)
	}
	if n := tableCount(t, pathB, "SELECT count(*) FROM desktop_rate_limits"); n != 200 {
		t.Fatalf("store B buckets = %d, want 200", n)
	}
	if n := tableCount(t, pathA, "SELECT count(*) FROM sqlite_master WHERE name LIKE 'desktop_%'"); n != 0 {
		t.Fatalf("database A holds %d desktop-profile objects", n)
	}
	if n := tableCount(t, pathB, "SELECT count(*) FROM sqlite_master WHERE name LIKE 'instance_identity_%'"); n != 0 {
		t.Fatalf("database B holds %d instance-profile objects", n)
	}
	if got := connFile(t, a); got != pathA {
		t.Fatalf("store A connection on %q", got)
	}
	if got := connFile(t, b); got != pathB {
		t.Fatalf("store B connection on %q", got)
	}
	// replace A's file: the next operation reaches the new file, never the old one or B
	repl := filepath.Join(dir, "replacement.db")
	sharedStore(t, repl, "https://a.mock.test", testSiteA, InstanceProfile)
	if err := os.Rename(repl, pathA); err != nil {
		t.Fatal(err)
	}
	if err := a.Limit("authorize", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if n := tableCount(t, pathA, "SELECT count(*) FROM instance_identity_rate_limits"); n != 1 {
		t.Fatalf("after replacement the new file holds %d buckets, want 1", n)
	}
	if n := tableCount(t, pathB, "SELECT count(*) FROM desktop_rate_limits"); n != 200 {
		t.Fatalf("store B changed: %d", n)
	}
}

// Without SharedHandle every operation still opens (and closes) its own handle.
func TestPerOperationHandleUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	opens := 0
	consent := false
	s, err := NewStore(StoreConfig{
		DB: func() (*sql.DB, error) {
			opens++
			return sql.Open("sqlite", "file:"+path)
		},
		Now:         func() int64 { return testNow },
		LoadAccount: func(c *Conn, uid any) (*Account, error) { return nil, nil },
		Audit:       func(c *Conn, kind, device string, uid any) error { return nil },
		Origin:      "https://a.mock.test", SiteID: testSiteA, RateKey: testRateKey, RequireSiteConsent: &consent,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	_ = s.Limit("authorize", "198.51.100.1")
	_ = s.Limit("authorize", "198.51.100.2")
	if opens != 3 {
		t.Fatalf("opens = %d, want 3 (one per operation)", opens)
	}
}
