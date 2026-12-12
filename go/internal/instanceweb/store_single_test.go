package instanceweb

import (
	"path/filepath"
	"testing"
)

// Root's IDE job callers refuse a pooled handle (MaxOpenConnections must be
// 1) and check foreign_keys and the main database file on every call.
func TestStoreOpenSingle(t *testing.T) {
	a := lockTestApp(t)
	db, err := a.Store.OpenSingle()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if n := db.Stats().MaxOpenConnections; n != 1 {
		t.Fatalf("MaxOpenConnections %d", n)
	}
	if n := a.Store.DB.Stats().MaxOpenConnections; n == 1 {
		t.Fatalf("web pool changed to %d", n)
	}
	var fk int
	if err := db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys %d %v", fk, err)
	}
	var seq int
	var name, file string
	if err := db.QueryRow("PRAGMA database_list").Scan(&seq, &name, &file); err != nil || name != "main" {
		t.Fatalf("database_list %q %v", name, err)
	}
	want, _ := filepath.EvalSymlinks(a.Settings.DBPath())
	got, _ := filepath.EvalSymlinks(file)
	if got != want {
		t.Fatalf("main file %q, want %q", file, a.Settings.DBPath())
	}
	var users int
	if err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&users); err != nil {
		t.Fatal(err)
	}
}
