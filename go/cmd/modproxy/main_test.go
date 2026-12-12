package main

import (
	"database/sql"

	_ "modernc.org/sqlite"
	"os"
	"path/filepath"
	"testing"
)

func TestMissingMasterKeyFailsClosed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PLATFORM_CONFIG_DIR", filepath.Join(dir, "config"))
	t.Setenv("PLATFORM_DATA_DIR", filepath.Join(dir, "data"))
	if code := run([]string{"--port", "0"}); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "config", "master.key")); !os.IsNotExist(err) {
		t.Fatal("a master key was created")
	}
}

func TestUnknownFlagIsUsageError(t *testing.T) {
	if code := run([]string{"--nope"}); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

func TestVerifyModeRefusesEmptyDBWithoutCreatingTables(t *testing.T) {
	dir := t.TempDir()
	cfgDir, dataDir := filepath.Join(dir, "config"), filepath.Join(dir, "data")
	for _, d := range []string{cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "master.key"), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PLATFORM_CONFIG_DIR", cfgDir)
	t.Setenv("PLATFORM_DATA_DIR", dataDir)
	t.Setenv("MODPROXY_SCHEMA", "")
	if code := run([]string{"--port", "0"}); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master").Scan(&n); err != nil || n != 0 {
		t.Fatalf("verify mode created %d schema objects (%v)", n, err)
	}
}

func TestInvalidSchemaModeIsUsageError(t *testing.T) {
	if code := run([]string{"--schema", "auto"}); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}
