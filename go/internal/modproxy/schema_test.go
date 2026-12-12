package modproxy

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pythonSchemaDB builds a DB from the schema the ORIGINAL Python platform
// creates (fixtures/modproxy/python_schema.json), optionally skipping objects.
func pythonSchemaDB(t *testing.T, skip ...string) *sql.DB {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "modproxy", "python_schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Objects [][3]string }
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	db, err := OpenPlatformDB(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
next:
	for _, o := range f.Objects {
		if strings.HasPrefix(o[1], "sqlite_") {
			continue
		}
		for _, s := range skip {
			if o[1] == s {
				continue next
			}
		}
		if _, err := db.Exec(o[2]); err != nil {
			t.Fatal(o[1], err)
		}
	}
	return db
}

// schemaState is sqlite_master plus the schema cookie: any DDL changes it.
func schemaState(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := rowsText(context.Background(), db, "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	v, err := rowsText(context.Background(), db, "PRAGMA schema_version")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(rows, "\n") + "\nschema_version=" + strings.Join(v, "")
}

func newVerifyProxy(t *testing.T, db *sql.DB) *Proxy {
	t.Helper()
	cfg, err := ConfigFromEnv(func(string) (string, bool) { return "", false }, filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := NewAESGCM(make([]byte, 32))
	return New(cfg, db, c, Options{Logf: func(string, ...any) {}})
}

func TestSchemaVerifyPassesOnPythonCreatedDB(t *testing.T) {
	db := pythonSchemaDB(t)
	before := schemaState(t, db)
	if err := newVerifyProxy(t, db).Prepare(context.Background(), SchemaVerify); err != nil {
		t.Fatal(err)
	}
	if schemaState(t, db) != before {
		t.Fatal("verify changed the schema")
	}
}

func TestSchemaVerifyPassesAfterCreate(t *testing.T) {
	// Platform tables from Python, proxy-owned tables from Go create mode.
	db := pythonSchemaDB(t, "moderation_events", "request_audit_records", "request_audit_time", "review_events")
	p := newVerifyProxy(t, db)
	if err := p.Prepare(context.Background(), SchemaVerify); err == nil {
		t.Fatal("verify passed without the proxy tables")
	}
	if err := p.Prepare(context.Background(), SchemaCreate); err != nil {
		t.Fatal(err)
	}
	if err := p.Prepare(context.Background(), SchemaVerify); err != nil {
		t.Fatal(err)
	}
}

func TestSchemaVerifyNamesEverythingMissingOnEmptyDB(t *testing.T) {
	db, err := OpenPlatformDB(filepath.Join(t.TempDir(), "empty.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	err = newVerifyProxy(t, db).Prepare(context.Background(), SchemaVerify)
	if err == nil {
		t.Fatal("verify passed on an empty DB")
	}
	for _, want := range []string{"missing table moderation_events", "missing table request_audit_records",
		"missing table review_events", "gateway_keys", "kv_store", "users"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %q: %v", want, err)
		}
	}
	if s := schemaState(t, db); strings.Contains(s, "table") {
		t.Fatalf("verify created objects: %s", s)
	}
}

func TestSchemaVerifyIssuesNoDDLOnDBMissingAnIndex(t *testing.T) {
	db := pythonSchemaDB(t, "request_audit_time")
	before := schemaState(t, db)
	err := newVerifyProxy(t, db).Prepare(context.Background(), SchemaVerify)
	if err == nil || !strings.Contains(err.Error(), "missing index request_audit_time on request_audit_records") {
		t.Fatalf("want missing-index error, got %v", err)
	}
	if after := schemaState(t, db); after != before {
		t.Fatalf("verify mode issued DDL:\nbefore %s\nafter  %s", before, after)
	}
}

func TestSchemaVerifyDetectsChangedColumn(t *testing.T) {
	db := pythonSchemaDB(t, "review_events")
	if _, err := db.Exec("CREATE TABLE review_events (id INTEGER PRIMARY KEY,created_at INTEGER NOT NULL,user_id INTEGER,kind TEXT NOT NULL,model TEXT NOT NULL,score INTEGER NOT NULL,rules TEXT NOT NULL,blocked INTEGER NOT NULL,mode TEXT)"); err != nil {
		t.Fatal(err)
	}
	err := newVerifyProxy(t, db).Prepare(context.Background(), SchemaVerify)
	if err == nil || !strings.Contains(err.Error(), "column review_events.mode differs") {
		t.Fatalf("got %v", err)
	}
}

func TestParseSchemaMode(t *testing.T) {
	for in, want := range map[string]SchemaMode{"": SchemaVerify, "verify": SchemaVerify, " Create ": SchemaCreate} {
		if got, err := ParseSchemaMode(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	if _, err := ParseSchemaMode("auto"); err == nil {
		t.Error("auto accepted")
	}
}
