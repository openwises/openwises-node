package apiaccess

import (
	"context"
	"database/sql"
	"testing"

	_ "modernc.org/sqlite"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, s := range append([]string{`CREATE TABLE accounts(id TEXT PRIMARY KEY,email TEXT UNIQUE)`}, Schema...) {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO accounts VALUES('u1','alice@example.com'),('u2','bob@example.com')`); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestOffByDefaultSetSearchAudit(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	m := Manager{DB: func() *sql.DB { return db }, Now: func() int64 { return 100 }}
	if Allowed(ctx, db, "u1") || Allowed(ctx, db, "") {
		t.Fatal("access without a grant")
	}
	res, err := m.Perform("search", map[string]any{"q": "ALICE"}, "admin1")
	if err != nil {
		t.Fatal(err)
	}
	list := res["accounts"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["uid"] != "u1" || list[0].(map[string]any)["allowed"] != false {
		t.Fatalf("search: %v", list)
	}
	if _, err := m.Perform("set", map[string]any{"uid": "u1", "allow": true}, "admin1"); err != nil {
		t.Fatal(err)
	}
	if !Allowed(ctx, db, "u1") || Allowed(ctx, db, "u2") {
		t.Fatal("grant not applied to exactly u1")
	}
	if _, err := m.Perform("set", map[string]any{"uid": "u1", "allow": false}, "admin1"); err != nil {
		t.Fatal(err)
	}
	if Allowed(ctx, db, "u1") {
		t.Fatal("grant not removed")
	}
	var n int
	db.QueryRow(`SELECT count(*) FROM account_api_access_audit WHERE uid='u1' AND actor='admin1'`).Scan(&n)
	if n != 2 {
		t.Fatalf("audit rows = %d, want 2", n)
	}
	for _, bad := range []struct {
		op string
		p  map[string]any
		a  string
	}{
		{"set", map[string]any{"uid": "nope", "allow": true}, "admin1"},
		{"set", map[string]any{"uid": "u1", "allow": true}, ""},
		{"set", map[string]any{"uid": "u1", "allow": "yes"}, "admin1"},
		{"search", map[string]any{"q": "a"}, "admin1"},
		{"search", map[string]any{"q": "al", "x": 1}, "admin1"},
		{"drop", map[string]any{}, "admin1"},
	} {
		if _, err := m.Perform(bad.op, bad.p, bad.a); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	// LIKE wildcards in the query are literal
	res, _ = m.Perform("search", map[string]any{"q": "%_"}, "admin1")
	if l := res["accounts"].([]any); len(l) != 0 {
		t.Errorf("wildcards matched: %v", l)
	}
}
