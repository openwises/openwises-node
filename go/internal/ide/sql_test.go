package ide

import (
	"context"
	"database/sql"
	"errors"
	_ "modernc.org/sqlite"
	"testing"
)

func TestSQLRepositoryReadsExistingSchemaWithoutSecretsOrDDL(t *testing.T) {
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, e = db.Exec(`CREATE TABLE users(id INTEGER,username TEXT,status TEXT,expires_at INTEGER,ssh_access INTEGER,plan_id INTEGER);CREATE TABLE plans(id INTEGER,ssh_access INTEGER);CREATE TABLE gateway_keys(user_id INTEGER,key_id TEXT);CREATE TABLE ide_access(user_id INTEGER,port INTEGER,temp INTEGER);INSERT INTO users VALUES(1,'alice','active',200,0,3);INSERT INTO plans VALUES(3,1);INSERT INTO gateway_keys VALUES(1,'public-key-id-only');INSERT INTO ide_access VALUES(1,10001,1);`)
	if e != nil {
		t.Fatal(e)
	}
	r := SQLRepository{DB: db}
	u, e := r.User(context.Background(), 1)
	if e != nil || !u.PlanSSH || u.UserSSH || !u.GatewayKey || u.Username != "alice" {
		t.Fatal(u, e)
	}
	a, e := r.IDE(context.Background(), 1)
	if e != nil || a.Port != 10001 || !a.Temporary {
		t.Fatal(a, e)
	}
	for _, blank := range []string{"", " ", "\t\r\n", "\u00a0"} {
		if _, e = db.Exec(`UPDATE gateway_keys SET key_id=?`, blank); e != nil {
			t.Fatal(e)
		}
		u, e = r.User(context.Background(), 1)
		if e != nil || u.GatewayKey {
			t.Fatal("blank identifier accepted", u, e)
		}
	}
	db.Exec(`UPDATE gateway_keys SET key_id=NULL;UPDATE users SET expires_at=NULL,ssh_access=1;`)
	u, e = r.User(context.Background(), 1)
	if e != nil || u.ExpiresAt != 0 || !u.UserSSH || u.GatewayKey {
		t.Fatal(u, e)
	}
	if _, e = r.User(context.Background(), 2); !errors.Is(e, ErrMissingUser) {
		t.Fatal(e)
	}
	if _, e = r.IDE(context.Background(), 2); !errors.Is(e, ErrNotProvisioned) {
		t.Fatal(e)
	}
}
