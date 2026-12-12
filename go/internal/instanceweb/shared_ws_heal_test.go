package instanceweb

import (
	"context"
	"database/sql"
	"testing"
)

// The 30 s quick heal only visits accounts with two or more active seats,
// one seat user per account.
func TestSharedWSHealTargets(t *testing.T) {
	db, err := sql.Open("sqlite", "file::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, status TEXT);
		CREATE TABLE market_seats(seat_ref TEXT PRIMARY KEY, buyer_ref TEXT, user_id INTEGER, secret TEXT, created_at INTEGER);
		INSERT INTO users VALUES(1,'mk_a1','active'),(2,'mk_a2','active'),(3,'mk_b1','active'),(4,'mk_c1','active'),(5,'mk_c2','expired');
		INSERT INTO market_seats VALUES('s1','cb_a',1,'',1),('s2','cb_a',2,'',2),('s3','cb_b',3,'',3),('s4','cb_c',4,'',4),('s5','cb_c',5,'',5);`)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := sharedWSHealTargets(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || usrInt(rows[0]["id"]) != 1 || pyStr(rows[0]["username"]) != "mk_a1" {
		t.Fatalf("targets = %v, want only account cb_a via mk_a1", rows)
	}
}
