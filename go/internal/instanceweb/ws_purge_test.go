package instanceweb

import (
	"context"
	"database/sql"
	"testing"
)

func TestWSPurgeTargetsOnePerAccount(t *testing.T) {
	db, err := sql.Open("sqlite", "file::memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// mk_z1 has the lower id but the higher name: the id and name must come from one row
	_, err = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, status TEXT);
		CREATE TABLE market_seats(seat_ref TEXT PRIMARY KEY, buyer_ref TEXT, user_id INTEGER, secret TEXT, created_at INTEGER);
		INSERT INTO users VALUES(1,'mk_z1','active'),(2,'mk_a2','active'),(3,'mk_b1','active'),(4,'mk_c1','expired');
		INSERT INTO market_seats VALUES('s1','cb_a',1,'',1),('s2','cb_a',2,'',2),('s3','cb_b',3,'',3),('s4','cb_c',4,'',4);`)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := wsPurgeTargets(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || usrInt(rows[0]["id"]) != 1 || pyStr(rows[0]["username"]) != "mk_z1" || pyStr(rows[1]["username"]) != "mk_b1" {
		t.Fatalf("targets = %v", rows)
	}
}
