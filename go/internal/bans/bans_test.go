package bans

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	for _, q := range append([]string{
		`CREATE TABLE accounts(id TEXT PRIMARY KEY,email TEXT UNIQUE,password TEXT,role TEXT,verified INTEGER DEFAULT 0,disabled INTEGER DEFAULT 0,created INTEGER)`,
		`CREATE TABLE auth_audit(actor TEXT,action TEXT,at INTEGER)`,
		`CREATE TABLE account_device_keys(uid TEXT NOT NULL,key TEXT NOT NULL,first_seen INTEGER NOT NULL,last_seen INTEGER NOT NULL,PRIMARY KEY(uid,key))`,
		`CREATE TABLE sharer_payout_methods(uid TEXT PRIMARY KEY,method TEXT NOT NULL,paypal_email TEXT NOT NULL DEFAULT '',bank_account TEXT NOT NULL DEFAULT '',bank_swift TEXT NOT NULL DEFAULT '',crypto_address TEXT NOT NULL DEFAULT '',updated INTEGER NOT NULL)`,
	}, Schema...) {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%v: %s", err, q)
		}
	}
	return db
}

func TestGuardAndStates(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	if err := SharerRestricted(ctx, db, "u1"); err != nil {
		t.Fatal("no row restricts")
	}
	for _, st := range []string{StateProvisional, StateWindDown, StatePermanent} {
		if err := Upsert(ctx, db, &Ban{UID: "u1", Kind: KindSharer, State: st, Source: SourceAdmin, Actor: "a", Created: 1, ForumRestriction: "none"}, 2); err != nil {
			t.Fatal(err)
		}
		if err := SharerRestricted(ctx, db, "u1"); !errors.Is(err, ErrRestricted) {
			t.Fatalf("%s not restricted", st)
		}
		if !HiddenOwners(ctx, db)["u1"] {
			t.Fatalf("%s not hidden", st)
		}
	}
	if Restriction(ctx, db, "u1") != "banned" {
		t.Fatal("permanent claim")
	}
	_ = Upsert(ctx, db, &Ban{UID: "u1", Kind: KindSharer, State: StateWindDown, Source: SourceAdmin, Actor: "a", Created: 1}, 3)
	if Restriction(ctx, db, "u1") != "muted" {
		t.Fatal("wind-down claim")
	}
	_ = Upsert(ctx, db, &Ban{UID: "u1", Kind: KindSharer, State: StateLifted, Source: SourceAdmin, Actor: "a", Created: 1}, 4)
	if SharerRestricted(ctx, db, "u1") != nil || HiddenOwners(ctx, db)["u1"] || Restriction(ctx, db, "u1") != "none" {
		t.Fatal("lifted still restricts")
	}
	// A store without the table is unrestricted.
	bare, _ := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "b.db"))
	defer bare.Close()
	if SharerRestricted(ctx, bare, "u1") != nil {
		t.Fatal("missing table restricts")
	}
	if !strings.Contains(ErrRestricted.Text("zh"), "请联系客服") || ErrRestricted.Text("en") == "" {
		t.Fatal("neutral text")
	}
	if !ValidEvidence("forum:topic/12#r3") || ValidEvidence("a b") || ValidReason("") || !ValidReason("spam") {
		t.Fatal("validators")
	}
}

func TestPepperAndNormalize(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	k1, err := LoadPepper(root)
	if err != nil || len(k1) != 32 {
		t.Fatalf("pepper %v", err)
	}
	k2, _ := LoadPepper(root)
	if string(k1) != string(k2) {
		t.Fatal("pepper changed")
	}
	fi, _ := os.Stat(filepath.Join(root, PepperFile))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("pepper mode %v", fi.Mode())
	}
	if Hash(k1, FPEmail, "A.B+tag@GMAIL.com") != Hash(k1, FPEmail, "ab@googlemail.com") {
		t.Fatal("gmail normalisation")
	}
	if Hash(k1, FPEmail, "x@example.com") == Hash(k1, FPPayout, "paypal:x@example.com") {
		t.Fatal("kinds not separated")
	}
	if Hash(k1, FPPayout, "bank:GB29 NWBK 6016|hbukgb4b") != Hash(k1, FPPayout, "bank:gb29nwbk6016|HBUKGB4B") {
		t.Fatal("bank normalisation")
	}
	if Hash(k1, FPEmail, "") != "" || Hash(nil, FPEmail, "a@b.co") != "" {
		t.Fatal("empty hash")
	}
}

func TestCaptureAndCheck(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	pepper := []byte("0123456789abcdef0123456789abcdef")
	for _, q := range []string{
		`INSERT INTO accounts VALUES('bad','bad@example.com','x','buyer',1,0,1)`,
		`INSERT INTO account_device_keys VALUES('bad','b:dev1',1,1),('bad','b:dev2',1,1)`,
		`INSERT INTO sharer_payout_methods(uid,method,paypal_email,updated) VALUES('bad','paypal','Pay@Example.com',1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	n, err := Capture(ctx, db, pepper, "bad", "sharer_wind_down", 10)
	if err != nil || n != 4 {
		t.Fatalf("capture %d %v", n, err)
	}
	// No match.
	if err := Check(ctx, db, pepper, ActionSignup, "new@example.com", "n***@example.com", "", []Ident{{FPEmail, "new@example.com"}}, 20); err != nil {
		t.Fatalf("clean attempt: %v", err)
	}
	// Strong: the same e-mail (normalised) refuses.
	if err := Check(ctx, db, pepper, ActionSignup, "BAD+x@example.com", "b***@example.com", "", []Ident{{FPEmail, "BAD+x@example.com"}}, 21); !errors.Is(err, ErrRestricted) {
		t.Fatalf("email match: %v", err)
	}
	// Payout match refuses.
	if err := Check(ctx, db, pepper, ActionPayout, "u2", "u2", "u2", PayoutIdents("pay@example.com", "", "", ""), 22); !errors.Is(err, ErrRestricted) {
		t.Fatalf("payout match: %v", err)
	}
	// One device: held for review; two devices: refused.
	if err := Check(ctx, db, pepper, ActionRoleAdd, "u3", "u3", "u3", []Ident{{FPDevice, "b:dev1"}}, 23); !errors.Is(err, ErrReview) {
		t.Fatalf("one weak: %v", err)
	}
	if err := Check(ctx, db, pepper, ActionRoleAdd, "u4", "u4", "u4", []Ident{{FPDevice, "b:dev1"}, {FPDevice, "b:dev2"}}, 24); !errors.Is(err, ErrRestricted) {
		t.Fatalf("two weak: %v", err)
	}
	// The banned account itself never matches its own rows.
	if err := Check(ctx, db, pepper, ActionRoleAdd, "bad", "bad", "bad", []Ident{{FPDevice, "b:dev1"}}, 25); err != nil {
		t.Fatalf("self match: %v", err)
	}
	open, err := Reviews(ctx, db, "open", 50)
	if err != nil || len(open) != 4 {
		t.Fatalf("reviews %d %v", len(open), err)
	}
	// Repeating an attempt keeps one open review.
	_ = Check(ctx, db, pepper, ActionRoleAdd, "u3", "u3", "u3", []Ident{{FPDevice, "b:dev1"}}, 26)
	if open, _ = Reviews(ctx, db, "open", 50); len(open) != 4 {
		t.Fatalf("duplicate review: %d", len(open))
	}
	var held Review
	for _, r := range open {
		if r.AttemptRef == "u3" {
			held = r
		}
	}
	if held.MatchedUID != "bad" || held.Strength != "weak" || held.Kinds != FPDevice {
		t.Fatalf("held %+v", held)
	}
	if st, err := DecideReview(ctx, db, held.ID, true, "admin-plane:a", 30); err != nil || st != "allowed" {
		t.Fatalf("decide %s %v", st, err)
	}
	if st, _ := DecideReview(ctx, db, held.ID, false, "admin-plane:a", 31); st != "allowed" {
		t.Fatal("decided review changed")
	}
	// Allowed: the same attempt passes now.
	if err := Check(ctx, db, pepper, ActionRoleAdd, "u3", "u3", "u3", []Ident{{FPDevice, "b:dev1"}}, 32); err != nil {
		t.Fatalf("allowed attempt: %v", err)
	}
	// Hashes only: no raw identifier is stored.
	var raw int
	_ = db.QueryRow(`SELECT count(*) FROM ban_fingerprints WHERE hash LIKE '%example%' OR hash LIKE '%dev1%'`).Scan(&raw)
	if raw != 0 {
		t.Fatal("raw identifier stored")
	}
}
