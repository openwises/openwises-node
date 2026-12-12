package usersdata

// Ports of the Python behaviour spec for the managed quota writers:
// tests/test_quota_safety.py (users side), tests/test_admin_user_edit.py
// (data side) and tests/test_legacy_gateway_writer.py (all cases that do not
// involve the operator grant inbox, which belongs to the operator slice).

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/gateway"
)

var ctx = context.Background()

const schemaSQL = `
CREATE TABLE plans (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, name_en TEXT NOT NULL DEFAULT '', name_zh TEXT NOT NULL DEFAULT '',
 ai_category_en TEXT NOT NULL DEFAULT '', ai_category_zh TEXT NOT NULL DEFAULT '', desc_en TEXT NOT NULL DEFAULT '', desc_zh TEXT NOT NULL DEFAULT '',
 duration_days INTEGER NOT NULL, win5h_tokens INTEGER, win5h_cost REAL, week_tokens INTEGER, week_cost REAL, month_tokens INTEGER, month_cost REAL,
 day_tokens INTEGER, day_cost REAL, concurrency INTEGER, models TEXT NOT NULL DEFAULT '', ssh_access INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT NOT NULL DEFAULT '', password_hash TEXT, status TEXT NOT NULL,
 plan_id INTEGER REFERENCES plans(id), expires_at INTEGER, reason TEXT NOT NULL DEFAULT '', ssh_pubkey TEXT NOT NULL DEFAULT '', notified_expiring_at INTEGER,
 ugroup TEXT NOT NULL DEFAULT 'all', ssh_access INTEGER NOT NULL DEFAULT 0, win5h_tokens INTEGER, win5h_cost REAL, day_tokens INTEGER, day_cost REAL,
 week_tokens INTEGER, week_cost REAL, month_tokens INTEGER, month_cost REAL, concurrency INTEGER, created_at INTEGER NOT NULL);
CREATE TABLE gateway_keys (user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, key_name TEXT UNIQUE NOT NULL, key_id TEXT,
 secret_enc BLOB NOT NULL, shown INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL);
CREATE TABLE audit_log (id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);`

func newDB(t *testing.T, seed ...string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, q := range append(strings.Split(schemaSQL, ";\n"), seed...) {
		if strings.TrimSpace(q) == "" {
			continue
		}
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	return db
}

func userRow(t *testing.T, db *sql.DB) Row {
	t.Helper()
	var u Row
	s := &Store{DB: db}
	if err := s.DefaultSession(ctx, func(c *Conn) error {
		var err error
		u, err = GetUser(c, 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return u
}

// policy is the synthetic native layer of test_legacy_gateway_writer.
type policy struct {
	limits    []gateway.Limit
	models    []string
	onLimits  func(n int) error
	onModels  func() error
	limitCall int
	calls     []string
}

func (p *policy) SetLimits(_ string, ls []gateway.Limit) error {
	p.limitCall++
	p.calls = append(p.calls, "limits")
	p.limits = append([]gateway.Limit(nil), ls...)
	if p.onLimits != nil {
		return p.onLimits(p.limitCall)
	}
	return nil
}

func (p *policy) SetModels(_ string, m []string) error {
	p.calls = append(p.calls, "models")
	p.models = append([]string(nil), m...)
	if p.onModels != nil {
		return p.onModels()
	}
	return nil
}

func (p *policy) daycap() string {
	for _, l := range p.limits {
		if a, _ := l.Args(); len(a) > 0 && a[0] == "day" {
			return l.Tokens.String()
		}
	}
	return ""
}

// lockedOutside reports whether another connection is refused the write lock.
func lockedOutside(t *testing.T, db *sql.DB) bool {
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, "PRAGMA busy_timeout=0"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return true
	}
	_, _ = c.ExecContext(ctx, "ROLLBACK")
	return false
}

// ---------------------------------------------------------------- legacy writer

func legacy(t *testing.T) (*sql.DB, *Store, *policy) {
	db := newDB(t,
		"INSERT INTO plans(id,name,duration_days,day_tokens,concurrency,models,created_at) VALUES(1,'Synthetic',30,30,2,'provider/synthetic',1000)",
		"INSERT INTO plans(id,name,duration_days,day_tokens,concurrency,models,created_at) VALUES(2,'Old synthetic',30,100,2,'old/*',1000)",
		"INSERT INTO plans(id,name,duration_days,day_tokens,concurrency,models,created_at) VALUES(3,'Other synthetic',30,50,2,'other/*',1000)",
		"INSERT INTO users(id,username,status,plan_id,expires_at,created_at) VALUES(1,'synthetic','active',2,900,1000)",
		"INSERT INTO gateway_keys(user_id,key_name,key_id,secret_enc,updated_at) VALUES(1,'synthetic','synthetic-key','NEVER_DECRYPT_SYNTHETIC',1000)")
	p := &policy{limits: []gateway.Limit{{Period: "day", Tokens: gateway.Int(100)}}, models: []string{"old/*"}}
	return db, newStore(db, p), p
}

func makeActive(t *testing.T, db *sql.DB) {
	if _, err := db.Exec("UPDATE users SET expires_at=2000 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
}

func edit(s *Store, plan int64, actor string) (EditResult, error) {
	return s.EditUser(ctx, 1, map[string]any{"email": "synthetic@example.invalid", "ugroup": "all", "plan_id": plan}, actor)
}

func action(s *Store, kind string) error {
	if kind == "limits" {
		return s.SetUserLimits(ctx, 1, map[string]any{"day_tokens": "50"}, "first-admin")
	}
	_, err := edit(s, 3, "first-admin")
	return err
}

var errLost = errors.New("PRIVATE_RESPONSE_LOST_AFTER_COMMIT")

// lostAfterCommit: the first session commits, then its result is lost.
func lostAfterCommit(s *Store, after func()) {
	n := 0
	s.Session = func(c context.Context, body func(*Conn) error) error {
		n++
		num := n
		err := s.DefaultSession(c, body)
		if num == 1 && err == nil {
			if after != nil {
				after()
			}
			return errLost
		}
		return err
	}
}

// failedCommit: the first session rolls back at commit time; during the
// failure a concurrent writer may run.
func failedCommit(s *Store, during func()) {
	n := 0
	s.Session = func(c context.Context, body func(*Conn) error) error {
		n++
		num := n
		fail := errors.New("PRIVATE_COMMIT_FAILURE")
		err := s.DefaultSession(c, func(conn *Conn) error {
			if err := body(conn); err != nil {
				return err
			}
			if num == 1 {
				_ = conn.Rollback()
				return fail
			}
			return nil
		})
		if errors.Is(err, fail) && during != nil {
			during()
		}
		return err
	}
}

func TestApplyPlanHoldsSQLWriteLockThroughNativeEffects(t *testing.T) {
	db, s, p := legacy(t)
	var observed []bool
	p.onLimits = func(int) error { observed = append(observed, lockedOutside(t, db)); return nil }
	if err := s.ApplyPlan(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if len(observed) != 1 || !observed[0] {
		t.Fatalf("lock not held: %v", observed)
	}
}

func TestFailedWriteCompensationKeepsOriginalSQLLock(t *testing.T) {
	for _, kind := range []string{"limits", "edit"} {
		db, s, p := legacy(t)
		makeActive(t, db)
		before := userRow(t, db)
		var observed []bool
		p.onLimits = func(n int) error {
			if n == 1 {
				return &gateway.Error{Msg: "PRIVATE_NATIVE_CONTEXT"}
			}
			observed = append(observed, lockedOutside(t, db))
			return nil
		}
		err := action(s, kind)
		if err == nil || !IsUserError(err) || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("%s: %v", kind, err)
		}
		if len(observed) != 1 || !observed[0] || !rowsEqual(userRow(t, db), before) || p.daycap() != "100" {
			t.Fatalf("%s: observed=%v daycap=%s", kind, observed, p.daycap())
		}
	}
}

func TestLostCommitResultUsesDurableAuditNotStaleRestoration(t *testing.T) {
	for _, kind := range []string{"limits", "edit"} {
		db, s, p := legacy(t)
		makeActive(t, db)
		lostAfterCommit(s, nil)
		if err := action(s, kind); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		u := userRow(t, db)
		if p.daycap() != "50" || u["status"] != "active" {
			t.Fatalf("%s: daycap=%s status=%v", kind, p.daycap(), u["status"])
		}
		if kind == "limits" && u["day_tokens"] != int64(50) || kind == "edit" && u["plan_id"] != int64(3) {
			t.Fatalf("%s: %v", kind, u)
		}
	}
}

func TestFailedCommitDoesNotRestoreOrPauseNewerUserState(t *testing.T) {
	for _, kind := range []string{"limits", "edit"} {
		db, s, p := legacy(t)
		makeActive(t, db)
		failedCommit(s, func() {
			if _, err := edit(s, 1, "second-admin"); err != nil {
				t.Fatal(err)
			}
		})
		err := action(s, kind)
		if err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("%s: %v", kind, err)
		}
		u := userRow(t, db)
		if u["status"] != "active" || u["plan_id"] != int64(1) || p.daycap() != "30" {
			t.Fatalf("%s: %v daycap=%s", kind, u, p.daycap())
		}
	}
}

func TestFailedCompensationPausesUnderLockAndKeepsOldFields(t *testing.T) {
	for _, kind := range []string{"limits", "edit"} {
		db, s, p := legacy(t)
		makeActive(t, db)
		before := userRow(t, db)
		p.onLimits = func(int) error { return &gateway.Error{Msg: "PRIVATE_NATIVE_CONTEXT"} }
		err := action(s, kind)
		if err == nil || !strings.Contains(err.Error(), "暂停") || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("%s: %v", kind, err)
		}
		want := copyRow(before)
		want["status"], want["reason"] = "suspended", "quota_sync_failed"
		if !rowsEqual(userRow(t, db), want) {
			t.Fatalf("%s: %v", kind, userRow(t, db))
		}
	}
}

func TestRolledBackAuditRowidReuseCannotProveOriginalCommit(t *testing.T) {
	for _, kind := range []string{"limits", "edit"} {
		db, s, p := legacy(t)
		makeActive(t, db)
		var oldRow, newRow Row
		n := 0
		inner := newStore(db, p)
		inner.Now, s.Now = func() int64 { return 1000 }, func() int64 { return 1000 }
		inner.Token = func() string { return strings.Repeat("f", 32) }
		s.Session = func(c context.Context, body func(*Conn) error) error {
			n++
			num := n
			fail := errors.New("synthetic failed commit")
			err := s.DefaultSession(c, func(conn *Conn) error {
				if err := body(conn); err != nil {
					return err
				}
				if num == 1 {
					oldRow, _ = conn.QueryRow("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1")
					_ = conn.Rollback()
					return fail
				}
				return nil
			})
			if errors.Is(err, fail) {
				// Same actor/action/body/time; only the operation ref differs.
				if e := action(inner, kind); e != nil {
					t.Fatal(e)
				}
				_ = s.DefaultSession(c, func(conn *Conn) error {
					newRow, _ = conn.QueryRow("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1")
					return nil
				})
			}
			return err
		}
		if err := action(s, kind); err == nil {
			t.Fatalf("%s: rowid reuse proved a rolled-back commit", kind)
		}
		if !pyEq(oldRow["id"], newRow["id"]) || oldRow["detail"] == newRow["detail"] {
			t.Fatalf("%s: rows %v %v", kind, oldRow, newRow)
		}
		for _, k := range []string{"actor", "action", "target", "created_at"} {
			if !pyEq(oldRow[k], newRow[k]) {
				t.Fatalf("%s: %s differs", kind, k)
			}
		}
		if p.daycap() != "50" || userRow(t, db)["status"] != "active" {
			t.Fatalf("%s: daycap=%s", kind, p.daycap())
		}
	}
}

func TestDurableOriginalCommitDoesNotUndoLaterLegitimateLimits(t *testing.T) {
	for _, kind := range []string{"limits", "edit"} {
		db, s, p := legacy(t)
		makeActive(t, db)
		lostAfterCommit(s, func() {
			if err := s.SetUserLimits(ctx, 1, map[string]any{"day_tokens": "30"}, "second-admin"); err != nil {
				t.Fatal(err)
			}
		})
		if err := action(s, kind); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		u := userRow(t, db)
		if p.daycap() != "30" || u["day_tokens"] != int64(30) || u["status"] != "active" {
			t.Fatalf("%s: %v daycap=%s", kind, u, p.daycap())
		}
	}
}

func TestAmbiguousNonuniqueAuditProofNeverReportsSuccessOrUndoesEffect(t *testing.T) {
	for _, kind := range []string{"limits", "edit"} {
		db, s, p := legacy(t)
		makeActive(t, db)
		lostAfterCommit(s, func() {
			if _, err := db.Exec("INSERT INTO audit_log(actor,action,target,detail,created_at) SELECT actor,action,target,detail,created_at FROM audit_log ORDER BY id DESC LIMIT 1"); err != nil {
				t.Fatal(err)
			}
		})
		if err := action(s, kind); err == nil {
			t.Fatalf("%s: duplicate proof reported success", kind)
		}
		if p.daycap() != "50" || userRow(t, db)["status"] != "active" {
			t.Fatalf("%s: daycap=%s", kind, p.daycap())
		}
	}
}

func TestFailedCommitUnchangedSnapshotRestoresUnderFreshLock(t *testing.T) {
	for _, kind := range []string{"limits", "edit"} {
		db, s, p := legacy(t)
		makeActive(t, db)
		before := userRow(t, db)
		var observed []bool
		p.onLimits = func(n int) error {
			if n == 2 {
				observed = append(observed, lockedOutside(t, db))
			}
			return nil
		}
		failedCommit(s, nil)
		if err := action(s, kind); err == nil {
			t.Fatalf("%s: no error", kind)
		}
		if len(observed) != 1 || !observed[0] || !rowsEqual(userRow(t, db), before) || p.daycap() != "100" {
			t.Fatalf("%s: observed=%v daycap=%s", kind, observed, p.daycap())
		}
	}
}

func TestFailedHighCapCommitRestoresButPreservesLaterContactMetadata(t *testing.T) {
	for _, kind := range []string{"limits", "edit"} {
		db, s, p := legacy(t)
		makeActive(t, db)
		if _, err := db.Exec("INSERT INTO plans(id,name,duration_days,day_tokens,concurrency,models,created_at) VALUES(4,'High synthetic',30,200,2,'high/*',1000)"); err != nil {
			t.Fatal(err)
		}
		failedCommit(s, func() {
			if _, err := s.EditUser(ctx, 1, map[string]any{"email": "later@example.invalid", "ugroup": "all", "plan_id": int64(2)}, "second-admin"); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("UPDATE users SET password_hash='SYNTHETIC_UPDATED_HASH' WHERE id=1"); err != nil {
				t.Fatal(err)
			}
		})
		var err error
		if kind == "limits" {
			err = s.SetUserLimits(ctx, 1, map[string]any{"day_tokens": "200"}, "first-admin")
		} else {
			_, err = edit(s, 4, "first-admin")
		}
		if err == nil {
			t.Fatalf("%s: no error", kind)
		}
		u := userRow(t, db)
		if p.daycap() != "100" || strings.Join(p.models, " ") != "old/*" || u["status"] != "active" ||
			u["email"] != "later@example.invalid" || u["password_hash"] != "SYNTHETIC_UPDATED_HASH" {
			t.Fatalf("%s: %v daycap=%s models=%v", kind, u, p.daycap(), p.models)
		}
	}
}

func TestFailedHighCapCommitPreservesLaterPurePlanName(t *testing.T) {
	db, s, p := legacy(t)
	makeActive(t, db)
	failedCommit(s, func() {
		if _, err := db.Exec("UPDATE plans SET name='Renamed synthetic' WHERE id=2"); err != nil {
			t.Fatal(err)
		}
	})
	if err := s.SetUserLimits(ctx, 1, map[string]any{"day_tokens": "200"}, "first-admin"); err == nil {
		t.Fatal("no error")
	}
	var name string
	_ = db.QueryRow("SELECT name FROM plans WHERE id=2").Scan(&name)
	if p.daycap() != "100" || userRow(t, db)["status"] != "active" || name != "Renamed synthetic" {
		t.Fatalf("daycap=%s name=%s", p.daycap(), name)
	}
}

func TestFailedCommitDoesNotRestoreOrPauseLaterPlanModelPolicy(t *testing.T) {
	db, s, p := legacy(t)
	makeActive(t, db)
	failedCommit(s, func() {
		if _, _, err := s.SavePlan(ctx, map[string]any{"name": "Newer policy", "duration_days": "30", "day_tokens": "30",
			"models": "newer/*", "concurrency": "2"}, "second-admin", 2); err != nil {
			t.Fatal(err)
		}
	})
	if err := s.SetUserLimits(ctx, 1, map[string]any{"day_tokens": "200"}, "first-admin"); err == nil {
		t.Fatal("no error")
	}
	if p.daycap() != "30" || strings.Join(p.models, " ") != "newer/*" || userRow(t, db)["status"] != "active" {
		t.Fatalf("daycap=%s models=%v", p.daycap(), p.models)
	}
}

func TestFailedRecoveryAfterContactOnlyChangePausesWithoutRevertingMetadata(t *testing.T) {
	for _, kind := range []string{"limits", "edit"} {
		db, s, p := legacy(t)
		makeActive(t, db)
		p.onLimits = func(n int) error {
			if n > 1 {
				return &gateway.Error{Msg: "SYNTHETIC_RESTORE_FAILURE"}
			}
			return nil
		}
		failedCommit(s, func() {
			if _, err := s.EditUser(ctx, 1, map[string]any{"email": "later@example.invalid", "ugroup": "all", "plan_id": int64(2)}, "second-admin"); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("UPDATE users SET password_hash='SYNTHETIC_UPDATED_HASH' WHERE id=1"); err != nil {
				t.Fatal(err)
			}
		})
		err := action(s, kind)
		if err == nil || !strings.Contains(err.Error(), "账号已暂停") {
			t.Fatalf("%s: %v", kind, err)
		}
		u := userRow(t, db)
		if u["status"] != "suspended" || u["reason"] != "quota_sync_failed" || u["email"] != "later@example.invalid" ||
			u["password_hash"] != "SYNTHETIC_UPDATED_HASH" {
			t.Fatalf("%s: %v", kind, u)
		}
	}
}

func TestFailedHighCapRestoresSameNativeTargetAfterAccessMetadataChange(t *testing.T) {
	for _, kind := range []string{"limits", "edit"} {
		db, s, p := legacy(t)
		makeActive(t, db)
		if _, err := db.Exec("INSERT INTO plans(id,name,duration_days,day_tokens,concurrency,models,created_at) VALUES(4,'High synthetic',30,200,2,'high/*',1000)"); err != nil {
			t.Fatal(err)
		}
		failedCommit(s, func() {
			if _, err := s.EditUser(ctx, 1, map[string]any{"email": "later@example.invalid", "ugroup": "openai", "plan_id": int64(2)}, "second-admin"); err != nil {
				t.Fatal(err)
			}
		})
		var err error
		if kind == "limits" {
			err = s.SetUserLimits(ctx, 1, map[string]any{"day_tokens": "200"}, "first-admin")
		} else {
			_, err = edit(s, 4, "first-admin")
		}
		if err == nil {
			t.Fatalf("%s: no error", kind)
		}
		u := userRow(t, db)
		if p.daycap() != "100" || strings.Join(p.models, " ") != "old/*" || u["status"] != "active" || u["ugroup"] != "openai" {
			t.Fatalf("%s: %v daycap=%s", kind, u, p.daycap())
		}
	}
}

func TestPerpetualPlanChangesCannotLeaveFailedHighCap(t *testing.T) {
	for _, tc := range []struct {
		name, plan4, wantCap, wantModels string
	}{{"equivalent", "INSERT INTO plans(id,name,duration_days,day_tokens,concurrency,models,created_at) VALUES(4,'Equivalent synthetic',30,100,2,'old/*',1000)", "100", "old/*"},
		{"actual", "INSERT INTO plans(id,name,duration_days,day_tokens,concurrency,models,created_at) VALUES(4,'Changed synthetic',30,30,2,'newer/*',1000)", "30", "newer/*"}} {
		db, s, p := legacy(t)
		if _, err := db.Exec("UPDATE users SET status='active',expires_at=NULL WHERE id=1"); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(tc.plan4); err != nil {
			t.Fatal(err)
		}
		if err := s.ApplyPlan(ctx, 1); err != nil || p.daycap() != "100" {
			t.Fatal(err, p.daycap())
		}
		failedCommit(s, func() {
			if _, err := s.EditUser(ctx, 1, map[string]any{"email": "new@example.invalid", "ugroup": "openai", "plan_id": int64(4)}, "second-admin"); err != nil {
				t.Fatal(err)
			}
		})
		if err := s.SetUserLimits(ctx, 1, map[string]any{"day_tokens": "200"}, "first-admin"); err == nil {
			t.Fatalf("%s: no error", tc.name)
		}
		u := userRow(t, db)
		if u["plan_id"] != int64(4) || u["expires_at"] != nil || u["email"] != "new@example.invalid" || u["status"] != "active" ||
			p.daycap() != tc.wantCap || strings.Join(p.models, " ") != tc.wantModels {
			t.Fatalf("%s: %v daycap=%s models=%v", tc.name, u, p.daycap(), p.models)
		}
	}
}

func TestActivePerpetualPlanEditDispatchesNewNativePolicy(t *testing.T) {
	db, s, p := legacy(t)
	if _, err := db.Exec("UPDATE users SET status='active',expires_at=NULL WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	r, err := edit(s, 3, "first-admin")
	if err != nil || !r.GatewaySynced || p.daycap() != "50" || strings.Join(p.models, " ") != "other/*" {
		t.Fatal(r, err, p.daycap(), p.models)
	}
}

func TestInactiveOrExpiredPlanEditDoesNotDispatchNative(t *testing.T) {
	for _, tc := range []struct {
		status string
		expiry any
	}{{"active", int64(900)}, {"expired", nil}, {"suspended", int64(2000)}, {"invited", int64(2000)}} {
		db, s, p := legacy(t)
		if _, err := db.Exec("UPDATE users SET status=?,expires_at=? WHERE id=1", tc.status, tc.expiry); err != nil {
			t.Fatal(err)
		}
		r, err := edit(s, 3, "first-admin")
		u := userRow(t, db)
		if err != nil || r.GatewaySynced || u["plan_id"] != int64(3) || u["status"] != tc.status || !pyEq(u["expires_at"], tc.expiry) && !(u["expires_at"] == nil && tc.expiry == nil) || len(p.calls) != 0 {
			t.Fatalf("%v: %v %v %v %v", tc, r, err, u, p.calls)
		}
	}
}

// ---------------------------------------------------------------- quota safety + admin edit

func account(t *testing.T) (*sql.DB, *Store, *policy) {
	db := newDB(t,
		"INSERT INTO plans(id,name,duration_days,models,week_tokens,ssh_access,created_at) VALUES(1,'Claude',30,'claude/*',500,1,1000)",
		"INSERT INTO plans(id,name,duration_days,models,week_tokens,ssh_access,created_at) VALUES(2,'Codex',90,'codex/*',1000,1,1000)",
		"INSERT INTO users(id,username,email,status,plan_id,ugroup,expires_at,ssh_access,created_at) VALUES(1,'mockuser','old@example.invalid','active',1,'all',4600,1,1000)",
		"INSERT INTO gateway_keys(user_id,key_name,key_id,secret_enc,updated_at) VALUES(1,'mockuser','existing-key','MOCK_NO_DECRYPT',1000)")
	p := &policy{}
	return db, newStore(db, p), p
}

func TestInvalidValuesRejectedBeforeWrites(t *testing.T) {
	for _, tc := range []struct{ field, value string }{
		{"day_cost", "nan"}, {"day_cost", "inf"}, {"day_cost", "-inf"}, {"day_cost", "1e9999"}, {"day_cost", "1e9999999"}, {"day_cost", "garbage"},
		{"day_cost", "0.000001"}, {"day_cost", "0.001"}, {"day_cost", "1.001"},
		{"day_tokens", "1.5"}, {"day_tokens", "9223372036854775808"}, {"day_tokens", "inf"},
		{"day_tokens", "1.0000000000000000000000000000000001"}, {"day_cost", "0.0100000000000000000000000000000001"},
	} {
		db, s, p := account(t)
		before := userRow(t, db)
		err := s.SetUserLimits(ctx, 1, map[string]any{tc.field: tc.value}, "admin")
		if !IsUserError(err) || len(p.calls) != 0 || !rowsEqual(userRow(t, db), before) {
			t.Fatalf("%v: err=%v calls=%v", tc, err, p.calls)
		}
	}
}

func TestSyncFailureRestoresOldLimitsAndDatabase(t *testing.T) {
	db, s, p := account(t)
	before := userRow(t, db)
	p.onLimits = func(n int) error {
		if n == 1 {
			return &gateway.Error{Msg: "DO_NOT_ECHO"}
		}
		return nil
	}
	err := s.SetUserLimits(ctx, 1, map[string]any{"day_tokens": "7"}, "admin")
	if !IsUserError(err) || strings.Contains(err.Error(), "DO_NOT_ECHO") || !rowsEqual(userRow(t, db), before) || p.limitCall != 2 {
		t.Fatal(err, p.limitCall)
	}
	found := false
	for _, l := range p.limits {
		if l.Period == "week" && l.Tokens.String() == "500" {
			found = true
		}
	}
	if !found {
		t.Fatalf("old limits not restored: %v", p.limits)
	}
}

func TestSuccessfulLimitsKeepStatusAndStoreCents(t *testing.T) {
	db, s, _ := account(t)
	before := userRow(t, db)
	if err := s.SetUserLimits(ctx, 1, map[string]any{"day_tokens": "7", "day_cost": "0.01", "concurrency": "2"}, "admin"); err != nil {
		t.Fatal(err)
	}
	u := userRow(t, db)
	if u["day_tokens"] != int64(7) || u["day_cost"] != 0.01 || u["concurrency"] != int64(2) || u["status"] != before["status"] || !pyEq(u["expires_at"], before["expires_at"]) {
		t.Fatal(u)
	}
}

func TestExistingUserEditSyncsCodexPlanWithoutKeyOrExpiryChange(t *testing.T) {
	db, s, p := account(t)
	r, err := s.EditUser(ctx, 1, map[string]any{"email": "new@example.invalid", "plan_id": "2", "ugroup": "openai"}, "test-admin")
	u := userRow(t, db)
	if err != nil || !r.GatewaySynced || u["email"] != "new@example.invalid" || u["plan_id"] != int64(2) || u["ugroup"] != "openai" ||
		u["expires_at"] != int64(4600) || u["status"] != "active" || strings.Join(p.models, " ") != "codex/*" || p.calls[0] != "models" {
		t.Fatal(r, err, u, p.calls)
	}
	var key string
	_ = db.QueryRow("SELECT key_id FROM gateway_keys").Scan(&key)
	if key != "existing-key" {
		t.Fatal(key)
	}
}

func TestMetadataOnlyEditDoesNotTouchGateway(t *testing.T) {
	_, s, p := account(t)
	if _, err := s.EditUser(ctx, 1, map[string]any{"email": "new@example.invalid", "plan_id": int64(1), "ugroup": "all"}, "admin"); err != nil || len(p.calls) != 0 {
		t.Fatal(err, p.calls)
	}
}

func TestInvalidEditChangesNothing(t *testing.T) {
	for _, upd := range []map[string]any{{"email": "bad\r\nBcc: other@example.invalid"}, {"ugroup": "invalid"}, {"plan_id": "not-number"}, {"plan_id": "999"}} {
		db, s, p := account(t)
		form := map[string]any{"email": "old@example.invalid", "plan_id": int64(1), "ugroup": "all"}
		for k, v := range upd {
			form[k] = v
		}
		before := userRow(t, db)
		if _, err := s.EditUser(ctx, 1, form, "admin"); !IsUserError(err) || !rowsEqual(userRow(t, db), before) || len(p.calls) != 0 {
			t.Fatal(upd, err)
		}
	}
}

func TestIndividualLimitsSurvivePlanChange(t *testing.T) {
	db, s, p := account(t)
	if _, err := db.Exec("UPDATE users SET week_tokens=123 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EditUser(ctx, 1, map[string]any{"email": "", "plan_id": int64(2), "ugroup": "all"}, "admin"); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range p.limits {
		if l.Tokens != nil && l.Tokens.String() == "123" {
			found = true
		}
	}
	if userRow(t, db)["week_tokens"] != int64(123) || !found {
		t.Fatal(p.limits)
	}
}
