package ops

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

type gatewayFunc func(context.Context, int64, string) error

func (f gatewayFunc) RemoveKey(c context.Context, id int64, key string) error { return f(c, id, key) }

type accountFunc func(context.Context, int64, string) error

func (f accountFunc) LockUser(c context.Context, id int64, name string) error { return f(c, id, name) }

type ideFunc func(context.Context, int64) error

func (f ideFunc) StopExplicit(c context.Context, id int64) error { return f(c, id) }

func fixture(t *testing.T) (*Enforcer, *[]string) {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	_, err = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,reason TEXT NOT NULL DEFAULT '',expires_at INTEGER,plan_id INTEGER,ssh_access INTEGER);
CREATE TABLE plans(id INTEGER PRIMARY KEY,ssh_access INTEGER);
CREATE TABLE gateway_keys(user_id INTEGER PRIMARY KEY,key_id TEXT,updated_at INTEGER);
CREATE TABLE ide_access(user_id INTEGER PRIMARY KEY,port INTEGER);
CREATE TABLE audit_log(id INTEGER PRIMARY KEY,actor TEXT,action TEXT,target TEXT,detail TEXT,created_at INTEGER);
INSERT INTO plans VALUES(1,1);
INSERT INTO users VALUES(1,'alice','active','',99,1,0);
INSERT INTO gateway_keys VALUES(1,'key-alice',0);
INSERT INTO ide_access VALUES(1,10001);`)
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	e := &Enforcer{DB: db, Now: func() time.Time { return time.Unix(100, 0) }}
	e.Gateway = gatewayFunc(func(_ context.Context, id int64, key string) error {
		if id != 1 || key != "key-alice" {
			t.Fatalf("wrong key binding: %d %q", id, key)
		}
		var state string
		if err := db.QueryRow(`SELECT status FROM users WHERE id=1`).Scan(&state); err != nil || state == "active" {
			t.Fatalf("local denial not committed: %q %v", state, err)
		}
		events = append(events, "remove")
		return nil
	})
	e.Accounts = accountFunc(func(_ context.Context, id int64, name string) error {
		if id != 1 || name != "alice" {
			t.Fatal("wrong account")
		}
		events = append(events, "lock")
		return nil
	})
	e.IDE = ideFunc(func(_ context.Context, id int64) error {
		if id != 1 {
			t.Fatal("wrong IDE")
		}
		events = append(events, "stop")
		return nil
	})
	return e, &events
}
func exec(t *testing.T, e *Enforcer, query string, args ...any) {
	t.Helper()
	if _, err := e.DB.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}
func status(t *testing.T, e *Enforcer) string {
	t.Helper()
	var s string
	if err := e.DB.QueryRow(`SELECT status FROM users WHERE id=1`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestExpiryActualSQLCutoffAndNoDuplicateAudit(t *testing.T) {
	e, events := fixture(t)
	out, err := e.ExpireDue(context.Background())
	if err != nil || len(out) != 1 || out[0].Err != nil || !out[0].Result.Complete {
		t.Fatalf("%+v %v", out, err)
	}
	if !reflect.DeepEqual(*events, []string{"remove", "lock", "stop"}) {
		t.Fatal(*events)
	}
	if status(t, e) != "expired" {
		t.Fatal("not expired")
	}
	var key sql.NullString
	var count int
	if err = e.DB.QueryRow(`SELECT key_id FROM gateway_keys WHERE user_id=1`).Scan(&key); err != nil || key.Valid {
		t.Fatal(key, err)
	}
	if err = e.DB.QueryRow(`SELECT count(*) FROM audit_log WHERE action='user.expire' AND actor='system' AND target='alice'`).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	out, err = e.ExpireDue(context.Background())
	if err != nil || len(out) != 0 || len(*events) != 3 {
		t.Fatal(out, err, *events)
	}
	if out, err = e.ReassertRemoved(context.Background()); err != nil || len(out) != 0 {
		t.Fatal(out, err)
	}
}
func TestSuspendAndExplicitReassertKeepsUnknownKeyAndContinuesCleanup(t *testing.T) {
	e, events := fixture(t)
	calls := 0
	e.Gateway = gatewayFunc(func(context.Context, int64, string) error { calls++; return errors.New("synthetic unknown") })
	r, err := e.Suspend(context.Background(), 1, "manual pause", "admin")
	if !errors.Is(err, ErrGatewayUnknown) || r.Complete || !r.MarkedInactive || !r.SSHLocked || !r.IDEStopped || calls != 1 {
		t.Fatal(r, err, calls)
	}
	if status(t, e) != "suspended" || !reflect.DeepEqual(*events, []string{"lock", "stop"}) {
		t.Fatal(status(t, e), *events)
	}
	var key string
	e.DB.QueryRow(`SELECT key_id FROM gateway_keys WHERE user_id=1`).Scan(&key)
	if key != "key-alice" {
		t.Fatal(key)
	}
	e.Gateway = gatewayFunc(func(context.Context, int64, string) error { calls++; return nil })
	out, err := e.ReassertRemoved(context.Background())
	if err != nil || len(out) != 1 || out[0].Err != nil || !out[0].Result.Complete || calls != 2 {
		t.Fatal(out, err, calls)
	}
	var audits int
	e.DB.QueryRow(`SELECT count(*) FROM audit_log`).Scan(&audits)
	if audits != 1 {
		t.Fatal("duplicate transition audit", audits)
	}
}
func TestFreshBindingNeverClearsReplacementOrLocksRenamedUser(t *testing.T) {
	for _, change := range []string{`UPDATE gateway_keys SET key_id='replacement' WHERE user_id=1`, `UPDATE users SET username='bobby',status='active',expires_at=900 WHERE id=1`} {
		t.Run(change, func(t *testing.T) {
			e, events := fixture(t)
			e.Gateway = gatewayFunc(func(context.Context, int64, string) error { exec(t, e, change); return nil })
			r, err := e.Suspend(context.Background(), 1, "pause", "admin")
			if !errors.Is(err, ErrBindingChanged) || !r.KeyRemoved || r.Complete || len(*events) != 0 {
				t.Fatal(r, err, *events)
			}
			var key string
			if err = e.DB.QueryRow(`SELECT key_id FROM gateway_keys WHERE user_id=1`).Scan(&key); err != nil || key == "" {
				t.Fatal(key, err)
			}
		})
	}
}
func TestMissingAdaptersFailBeforeWritesAndInvitedCannotSuspend(t *testing.T) {
	for _, adapter := range []string{"gateway", "accounts", "ide"} {
		t.Run(adapter, func(t *testing.T) {
			e, events := fixture(t)
			switch adapter {
			case "gateway":
				e.Gateway = nil
			case "accounts":
				e.Accounts = nil
			case "ide":
				e.IDE = nil
			}
			_, err := e.Suspend(context.Background(), 1, "", "admin")
			if !errors.Is(err, ErrUnavailable) || status(t, e) != "active" || len(*events) != 0 {
				t.Fatal(err, status(t, e), *events)
			}
		})
	}
	e, events := fixture(t)
	exec(t, e, `UPDATE users SET status='invited'`)
	if _, err := e.Suspend(context.Background(), 1, "", "admin"); !errors.Is(err, ErrInvited) || len(*events) != 0 {
		t.Fatal(err)
	}
}
func TestBatchContinuesWithoutTouchingUnexpiredOrNullExpiry(t *testing.T) {
	e, events := fixture(t)
	exec(t, e, `INSERT INTO users VALUES(2,'bobby','active','',98,NULL,0);INSERT INTO users VALUES(3,'carol','active','',200,NULL,0);INSERT INTO users VALUES(4,'david','active','',NULL,NULL,0);`)
	e.Gateway = gatewayFunc(func(context.Context, int64, string) error { return errors.New("unknown") })
	out, err := e.ExpireDue(context.Background())
	if err != nil || len(out) != 2 || !errors.Is(out[0].Err, ErrGatewayUnknown) || out[1].Err != nil || !out[1].Result.Complete {
		t.Fatal(out, err)
	}
	var state string
	e.DB.QueryRow(`SELECT status FROM users WHERE id=2`).Scan(&state)
	if state != "expired" {
		t.Fatal(state)
	}
	e.DB.QueryRow(`SELECT status FROM users WHERE id=3`).Scan(&state)
	if state != "active" {
		t.Fatal(state)
	}
	e.DB.QueryRow(`SELECT status FROM users WHERE id=4`).Scan(&state)
	if state != "active" {
		t.Fatal(state)
	}
	if !reflect.DeepEqual(*events, []string{"lock", "stop"}) {
		t.Fatal(*events)
	}
}
func TestFailedAuditRollsBackBeforeAnyExternalOperation(t *testing.T) {
	e, events := fixture(t)
	exec(t, e, `CREATE TRIGGER reject_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'synthetic audit failure');END;`)
	r, err := e.Suspend(context.Background(), 1, "", "admin")
	if err == nil || r.MarkedInactive || status(t, e) != "active" || len(*events) != 0 {
		t.Fatal(r, err, *events)
	}
}
func TestIDEStillStopsWhenSSHLockFailsAndNoErrorDetailsPersist(t *testing.T) {
	e, events := fixture(t)
	e.Accounts = accountFunc(func(context.Context, int64, string) error { return errors.New("synthetic-private-error") })
	r, err := e.Suspend(context.Background(), 1, "manual", "admin")
	if !errors.Is(err, ErrAccountUnknown) || !r.IDEStopped || r.Complete || !reflect.DeepEqual(*events, []string{"remove", "stop"}) {
		t.Fatal(r, err, *events)
	}
	var detail string
	e.DB.QueryRow(`SELECT detail FROM audit_log`).Scan(&detail)
	if detail != "manual" {
		t.Fatal(detail)
	}
}
