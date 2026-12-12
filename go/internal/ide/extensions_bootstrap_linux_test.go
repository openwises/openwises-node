//go:build linux

package ide

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/ideextensions"
)

type bootstrapConfigureFunc func(context.Context, int64, string) error

func (f bootstrapConfigureFunc) ConfigureExisting(c context.Context, id int64, n string) error {
	return f(c, id, n)
}

// Reuses only accepted fixture construction: a genuinely built checked project
// worker and private SQLite/home. The worker run is recorded; no CLI installs.
func beforeRowFixture(t *testing.T) (*ExtensionBootstrap, *sql.DB, *int) {
	t.Helper()
	w, db, calls := extensionOwnedFixture(t)
	if _, e := db.Exec(`ALTER TABLE main.users ADD COLUMN ugroup TEXT NOT NULL DEFAULT 'all';DELETE FROM main.ide_access`); e != nil {
		t.Fatal(e)
	}
	b, e := NewExtensionBootstrap(w.service, db, &ExtensionWorkerOptions{Enabled: true, WorkerFile: w.worker, WorkerSHA256: hashExtension(t, w.worker), CodeServerSHA256: strings.Repeat("0", 64)})
	if e != nil {
		t.Fatal(e)
	}
	b.worker.lookup = w.lookup
	b.worker.run = w.run
	t.Cleanup(func() {
		if e := b.Close(); e != nil {
			t.Error(e)
		}
	})
	return b, db, calls
}
func bootstrapExec(t *testing.T, db *sql.DB, q string) {
	t.Helper()
	if _, e := db.Exec(q); e != nil {
		t.Fatal(e)
	}
}

func TestBeforeRowBootstrapOwnsCheckedWorkerAndHeldLock(t *testing.T) {
	b, db, calls := beforeRowFixture(t)
	nextCalls := 0
	next := bootstrapConfigureFunc(func(_ context.Context, id int64, name string) error {
		nextCalls++
		if id != 1 || name != "alice" || *calls != 1 {
			t.Fatal("configuration did not follow actual bound worker")
		}
		var n int
		if e := db.QueryRow(`SELECT COUNT(*) FROM main.ide_access`).Scan(&n); e != nil || n != 0 {
			t.Fatal("fabricated IDE row", e, n)
		}
		return nil
	})
	wrapper := &BootstrapConfigurer{Bootstrap: b, Next: &GroupConfigurer{DB: db, Claude: next, Codex: next}}
	unlock := b.worker.service.lock(1)
	done := make(chan error, 1)
	go func() { done <- wrapper.ConfigureExisting(context.Background(), 1, "alice") }()
	select {
	case e := <-done:
		unlock()
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		unlock()
		<-done
		t.Fatal("bootstrap reacquired Provisioner-held account lock")
	}
	if *calls != 1 || nextCalls != 2 {
		t.Fatal("missing group configuration", *calls, nextCalls)
	}
	var n int
	if e := db.QueryRow(`SELECT COUNT(*) FROM main.ide_access`).Scan(&n); e != nil || n != 0 {
		t.Fatal("bootstrap wrote IDE row", e, n)
	}
	// Accepted existing-row adapter remains strict on this same absent row.
	if out, e := b.worker.Install(context.Background(), 1); e == nil || out.Attempted || *calls != 1 {
		t.Fatal("old Install gate changed", out, e)
	}
	if e := b.Close(); e != nil {
		t.Fatal(e)
	}
	if e := db.QueryRow(`SELECT COUNT(*) FROM main.users`).Scan(&n); e != nil || n != 1 {
		t.Fatal("borrower closed account pool", e, n)
	}
}

func TestBeforeRowBootstrapQualificationAndDefaultOff(t *testing.T) {
	b, db, calls := beforeRowFixture(t)
	baseRun := b.worker.run
	for _, kind := range []string{"off", "serviceOff", "wrongName", "existingMalformedRow", "missingKey", "blankKey", "expired", "invited", "noSSH", "mainNotTemp", "tempIDEIgnored"} {
		t.Run(kind, func(t *testing.T) {
			bootstrapExec(t, db, `DROP TABLE IF EXISTS temp.users;DROP TABLE IF EXISTS temp.ide_access;DELETE FROM main.ide_access;UPDATE main.users SET status='active',expires_at=200,ssh_access=1,plan_id=NULL,ugroup='all';DELETE FROM main.gateway_keys;INSERT INTO main.gateway_keys VALUES(1,'synthetic-live-id')`)
			b.worker.enabled = true
			b.worker.service.Enabled = true
			b.worker.run = baseRun
			name := "alice"
			switch kind {
			case "off":
				b.worker.enabled = false
			case "serviceOff":
				b.worker.service.Enabled = false
			case "wrongName":
				name = "other"
			case "existingMalformedRow":
				bootstrapExec(t, db, `INSERT INTO main.ide_access VALUES(1,NULL,0)`)
			case "missingKey":
				bootstrapExec(t, db, `DELETE FROM main.gateway_keys`)
			case "blankKey":
				bootstrapExec(t, db, `UPDATE main.gateway_keys SET key_id='  '`)
			case "expired":
				bootstrapExec(t, db, `UPDATE main.users SET expires_at=100`)
			case "invited":
				bootstrapExec(t, db, `UPDATE main.users SET status='invited'`)
			case "noSSH":
				bootstrapExec(t, db, `UPDATE main.users SET ssh_access=0`)
			case "mainNotTemp":
				bootstrapExec(t, db, `UPDATE main.users SET status='suspended';CREATE TEMP TABLE users AS SELECT * FROM main.users;UPDATE temp.users SET status='active'`)
			case "tempIDEIgnored":
				bootstrapExec(t, db, `CREATE TEMP TABLE ide_access AS SELECT * FROM main.ide_access;INSERT INTO temp.ide_access VALUES(1,19001,0)`)
			}
			before := *calls
			out, e := b.PrepareBeforeRow(context.Background(), 1, name)
			if kind == "tempIDEIgnored" {
				if e != nil || !out.Attempted || *calls != before+1 {
					t.Fatal("fixed MAIN was shadowed", out, e)
				}
				return
			}
			if e == nil || out.Attempted || *calls != before {
				t.Fatal("negative gate reached worker", out, e, *calls-before)
			}
		})
	}
	if off, e := NewExtensionBootstrap(nil, nil, nil); e != nil {
		t.Fatal(e)
	} else if out, e := off.PrepareBeforeRow(context.Background(), 1, "alice"); !errors.Is(e, ErrDisabled) || out.Attempted {
		t.Fatal("OFF borrowed/ran", out, e)
	}
}

func TestBeforeRowBootstrapPartialFreshnessAndRequiredConfigurer(t *testing.T) {
	b, db, calls := beforeRowFixture(t)
	baseRun := b.worker.run
	baseHome := b.worker.lookup
	for _, kind := range []string{"missingNext", "partialNative", "workerUnknown", "lateKey", "lateIDE", "lateHome", "nextFailure", "afterNextRevoke"} {
		t.Run(kind, func(t *testing.T) {
			bootstrapExec(t, db, `DELETE FROM main.ide_access;UPDATE main.users SET status='active';UPDATE main.gateway_keys SET key_id='synthetic-live-id'`)
			b.worker.run = baseRun
			b.worker.lookup = baseHome
			nextCalls := 0
			failure := errors.New("recorded downstream native refusal")
			next := bootstrapConfigureFunc(func(context.Context, int64, string) error {
				nextCalls++
				if kind == "nextFailure" {
					return failure
				}
				if kind == "afterNextRevoke" {
					bootstrapExec(t, db, `UPDATE main.users SET status='suspended'`)
				}
				return nil
			})
			wrapper := &BootstrapConfigurer{Bootstrap: b, Next: next}
			if kind == "missingNext" {
				wrapper.Next = nil
			}
			b.worker.run = func(c context.Context, f, a, s *os.File, h ManagedHome, r extensionRequest) (ideextensions.InstallResult, error) {
				v, e := baseRun(c, f, a, s, h, r)
				switch kind {
				case "partialNative":
					v.Complete = false
					v.Failed = []string{ideextensions.CodexExtensionID}
				case "workerUnknown":
					return v, errors.New("recorded transport loss")
				case "lateKey":
					bootstrapExec(t, db, `UPDATE main.gateway_keys SET key_id='synthetic-other-id'`)
				case "lateIDE":
					bootstrapExec(t, db, `INSERT INTO main.ide_access VALUES(1,19001,0)`)
				case "lateHome":
					b.worker.lookup = func(n string) (ManagedHome, error) { v, e := baseHome(n); v.GID++; return v, e }
				}
				return v, e
			}
			before := *calls
			e := wrapper.ConfigureExisting(context.Background(), 1, "alice")
			if e == nil {
				t.Fatal("negative result became configured")
			}
			if kind == "missingNext" {
				if *calls != before || nextCalls != 0 {
					t.Fatal("nil dependency invoked worker")
				}
				return
			}
			if *calls != before+1 {
				t.Fatal("bound worker not reached")
			}
			if kind == "nextFailure" || kind == "afterNextRevoke" {
				if nextCalls != 1 {
					t.Fatal("real downstream not reached")
				}
			} else if nextCalls != 0 {
				t.Fatal("refused worker promoted to native proof")
			}
			if kind == "nextFailure" && !errors.Is(e, failure) {
				t.Fatal("lost downstream refusal")
			}
		})
	}
}

func TestBeforeRowBootstrapBusyAndOwnedCancellation(t *testing.T) {
	b, _, _ := beforeRowFixture(t)
	entered := make(chan struct{})
	b.worker.run = func(c context.Context, _, _, _ *os.File, _ ManagedHome, _ extensionRequest) (ideextensions.InstallResult, error) {
		close(entered)
		<-c.Done()
		return ideextensions.InstallResult{}, c.Err()
	}
	done := make(chan ExtensionWorkerResult, 1)
	go func() {
		v, e := b.PrepareBeforeRow(context.Background(), 1, "alice")
		if !errors.Is(e, ErrExtensionsWorker) {
			t.Error("cancellation became success", e)
		}
		done <- v
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("worker not entered")
	}
	if out, e := b.PrepareBeforeRow(context.Background(), 1, "alice"); !errors.Is(e, ErrExtensionsBusy) || out.Attempted {
		t.Fatal("overlapping bootstrap", out, e)
	}
	if e := b.Close(); e != nil {
		t.Fatal(e)
	}
	select {
	case out := <-done:
		if !out.Attempted || !out.OutcomeUnknown {
			t.Fatal("unknown canceled effect lost", out)
		}
	case <-time.After(time.Second):
		t.Fatal("owned run not joined")
	}
	if e := b.Close(); e != nil {
		t.Fatal("repeat Close", e)
	}
}
