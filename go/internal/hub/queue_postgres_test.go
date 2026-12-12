package hub

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/storage"
	"openwises/platform/internal/storage/pgcompat"
)

// Explicitly opt-in and restricted to a dedicated acceptance/test database.
// These tests create only a random private schema and synthetic identities;
// production databases and provider credentials are not accepted as fixtures.
func queuePostgresWorld(t *testing.T) (*g5World, *QueueManagement) {
	t.Helper()
	dsn := os.Getenv("OPENWISES_TEST_QUEUE_PG_DSN")
	if dsn == "" {
		t.Skip("integration: set OPENWISES_TEST_QUEUE_PG_DSN to a dedicated test database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || !strings.Contains(strings.ToLower(cfg.Database), "test") && !strings.Contains(strings.ToLower(cfg.Database), "acceptance") {
		t.Fatal("a dedicated test/acceptance database is required")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("t_queue_%d", time.Now().UnixNano())
	admin, err := storage.OpenPostgresSQL(ctx, dsn, "")
	if err != nil {
		t.Fatal("dedicated queue database unavailable")
	}
	db, err := pgcompat.Open(ctx, dsn, schema)
	if err != nil {
		admin.Close()
		t.Fatal("queue PostgreSQL adapter unavailable")
	}
	t.Cleanup(func() {
		db.Close()
		_, err := admin.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`)
		admin.Close()
		if err != nil {
			t.Error("queue acceptance schema cleanup failed")
		}
	})
	now := int64(1700000000)
	fa := &fakeAccounts{db: db, now: now}
	execAll(t, db, `CREATE TABLE auth_audit(owner TEXT,kind TEXT,at INTEGER)`, `CREATE TABLE accounts(id TEXT PRIMARY KEY,verified INTEGER NOT NULL,disabled INTEGER NOT NULL,role TEXT NOT NULL)`, `INSERT INTO accounts VALUES('owner-1',1,0,'buyer')`)
	consent := true
	factory := func() (*sql.DB, error) { return pgcompat.Open(ctx, dsn, schema) }
	store, err := identity.NewStore(identity.StoreConfig{DB: factory, Now: fa.Now, Origin: "https://openwises.com", SiteID: testSiteID, RateKey: []byte("0123456789abcdef0123456789abcdef"), Profile: identity.InstanceProfile, RequireSiteConsent: &consent,
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) {
			row, err := c.QueryRow(`SELECT id,verified,disabled,role FROM accounts WHERE id=?`, uid)
			if err != nil || row == nil {
				return nil, err
			}
			if row.Int("verified") != 1 || row.Int("disabled") != 0 || row.Str("role") != "buyer" {
				return nil, nil
			}
			return &identity.Account{Subject: row.Str("id"), Status: "active", PasswordStamp: "stamp"}, nil
		},
		Audit: func(c *identity.Conn, event, device string, actor any) error {
			_, err := c.Exec(`INSERT INTO auth_audit VALUES(?,?,?)`, actor, event, fa.now)
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Initialize(); err != nil {
		t.Fatal(err)
	}
	service := &fakeService{store: store, owner: "owner-1", snapshot: &licensing.AuthoritySnapshot{Binding: licensing.Binding{InstanceID: "inst-1", OwnerID: "owner-1", OrderID: "order-1", LicenseID: "lic-1"}, Revision: 1, Status: "active", EntitlementEnd: now + 10000}}
	reports, err := NewNetworkReports(service, fa, true)
	if err != nil {
		t.Fatal(err)
	}
	execAll(t, db, `CREATE TABLE instance_registrations(issuer TEXT,site_id TEXT,instance_id TEXT,owner_id TEXT,order_id TEXT,license_id TEXT,device_id TEXT,binding_revision INTEGER)`)
	// Exercise two real SQL connections initializing the same old schema.
	var wg sync.WaitGroup
	errors := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); errors <- reports.Initialize() }()
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	seedQueue(t, db, "inst-1", 1, 1, "digest", "", now)
	q, err := NewQueueManagement(reports, &queueTestAccountPort{fa})
	if err != nil {
		t.Fatal(err)
	}
	return &g5World{db: db, fa: fa, now: now, reports: reports}, q
}

// A permanent failure (payload_invalid) parks; transient ones never do
// (queue_transient_test.go).
func TestQueuePostgresTerminalRecoveryAndRevocation(t *testing.T) {
	w, q := queuePostgresWorld(t)
	for i := int64(0); i < QueueAttemptLimit; i++ {
		w.fa.now = w.now + i*240
		queueReport(t, w, i+2)
		_, _, _, due, _, _ := queueValue(t, w)
		if due > w.fa.now {
			w.fa.now = due
		}
		jobs, err := w.reports.ClaimJobs(1)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("queue PostgreSQL claim %d failed", i)
		}
		jobs[0].FailureCode = "payload_invalid"
		if ok, err := w.reports.Finish(jobs[0], false); ok || err != nil {
			t.Fatalf("queue PostgreSQL finish %d failed", i)
		}
	}
	state, revision, attempts, next, lease, published := queueValue(t, w)
	if state != "dead" || attempts != 9 || next != QueueParkedUntil || lease != QueueParkedUntil || published != 0 {
		t.Fatal("PostgreSQL terminal state not persisted")
	}
	if _, err := q.Perform(t.Context(), "list", map[string]any{"state": "dead", "q": "inst-1", "offset": int64(0), "limit": int64(25)}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Perform(t.Context(), "action", map[string]any{"instance_id": "inst-1", "revision": revision, "action": "retry", "confirm": true}, "admin"); err != nil {
		t.Fatal(err)
	}
	jobs, err := w.reports.ClaimJobs(1)
	if err != nil || len(jobs) != 1 {
		t.Fatal("PostgreSQL redrive did not schedule")
	}
	execAll(t, w.db, `UPDATE accounts SET disabled=1 WHERE id='owner-1'`)
	if w.reports.JobCredentialsCurrent(jobs[0]) || w.reports.Visible("inst-1") {
		t.Fatal("disabled PostgreSQL owner retained task authority")
	}
	if ok, err := w.reports.Finish(jobs[0], true); ok || err != nil {
		t.Fatal("disabled PostgreSQL owner completion accepted")
	}
}
