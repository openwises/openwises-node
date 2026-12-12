package hub

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/identity"
)

type queueTestAccountPort struct{ *fakeAccounts }

func (*queueTestAccountPort) PlaneName() string { return "customer" }
func queueWorld(t *testing.T) (*g5World, *QueueManagement) {
	t.Helper()
	w := newG5World(t)
	seedQueue(t, w.db, "inst-1", 1, 1, "digest", "", w.now)
	q, err := NewQueueManagement(w.reports, &queueTestAccountPort{w.fa})
	if err != nil {
		t.Fatal(err)
	}
	return w, q
}
func queueValue(t *testing.T, w *g5World) (state string, revision, attempts, next, lease, published int64) {
	t.Helper()
	err := w.db.QueryRow(`SELECT queue_state,queue_revision,attempts,next_at,lease_until,published_sequence FROM instance_network_queue WHERE instance_id='inst-1'`).Scan(&state, &revision, &attempts, &next, &lease, &published)
	if err != nil {
		t.Fatal(err)
	}
	return
}
func queueReport(t *testing.T, w *g5World, sequence int64) {
	t.Helper()
	err := w.reports.Service.Store().WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		return w.reports.storeReportInTx(c, "inst-1", "owner-1", "dev-1", sequence, w.fa.now, `["8.8.8.8"]`, "digest")
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A permanent failure (here payload_invalid) still stops the task after
// nine attempts, and neither a fresh report nor normal consent revives it.
func TestQueuePermanentFailureStopsAcrossFreshReports(t *testing.T) {
	w, q := queueWorld(t)
	for i := int64(0); i < QueueAttemptLimit; i++ {
		w.fa.now = w.now + i*240
		queueReport(t, w, i+2)
		_, _, _, due, _, _ := queueValue(t, w)
		if due > w.fa.now {
			w.fa.now = due
		}
		jobs, err := w.reports.ClaimJobs(1)
		if err != nil || len(jobs) != 1 || !jobs[0].Allowed {
			t.Fatalf("attempt %d claim=%d err=%v", i, len(jobs), err)
		}
		jobs[0].FailureCode = "payload_invalid"
		if ok, err := w.reports.Finish(jobs[0], false); ok || err != nil {
			t.Fatalf("finish %d: %t %v", i, ok, err)
		}
	}
	state, revision, attempts, next, lease, published := queueValue(t, w)
	if state != "dead" || attempts != 9 || next != QueueParkedUntil || lease != QueueParkedUntil || published != 0 {
		t.Fatalf("terminal state=%s attempts=%d next=%d lease=%d published=%d", state, attempts, next, lease, published)
	}
	queueReport(t, w, 50)
	if _, err := w.reports.Consent("session", "origin", "csrf", "inst-1", true); err != nil {
		t.Fatal(err)
	}
	state, after, attempts, _, lease, _ := queueValue(t, w)
	if state != "dead" || attempts != 9 || after <= revision || lease != QueueParkedUntil {
		t.Fatal("fresh report or normal consent revived exhausted work")
	}
	// Exact legacy write pattern: an older binary does not know queue_state.
	execAll(t, w.db, `UPDATE instance_network_queue SET next_at=0,attempts=0 WHERE instance_id='inst-1'`)
	var oldClaim int
	if err := w.db.QueryRow(`SELECT count(*) FROM instance_network_queue WHERE next_at<=? AND lease_until<=?`, w.fa.now, w.fa.now).Scan(&oldClaim); err != nil || oldClaim != 0 {
		t.Fatal("old worker can claim terminal work")
	}
	for i := 0; i < 3; i++ {
		w.fa.now += 1000
		jobs, err := w.reports.ClaimJobs(25)
		if err != nil || len(jobs) != 0 {
			t.Fatal("terminal task automatically retried")
		}
	}
	if w.reports.Visible("inst-1") {
		t.Fatal("terminal task remained publicly visible")
	}
	payload := map[string]any{"state": "dead", "q": "inst-1", "offset": int64(0), "limit": int64(25)}
	result, err := q.Perform(t.Context(), "list", payload, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adminpages.ParseNodeTaskResult(result, payload); err != nil {
		t.Fatal(err)
	}
}
func TestQueueLeaseExpiryAndSupersededCompletion(t *testing.T) {
	for _, superseded := range []bool{false, true} {
		t.Run(map[bool]string{false: "expired", true: "new-report"}[superseded], func(t *testing.T) {
			w, _ := queueWorld(t)
			jobs, err := w.reports.ClaimJobs(1)
			if err != nil || len(jobs) != 1 {
				t.Fatal(err)
			}
			old := jobs[0]
			if superseded {
				queueReport(t, w, 2)
			} else {
				w.fa.now += 31
			}
			if ok, err := w.reports.Finish(old, true); ok || err != nil {
				t.Fatal("obsolete completion accepted")
			}
			if superseded {
				w.fa.now += 31
			}
			current, err := w.reports.ClaimJobs(1)
			if err != nil || len(current) != 1 || current[0].Lease == old.Lease || current[0].Attempts != 1 {
				t.Fatalf("expired lease not counted: %+v %v", current, err)
			}
			if ok, err := w.reports.Finish(old, false); ok || err != nil {
				t.Fatal("old completion changed new lease")
			}
			if !w.reports.JobCurrent(current[0]) {
				t.Fatal("new lease lost")
			}
			if ok, err := w.reports.Finish(current[0], true); !ok || err != nil {
				t.Fatalf("new valid completion rejected: %v", err)
			}
			state, _, attempts, _, _, published := queueValue(t, w)
			if state != "ready" || attempts != 0 || published != current[0].Sequence {
				t.Fatal("successful current job did not reset failure budget")
			}
		})
	}
}

// An expired lease (worker crash) is transient: it counts attempts but
// never stops the task (2026-11-28: transient errors never dead-park).
func TestQueueExpiredWorkersNeverStop(t *testing.T) {
	w, _ := queueWorld(t)
	for i := int64(0); i < QueueAttemptLimit+3; i++ {
		jobs, err := w.reports.ClaimJobs(1)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("claim %d: %d %v", i, len(jobs), err)
		}
		w.fa.now += 31
	}
	state, _, attempts, next, _, _ := queueValue(t, w)
	if state != "ready" || attempts != QueueAttemptLimit+2 || next == QueueParkedUntil {
		t.Fatalf("expired work parked: %s %d %d", state, attempts, next)
	}
}
func TestQueueStopRetryCASAuditAndPublicationFence(t *testing.T) {
	w, q := queueWorld(t)
	jobs, err := w.reports.ClaimJobs(1)
	if err != nil {
		t.Fatal(err)
	}
	_, revision, _, _, _, _ := queueValue(t, w)
	action := func(a string, r int64) (map[string]any, error) {
		return q.Perform(t.Context(), "action", map[string]any{"instance_id": "inst-1", "revision": r, "action": a, "confirm": true}, "admin")
	}
	if _, err := action("stop", revision); err != nil {
		t.Fatal(err)
	}
	if ok, err := w.reports.Finish(jobs[0], true); ok || err != nil {
		t.Fatal("stopped in-flight job published")
	}
	queueReport(t, w, 2)
	state, current, _, next, lease, published := queueValue(t, w)
	if state != "stopped" || next != QueueParkedUntil || lease != QueueParkedUntil || published != 0 {
		t.Fatal("report revived stopped task")
	}
	if _, err := action("retry", revision); err == nil {
		t.Fatal("stale administrator revision accepted")
	}
	if _, err := action("retry", current); err != nil {
		t.Fatal(err)
	}
	if w.reports.Visible("inst-1") {
		t.Fatal("retry published without new provider proof")
	}
	if _, err := action("retry", current); err == nil {
		t.Fatal("replayed action accepted twice")
	}
	var audits int
	if err := w.db.QueryRow(`SELECT count(*) FROM instance_network_queue_audit`).Scan(&audits); err != nil || audits != 2 {
		t.Fatal("action audit missing or duplicated")
	}
	jobs, err = w.reports.ClaimJobs(1)
	if err != nil || len(jobs) != 1 {
		t.Fatal(err)
	}
	if ok, err := w.reports.Finish(jobs[0], true); !ok || err != nil || !w.reports.Visible("inst-1") {
		t.Fatalf("restored valid task did not republish: %v", err)
	}
}
func TestQueueActionsRollbackWhenAuditFails(t *testing.T) {
	w, q := queueWorld(t)
	_, revision, _, _, _, _ := queueValue(t, w)
	w.reports.Service.Store().ManagementAudit = func(*identity.Conn, string, string, any) error { return errors.New("injected audit unavailable") }
	_, err := q.Perform(t.Context(), "action", map[string]any{"instance_id": "inst-1", "revision": revision, "action": "stop", "confirm": true}, "admin")
	if err == nil {
		t.Fatal("audit failure ignored")
	}
	state, after, _, _, _, _ := queueValue(t, w)
	if state != "ready" || after != revision {
		t.Fatal("unaudited state committed")
	}
	var count int
	if err := w.db.QueryRow(`SELECT count(*) FROM instance_network_queue_audit`).Scan(&count); err != nil || count != 0 {
		t.Fatal("partial audit committed")
	}
}
func TestQueueRecoveryRequiresCurrentAuthorityAndFreshness(t *testing.T) {
	cases := []struct {
		name, sql string
		mutate    func(*g5World)
	}{
		{"withdrawn-consent", `UPDATE instance_network_policy SET allowed=0`, nil},
		{"policy-owner", `UPDATE instance_network_policy SET owner_id='different'`, nil},
		{"policy-device", `UPDATE instance_network_policy SET device_id='different'`, nil},
		{"registration-owner", `UPDATE instance_registrations SET owner_id='different'`, nil},
		{"registration-order", `UPDATE instance_registrations SET order_id='different'`, nil},
		{"registration-license", `UPDATE instance_registrations SET license_id='different'`, nil},
		{"registration-device", `UPDATE instance_registrations SET device_id='different'`, nil},
		{"authority-revoked", "", func(w *g5World) { w.reports.Service.(*fakeService).snapshot.Status = "revoked" }},
		{"authority-expired", "", func(w *g5World) { w.reports.Service.(*fakeService).snapshot.EntitlementEnd = w.fa.now }},
		{"authority-rollback", "", func(w *g5World) { w.reports.Service.(*fakeService).snapshot.Revision = 0 }},
		{"authority-owner", "", func(w *g5World) { w.reports.Service.(*fakeService).snapshot.Binding.OwnerID = "different" }},
		{"revoked-device", `UPDATE instance_identity_devices SET revoked_at=1`, nil},
		{"expired-device", `UPDATE instance_identity_devices SET expires_at=1`, nil},
		{"unactivated-device", `UPDATE instance_identity_devices SET activated_at=NULL`, nil},
		{"device-owner", `UPDATE instance_identity_devices SET user_id='different'`, nil},
		{"device-subject", `UPDATE instance_identity_devices SET subject='different'`, nil},
		{"password-stamp", `UPDATE instance_identity_devices SET stamp='old-stamp'`, nil},
		{"disabled-owner", "", func(w *g5World) {
			w.reports.Service.Store().LoadAccount = func(*identity.Conn, any) (*identity.Account, error) { return nil, nil }
		}},
		{"stale-report", "", func(w *g5World) { w.fa.now += FreshnessWindow + 1 }},
		{"future-report", `UPDATE instance_network_queue SET seen_at=253402300000`, nil},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			w, q := queueWorld(t)
			_, revision, _, _, _, _ := queueValue(t, w)
			if _, err := q.Perform(t.Context(), "action", map[string]any{"instance_id": "inst-1", "revision": revision, "action": "stop", "confirm": true}, "admin"); err != nil {
				t.Fatal(err)
			}
			_, revision, _, _, _, _ = queueValue(t, w)
			if tt.sql != "" {
				execAll(t, w.db, tt.sql)
			}
			if tt.mutate != nil {
				tt.mutate(w)
			}
			if _, err := q.Perform(t.Context(), "action", map[string]any{"instance_id": "inst-1", "revision": revision, "action": "retry", "confirm": true}, "admin"); err == nil {
				t.Fatal("invalid current authorization restored")
			}
			state, after, _, _, _, _ := queueValue(t, w)
			if state != "stopped" || after != revision {
				t.Fatal("rejected recovery changed task")
			}
		})
	}
}
func TestQueueConcurrentClaimAndActionAreSingleWinner(t *testing.T) {
	w, q := queueWorld(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	jobs := []*Job{}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			batch, _ := w.reports.ClaimJobs(1)
			mu.Lock()
			jobs = append(jobs, batch...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(jobs) != 1 {
		t.Fatalf("concurrent workers claimed %d jobs", len(jobs))
	}
	_, revision, _, _, _, _ := queueValue(t, w)
	winners := 0
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := q.Perform(t.Context(), "action", map[string]any{"instance_id": "inst-1", "revision": revision, "action": "stop", "confirm": true}, "admin")
			if err == nil {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("administrator winners=%d", winners)
	}
	var audits int
	if err := w.db.QueryRow(`SELECT count(*) FROM instance_network_queue_audit`).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("concurrent action audit duplicated")
	}
}
func TestQueueMigrationPreservesTerminalJobsOnRepeatedInitialize(t *testing.T) {
	w, _ := queueWorld(t)
	execAll(t, w.db, `UPDATE instance_network_queue SET attempts=9,published_sequence=1,published_digest='digest'`)
	if err := w.reports.Initialize(); err != nil {
		t.Fatal(err)
	}
	state, revision, attempts, next, lease, published := queueValue(t, w)
	if state != "dead" || attempts != 9 || next != QueueParkedUntil || lease != QueueParkedUntil || published != 0 {
		t.Fatal("legacy exhausted row not migrated")
	}
	if err := w.reports.Initialize(); err != nil {
		t.Fatal(err)
	}
	_, after, _, _, _, _ := queueValue(t, w)
	if after != revision {
		t.Fatal("repeated initialize mutated terminal generation")
	}
	var stored string
	if err := w.db.QueryRow(`SELECT last_failure FROM instance_network_queue WHERE instance_id='inst-1'`).Scan(&stored); err != nil || strings.Contains(stored, "digest") {
		t.Fatal("unsafe failure detail persisted")
	}
}

func TestQueueChangedPasswordBlocksClaimVisibilityAndRecovery(t *testing.T) {
	w, q := queueWorld(t)
	jobs, err := w.reports.ClaimJobs(1)
	if err != nil || len(jobs) != 1 {
		t.Fatal(err)
	}
	if ok, err := w.reports.Finish(jobs[0], true); !ok || err != nil || !w.reports.Visible("inst-1") {
		t.Fatal("valid fixture did not publish")
	}
	execAll(t, w.db, `UPDATE instance_identity_devices SET stamp='previous-password-stamp'`)
	if w.reports.Visible("inst-1") {
		t.Fatal("changed credential remained publicly visible")
	}
	w.fa.now += 31
	jobs, err = w.reports.ClaimJobs(1)
	if err != nil || len(jobs) != 1 || jobs[0].CredentialsAllowed {
		t.Fatal("revoked identity retained worker authority")
	}
	if ok, err := w.reports.Finish(jobs[0], true); ok || err != nil {
		t.Fatal("revoked identity completion accepted")
	}
	_, revision, _, _, _, _ := queueValue(t, w)
	if _, err := q.Perform(t.Context(), "action", map[string]any{"instance_id": "inst-1", "revision": revision, "action": "stop", "confirm": true}, "admin"); err != nil {
		t.Fatal(err)
	}
	_, revision, _, _, _, _ = queueValue(t, w)
	if _, err := q.Perform(t.Context(), "action", map[string]any{"instance_id": "inst-1", "revision": revision, "action": "retry", "confirm": true}, "admin"); err == nil {
		t.Fatal("changed password identity was restored")
	}
}
func TestQueueLostCASCannotClaimOrReportPublication(t *testing.T) {
	t.Run("claim", func(t *testing.T) {
		w, _ := queueWorld(t)
		execAll(t, w.db, `CREATE TRIGGER reject_queue_claim BEFORE UPDATE ON instance_network_queue WHEN NEW.lease IS NOT NULL BEGIN SELECT RAISE(IGNORE); END`)
		jobs, err := w.reports.ClaimJobs(1)
		if err == nil || len(jobs) != 0 {
			t.Fatal("unconfirmed queue lease was returned")
		}
	})
	t.Run("finish", func(t *testing.T) {
		w, _ := queueWorld(t)
		jobs, err := w.reports.ClaimJobs(1)
		if err != nil || len(jobs) != 1 {
			t.Fatal(err)
		}
		execAll(t, w.db, `CREATE TRIGGER reject_queue_finish BEFORE UPDATE ON instance_network_queue WHEN NEW.lease IS NULL BEGIN SELECT RAISE(IGNORE); END`)
		ok, err := w.reports.Finish(jobs[0], true)
		if err == nil || ok {
			t.Fatal("unconfirmed queue completion was reported as published")
		}
		if w.reports.Visible("inst-1") {
			t.Fatal("lost completion became visible")
		}
	})
}
func TestQueueInitializesExistingPreTerminalSchema(t *testing.T) {
	w, _ := queueWorld(t)
	execAll(t, w.db, `DROP TABLE instance_network_queue`, `DROP TABLE instance_network_queue_audit`,
		`CREATE TABLE instance_network_queue(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,device_id TEXT NOT NULL,sequence INTEGER NOT NULL,seen_at INTEGER NOT NULL,payload TEXT NOT NULL,digest TEXT NOT NULL,published_sequence INTEGER NOT NULL DEFAULT 0,next_at INTEGER NOT NULL DEFAULT 0,attempts INTEGER NOT NULL DEFAULT 0,lease TEXT,lease_until INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO instance_network_queue VALUES('inst-1','owner-1','dev-1',1,1700000000,'[]','digest',1,0,9,NULL,0)`)
	if err := w.reports.Initialize(); err != nil {
		t.Fatal(err)
	}
	state, _, attempts, next, lease, published := queueValue(t, w)
	if state != "dead" || attempts != 9 || next != QueueParkedUntil || lease != QueueParkedUntil || published != 0 {
		t.Fatal("old schema did not migrate fail-closed")
	}
	if err := w.reports.Initialize(); err != nil {
		t.Fatal(err)
	}
}

func TestQueueIdentityChangedAfterClaimCannotReachProvider(t *testing.T) {
	for _, kind := range []string{"password", "disabled"} {
		t.Run(kind, func(t *testing.T) {
			w, _ := queueWorld(t)
			jobs, err := w.reports.ClaimJobs(1)
			if err != nil || len(jobs) != 1 || !jobs[0].CredentialsAllowed {
				t.Fatal("invalid initial claim")
			}
			if kind == "password" {
				execAll(t, w.db, `UPDATE instance_identity_devices SET stamp='old-password-stamp'`)
			} else {
				w.reports.Service.Store().LoadAccount = func(*identity.Conn, any) (*identity.Account, error) { return nil, nil }
			}
			scheduler := w.sched(t, &g5Registry{}, &g5Tunnel{}, nil)
			if scheduler.process(jobs[0]) {
				t.Fatal("changed identity published")
			}
			log := strings.Join(w.log, ",")
			if strings.Contains(log, "enroll:") || strings.Contains(log, "reconcile:") || strings.Contains(log, "tunnel.suspend:") {
				t.Fatalf("identity denial expanded provider side effects: %s", log)
			}
			if !strings.Contains(log, "publisher.withdraw:") {
				t.Fatal("identity denial did not withdraw listing")
			}
		})
	}
}

func TestQueueManagementRequiresExactCustomerPort(t *testing.T) {
	w, q := queueWorld(t)
	if q.ServesAccounts(nil) || q.ServesAccounts(&queueTestAccountPort{w.fa}) {
		t.Fatal("queue manager accepted another port object")
	}
	if (&QueueManagement{Reports: w.reports}).ServesAccounts(nil) {
		t.Fatal("incomplete manager accepted a nil port")
	}
	for _, reports := range []*NetworkReports{nil, {}, {A: w.fa}} {
		if _, err := NewQueueManagement(reports, &queueTestAccountPort{w.fa}); err == nil {
			t.Fatal("incomplete queue service accepted")
		}
	}
}
