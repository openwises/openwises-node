package hub

import (
	"testing"
)

// longLived keeps the fixture license and device valid across the long
// backoff windows these tests walk through.
func longLived(t *testing.T, w *g5World) {
	t.Helper()
	w.reports.Service.(*fakeService).snapshot.EntitlementEnd = w.now + 10*86400
	execAll(t, w.db, `UPDATE instance_identity_devices SET expires_at=`+itoa(w.now+10*86400))
}

// 2026-11-28 (#56 rebind e2e, Hanoi 11-24): a transient upstream failure
// (CF deadline exceeded, 5xx, 429 surface as publication_pending or
// reconcile_failed) never stops a task: it retries with capped
// exponential backoff (at most hourly), forever, and failing_since marks
// the episode for the admin alert; a success ends it.
func TestQueueTransientFailuresNeverStop(t *testing.T) { queueTransientNeverStop(t, queueWorld) }

func TestQueuePostgresTransientFailuresNeverStop(t *testing.T) {
	queueTransientNeverStop(t, queuePostgresWorld)
}

func queueTransientNeverStop(t *testing.T, world func(*testing.T) (*g5World, *QueueManagement)) {
	for _, code := range []string{"publication_pending", "reconcile_failed", "process_panic", "enroll_failed"} {
		t.Run(code, func(t *testing.T) {
			w, _ := world(t)
			longLived(t, w)
			start := w.fa.now
			for i := int64(1); i <= 20; i++ {
				queueReport(t, w, i+1)
				_, _, _, due, _, _ := queueValue(t, w)
				if due > w.fa.now {
					w.fa.now = due
				}
				jobs, err := w.reports.ClaimJobs(1)
				if err != nil || len(jobs) != 1 {
					t.Fatalf("attempt %d claim=%d err=%v", i, len(jobs), err)
				}
				jobs[0].FailureCode = code
				if ok, err := w.reports.Finish(jobs[0], false); ok || err != nil {
					t.Fatalf("finish %d: %t %v", i, ok, err)
				}
				state, _, attempts, next, _, _ := queueValue(t, w)
				if state != "ready" || attempts != i || next != w.fa.now+QueueBackoff(i) {
					t.Fatalf("attempt %d: state=%s attempts=%d next-now=%d", i, state, attempts, next-w.fa.now)
				}
			}
			var since int64
			if err := w.db.QueryRow(`SELECT failing_since FROM instance_network_queue WHERE instance_id='inst-1'`).Scan(&since); err != nil || since != start {
				t.Fatalf("failing_since %d want %d (%v)", since, start, err)
			}
			if QueueBackoff(20) != QueueBackoffMax || QueueBackoff(11) != 2048 || QueueBackoff(1) != 2 {
				t.Fatal("backoff curve")
			}
			// Recovery: the next run succeeds and ends the episode.
			_, _, _, due, _, _ := queueValue(t, w)
			w.fa.now = due
			queueReport(t, w, 100)
			jobs, err := w.reports.ClaimJobs(1)
			if err != nil || len(jobs) != 1 {
				t.Fatal(err)
			}
			if ok, err := w.reports.Finish(jobs[0], true); !ok || err != nil {
				t.Fatalf("recovery %t %v", ok, err)
			}
			_, _, attempts, _, _, _ := queueValue(t, w)
			if err := w.db.QueryRow(`SELECT failing_since FROM instance_network_queue WHERE instance_id='inst-1'`).Scan(&since); err != nil || since != 0 || attempts != 0 {
				t.Fatalf("episode not ended: since=%d attempts=%d", since, attempts)
			}
		})
	}
}

// 嘉林 #19 (2026-11-28): a node powered off goes freshness_invalid and its
// task stops; the node's next fresh authenticated report restarts it by
// itself (new budget, audited revived) - no manual retry. A task stopped
// by an administrator or by a permanent refusal stays stopped.
func TestQueueFreshReportRevivesQuietNode(t *testing.T) {
	w, q := queueWorld(t)
	queueReviveQuietNode(t, w, q)
}

func TestQueuePostgresFreshReportRevivesQuietNode(t *testing.T) {
	w, q := queuePostgresWorld(t)
	queueReviveQuietNode(t, w, q)
}

func queueReviveQuietNode(t *testing.T, w *g5World, q *QueueManagement) {
	longLived(t, w)
	for i := int64(0); i < QueueAttemptLimit; i++ {
		_, _, _, due, _, _ := queueValue(t, w)
		if due > w.fa.now {
			w.fa.now = due
		}
		jobs, err := w.reports.ClaimJobs(1)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("attempt %d claim=%d err=%v", i, len(jobs), err)
		}
		jobs[0].FailureCode = "freshness_invalid"
		if _, err := w.reports.Finish(jobs[0], false); err != nil {
			t.Fatal(err)
		}
	}
	state, _, _, next, _, _ := queueValue(t, w)
	if state != "dead" || next != QueueParkedUntil {
		t.Fatalf("quiet node not parked: %s %d", state, next)
	}
	// Hours later the owner powers the machine on: one fresh report.
	w.fa.now += 12 * 3600
	queueReport(t, w, 40)
	state, _, attempts, next, lease, _ := queueValue(t, w)
	if state != "ready" || attempts != 0 || next != 0 || lease != 0 {
		t.Fatalf("fresh report did not revive: %s attempts=%d next=%d lease=%d", state, attempts, next, lease)
	}
	var audits int
	if err := w.db.QueryRow(`SELECT count(*) FROM instance_network_queue_audit WHERE action='revived' AND actor='worker'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("revive not audited: %d %v", audits, err)
	}
	jobs, err := w.reports.ClaimJobs(1)
	if err != nil || len(jobs) != 1 {
		t.Fatal("revived task not claimable")
	}
	if ok, err := w.reports.Finish(jobs[0], true); !ok || err != nil {
		t.Fatalf("revived task did not publish: %t %v", ok, err)
	}
	// An administrator stop is not undone by a report.
	_, revision, _, _, _, _ := queueValue(t, w)
	if _, err := q.Perform(t.Context(), "action", map[string]any{"instance_id": "inst-1", "revision": revision, "action": "stop", "confirm": true}, "admin"); err != nil {
		t.Fatal(err)
	}
	queueReport(t, w, 41)
	if state, _, _, _, _, _ := queueValue(t, w); state == "ready" {
		t.Fatal("report revived an administrator stop")
	}
}
