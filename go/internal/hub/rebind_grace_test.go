package hub

import (
	"testing"

	"openwises/platform/internal/nodeconfig"
)

// Owner rebind grace (2026-11-28, #56 e2e): a node changing owner
// reports for the new owner only after its agent applies the rebind, so
// a stale report then is deferred (no attempt, no suspend, no tunnel
// disable) while the rebind is open and for one freshness window after
// it is done; past that the stale job takes the normal suspend path.
func TestRebindGraceDefersStaleJob(t *testing.T) {
	for _, c := range []struct {
		name, state string
		doneAgo     int64
		defer_      bool
	}{
		{"pending", nodeconfig.RebindPending, 0, true},
		{"acked", nodeconfig.RebindAcked, 0, true},
		{"applied", nodeconfig.RebindApplied, 0, true},
		{"done_recent", nodeconfig.RebindDone, 60, true},
		{"done_old", nodeconfig.RebindDone, FreshnessWindow + 1, false},
		{"failed", nodeconfig.RebindFailed, 0, false},
		{"none", "", 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newG5World(t)
			for _, q := range nodeconfig.OwnerRebindSchema {
				execAll(t, w.db, q)
			}
			seedQueue(t, w.db, "inst-1", 1, 1, "d", "", w.now-(FreshnessWindow+60))
			if c.state != "" {
				if _, err := w.db.Exec(`INSERT INTO node_owner_rebinds(id,transfer_id,instance_id,device_id,from_uid,to_uid,from_order,to_order,from_license,to_license,revision,nonce,reason,issued_at,expires_at,state,done_at,updated)
 VALUES('rb_1','xfer_1','inst-1','dev-1','owner-0','owner-1','o0','order-1','l0','lic-1',2,'n','admin_transfer',?,?,?,?,?)`,
					w.now-100, w.now+7*86400, c.state, w.now-c.doneAgo, w.now); err != nil {
					t.Fatal(err)
				}
			}
			tun := &g5Tunnel{usable: true}
			s := w.sched(t, &g5Registry{}, tun, nil)
			if _, err := s.Tick(1); err != nil {
				t.Fatal(err)
			}
			_, _, attempts, nextAt, lease := w.row(t, "inst-1")
			suspended := false
			for _, l := range w.log {
				if l == "tunnel.suspend:inst-1" {
					suspended = true
				}
			}
			if c.defer_ {
				if suspended || attempts != 0 || nextAt != w.now+RebindDeferDelay || lease.Valid {
					t.Fatalf("not deferred: log=%v attempts=%d next=%d lease=%v", w.log, attempts, nextAt, lease)
				}
				return
			}
			if !suspended || attempts != 1 {
				t.Fatalf("stale job outside the grace must suspend: log=%v attempts=%d", w.log, attempts)
			}
		})
	}
}
