package hub

import "testing"

func TestPromotionAuthorityDoesNotInheritManualVisibilityCompatibility(t *testing.T) {
	for _, kind := range []string{"missing-policy", "owner", "stamp", "unpublished", "terminal", "future", "stale"} {
		t.Run(kind, func(t *testing.T) {
			w, _ := queueWorld(t)
			execAll(t, w.db, `UPDATE instance_network_queue SET published_sequence=sequence,published_digest=digest`)
			if !w.reports.PromotionAuthorityCurrent("inst-1", "owner-1") {
				t.Fatal("valid fixture lacks promotion authority")
			}
			switch kind {
			case "missing-policy":
				execAll(t, w.db, `DELETE FROM instance_network_policy`)
				if !w.reports.Visible("inst-1") {
					t.Fatal("ordinary manual visibility compatibility changed")
				}
			case "owner":
				if w.reports.PromotionAuthorityCurrent("inst-1", "foreign") {
					t.Fatal("foreign promotion owner accepted")
				}
				return
			case "stamp":
				execAll(t, w.db, `UPDATE instance_identity_devices SET stamp='stale'`)
			case "unpublished":
				execAll(t, w.db, `UPDATE instance_network_queue SET published_sequence=0`)
			case "terminal":
				execAll(t, w.db, `UPDATE instance_network_queue SET queue_state='stopped'`)
			case "future":
				execAll(t, w.db, `UPDATE instance_network_queue SET seen_at=253402300000`)
			case "stale":
				w.fa.now += FreshnessWindow + 1
			}
			if w.reports.PromotionAuthorityCurrent("inst-1", "owner-1") {
				t.Fatal("invalid current authority granted a new promotion")
			}
		})
	}
}
