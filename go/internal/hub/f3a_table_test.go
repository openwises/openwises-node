package hub

// #28 F3-a: the closed reason -> tunnel action table and the scheduler
// mapping of verdicts that the real registry cannot reach through the
// scheduler today (AssessNetwork never fails for a []string payload).
// Uses the new identifiers, so it does not build on the base.

import (
	"testing"

	"openwises/platform/internal/connectivity"
)

func TestF3aTunnelActionTable(t *testing.T) {
	cases := []struct {
		reason    suspendReason
		knownDeny bool
		want      tunnelAction
	}{
		{reasonNotAllowed, true, actionLegacySuspend},
		{reasonFreshness, false, actionLegacySuspend},
		{reasonAuthorityDenied, true, actionLegacySuspend},
		{reasonEnroll, false, actionLegacySuspend},
		{reasonReconcile, false, actionLegacySuspend},
		{reasonPanic, true, actionLegacySuspend},
		{reasonPanic, false, actionSkipListing},
		{reasonPayload, false, actionSkipListing},
		{reasonNetwork, false, actionSkipListing},
		{reasonAuthorityDeniedRetry, true, actionSkipNewDenyParked},
		// Unknown/future reason defaults to the legacy action.
		{suspendReason("future_reason"), false, actionLegacySuspend},
	}
	for _, c := range cases {
		if got := tunnelActionFor(c.reason, c.knownDeny); got != c.want {
			t.Errorf("tunnelActionFor(%s, %v) = %d, want %d", c.reason, c.knownDeny, got, c.want)
		}
	}
	if actionLegacySuspend != 0 {
		t.Errorf("zero tunnelAction must be the legacy action")
	}
}

type f3ClassifiedRegistry struct {
	cwRegistry
	enrollVerdict connectivity.Verdict
	enrollErr     error
	reconVerdict  connectivity.Verdict
	reconState    string
	reconErr      error
}

func (r *f3ClassifiedRegistry) EnrollClassified(instanceID, owner string, local []string, routerWAN, observedEgress *string, consent bool) (map[string]any, connectivity.Verdict, error) {
	r.w.log = append(r.w.log, "enroll:"+instanceID)
	return map[string]any{}, r.enrollVerdict, r.enrollErr
}

func (r *f3ClassifiedRegistry) ReconcileClassified(instanceID, owner string, ports connectivity.ReconcilePorts) (string, connectivity.Verdict, error) {
	r.w.log = append(r.w.log, "reconcile:"+instanceID)
	return r.reconState, r.reconVerdict, r.reconErr
}

type f3SimpleErr struct{}

func (f3SimpleErr) Error() string { return "x" }

func TestF3aClassifiedMapping(t *testing.T) {
	l1 := []string{"registry.suspend:inst-1", "publisher.withdraw:inst-1"}
	legacy := append(append([]string(nil), l1...), "tunnel.suspend:inst-1")
	cases := []struct {
		name  string
		reg   *f3ClassifiedRegistry
		calls []string
		lines []string
	}{
		{"enroll_nonauthority_err_network_invalid",
			&f3ClassifiedRegistry{enrollVerdict: connectivity.VerdictNonAuthority, enrollErr: f3SimpleErr{}},
			append([]string{"enroll:inst-1"}, l1...),
			[]string{f3Suspend("network_invalid"), f3Skipped("network_invalid", "skipped_listing")}},
		{"enroll_deny_err_authority_denied",
			&f3ClassifiedRegistry{enrollVerdict: connectivity.VerdictDeny, enrollErr: f3SimpleErr{}},
			append([]string{"enroll:inst-1"}, legacy...),
			[]string{f3Suspend("authority_denied")}},
		{"enroll_deny_nil_parked",
			&f3ClassifiedRegistry{enrollVerdict: connectivity.VerdictDeny},
			append([]string{"enroll:inst-1"}, l1...),
			[]string{f3Suspend("authority_denied_retry"), f3Skipped("authority_denied_retry", "skipped_new_deny_parked")}},
		{"enroll_unclassified_err_enroll_failed",
			&f3ClassifiedRegistry{enrollErr: f3SimpleErr{}},
			append([]string{"enroll:inst-1"}, legacy...),
			[]string{f3Suspend("enroll_failed")}},
		{"reconcile_deny_consent0_unpublished_parked",
			&f3ClassifiedRegistry{reconVerdict: connectivity.VerdictDeny, reconState: "unpublished"},
			append([]string{"enroll:inst-1", "reconcile:inst-1"}, l1...),
			[]string{f3Suspend("authority_denied_retry"), f3Skipped("authority_denied_retry", "skipped_new_deny_parked")}},
		{"reconcile_nonauthority_retry_no_suspend",
			&f3ClassifiedRegistry{reconVerdict: connectivity.VerdictNonAuthority, reconState: "retry"},
			[]string{"enroll:inst-1", "reconcile:inst-1"}, nil},
		{"reconcile_unclassified_err_reconcile_failed",
			&f3ClassifiedRegistry{reconErr: f3SimpleErr{}},
			append([]string{"enroll:inst-1", "reconcile:inst-1"}, legacy...),
			[]string{f3Suspend("reconcile_failed")}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			w := newCWWorld(t)
			seedQueue(t, w.db, "inst-1", 1, 1, "d1", "", w.now-10)
			c.reg.w = w
			s, err := NewProviderScheduler(w.reports, c.reg, &cwPublisher{w: w}, nil, g5Port{timeout: 3}, nil, &cwTunnel{w: w}, true)
			if err != nil {
				t.Fatal(err)
			}
			cap := &f3Capture{}
			s.SetLogger(cap.logf)
			res, err, escaped := boundedTick(s, 10)
			if escaped != nil || err != nil || res.Processed != 1 || res.Published != 0 {
				t.Fatalf("tick = %+v err=%v escaped=%v", res, err != nil, escaped != nil)
			}
			cwEqual(t, "calls", w.log, c.calls)
			cwEqual(t, "log lines", cap.lines, c.lines)
			w.cwFinishedFalse(t, "inst-1")
		})
	}
}
