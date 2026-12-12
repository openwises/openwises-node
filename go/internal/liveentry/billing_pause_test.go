package liveentry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/seatcheckout"
)

type fakePauser struct {
	calls []string
	fail  bool
}

func (f *fakePauser) CreateCheckoutSession(context.Context, string, seatcheckout.SessionParams) (seatcheckout.Session, error) {
	return seatcheckout.Session{}, errors.New("unused")
}
func (f *fakePauser) SetCancelAtPeriodEnd(context.Context, string, string) error { return nil }
func (f *fakePauser) CancelSubscription(context.Context, string, string) error   { return nil }
func (f *fakePauser) SetPauseCollection(_ context.Context, _, id string, pause bool, idem string) error {
	f.calls = append(f.calls, map[bool]string{true: "pause:", false: "resume:"}[pause]+id)
	if f.fail {
		return errors.New("stripe status 500 api_error")
	}
	return nil
}

func TestSeatCollectionPauseAppliesRetriesAndResumes(t *testing.T) {
	a := nodeSeatAccounts(t)
	if err := os.WriteFile(filepath.Join(a.Root, seatcheckout.KeyFile), []byte("rk_test_0123456789abcdefFIXTURE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f := &fakePauser{fail: true}
	svc := a.SeatCheckout(f)
	r, err := svc.SetNodeCollectionPaused(ctx, "inst-1", true)
	if err != nil || r.Failed != 1 || r.Applied != 0 {
		t.Fatalf("failing pause %+v %v", r, err)
	}
	f.fail = false
	if n, err := svc.ProcessActions(ctx); err != nil || n < 1 {
		t.Fatalf("retry %d %v", n, err)
	}
	if r, _ := svc.NodePauseState(ctx, "inst-1", "pause"); r.Applied != 1 || r.Failed != 0 {
		t.Fatalf("after retry %+v", r)
	}
	r, err = svc.SetNodeCollectionPaused(ctx, "inst-1", false)
	if err != nil {
		t.Fatal(err)
	}
	var left int
	_ = a.DB().QueryRow(`SELECT count(*) FROM seat_collection_pause`).Scan(&left)
	if left != 0 {
		t.Fatalf("resume left %d rows", left)
	}
	want := "pause:sub_1,pause:sub_1,resume:sub_1"
	if got := strings.Join(f.calls, ","); got != want {
		t.Fatalf("stripe calls %s, want %s", got, want)
	}
}

func TestSuspendRecordsBillingPauseAndDetailShowsIt(t *testing.T) {
	a := nodeSeatAccounts(t)
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	ctx := context.Background()
	if r, err := n.Perform(ctx, "suspend", map[string]any{"instance_id": "inst-1", "reason": "x"}, "actor"); err != nil || r["state"] != "suspended" {
		t.Fatalf("suspend %v %v", r, err)
	}
	d, _ := n.Perform(ctx, "detail", map[string]any{"instance_id": "inst-1"}, "actor")
	// no Stripe key in this store: the pause is recorded and waits for a retry
	if d["billing_pending"] != int64(1) || d["billing_paused"] != int64(0) {
		t.Fatalf("detail billing %v %v", d["billing_pending"], d["billing_paused"])
	}
	if _, err := n.Perform(ctx, "resume", map[string]any{"instance_id": "inst-1"}, "actor"); err != nil {
		t.Fatal(err)
	}
	var want string
	_ = a.DB().QueryRow(`SELECT want FROM seat_collection_pause WHERE seat_ref='seat-1'`).Scan(&want)
	if want != "resume" {
		t.Fatalf("resume not recorded: %q", want)
	}
	var c int
	_ = a.DB().QueryRow(`SELECT count(*) FROM auth_audit WHERE action LIKE 'node.billing_pause:inst-1:%' OR action LIKE 'node.billing_resume:inst-1:%'`).Scan(&c)
	if c != 2 {
		t.Fatalf("billing audit rows %d", c)
	}
}
