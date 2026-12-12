package liveentry

import (
	"context"
	"errors"
	"testing"

	"openwises/platform/internal/nodeconfig"
)

func TestNodeSuspendResumeBlocksBuyerSignIn(t *testing.T) {
	a := nodeSeatAccounts(t)
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	ctx := context.Background()
	svc := &nodeconfig.Service{DB: a.DB(), Now: a.Now}
	if _, err := svc.BuyerAccountSSOLang("owner-1", "owner@example.invalid", true, "inst-1", "ows1.example.invalid", "0123456789abcdef0123456789abcdef", "en"); errors.Is(err, nodeconfig.ErrNodeSuspended) {
		t.Fatal("refused before suspension")
	}
	r, err := n.Perform(ctx, "suspend", map[string]any{"instance_id": "inst-1", "reason": "abuse report"}, "actor")
	if err != nil || r["state"] != "suspended" {
		t.Fatalf("suspend %v %v", r, err)
	}
	if r, _ := n.Perform(ctx, "suspend", map[string]any{"instance_id": "inst-1", "reason": ""}, "actor"); r["state"] != "already" {
		t.Fatalf("second suspend %v", r)
	}
	if _, err := svc.BuyerAccountSSOLang("owner-1", "owner@example.invalid", true, "inst-1", "ows1.example.invalid", "0123456789abcdef0123456789abcdef", "en"); !errors.Is(err, nodeconfig.ErrNodeSuspended) {
		t.Fatalf("account sign-in not refused: %v", err)
	}
	if _, err := svc.BuyerSSOLang("owner-1", "inst-1", "ows1.example.invalid", "0123456789abcdef0123456789abcdef", "", "en"); !errors.Is(err, nodeconfig.ErrNodeSuspended) {
		t.Fatalf("seat sign-in not refused: %v", err)
	}
	d, _ := n.Perform(ctx, "detail", map[string]any{"instance_id": "inst-1"}, "actor")
	if d["suspended"] != true || d["suspend_reason"] != "abuse report" || d["seats_used"] != int64(1) {
		t.Fatalf("detail %v", d)
	}
	if r, _ := n.Perform(ctx, "resume", map[string]any{"instance_id": "inst-1"}, "actor"); r["state"] != "resumed" {
		t.Fatalf("resume %v", r)
	}
	if _, err := svc.BuyerAccountSSOLang("owner-1", "owner@example.invalid", true, "inst-1", "ows1.example.invalid", "0123456789abcdef0123456789abcdef", "en"); errors.Is(err, nodeconfig.ErrNodeSuspended) {
		t.Fatal("still refused after resume")
	}
	if r, _ := n.Perform(ctx, "resume", map[string]any{"instance_id": "inst-1"}, "actor"); r["state"] != "not_suspended" {
		t.Fatalf("second resume %v", r)
	}
	if r, _ := n.Perform(ctx, "retire_hostname", map[string]any{"instance_id": "inst-1"}, "actor"); r["state"] != "unavailable" {
		t.Fatalf("retire without hub %v", r)
	}
	var c int
	_ = a.DB().QueryRow(`SELECT count(*) FROM auth_audit WHERE action IN ('node.suspend:inst-1','node.resume:inst-1')`).Scan(&c)
	if c != 2 {
		t.Fatalf("audit %d", c)
	}
}
