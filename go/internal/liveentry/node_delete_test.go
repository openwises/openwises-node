package liveentry

import (
	"context"
	"errors"
	"testing"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/nodeconfig"
)

func TestNodeDeleteListCleanupDashboard(t *testing.T) {
	a := nodeSeatAccounts(t)
	bm, err := adminpages.NewBindingManagement(imStore{a: a})
	if err != nil {
		t.Fatal(err)
	}
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }, bindings: func() *adminpages.BindingManagement { return bm }}
	ctx := context.Background()
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS license_authority_bindings(instance_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, order_id TEXT NOT NULL, license_id TEXT NOT NULL, revision INTEGER NOT NULL, entitlement_end INTEGER NOT NULL, status TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS instance_identity_devices(id TEXT PRIMARY KEY, revoked_at INTEGER)`,
		`INSERT INTO instance_registrations(issuer,site_id,instance_id,device_id,owner_id,order_id,license_id,binding_revision,last_issued_at) VALUES('i','s','inst-stale','d2','owner-1','o2','l2',1,1000)`,
		`INSERT INTO license_authority_bindings(instance_id,owner_id,order_id,license_id,revision,entitlement_end,status) VALUES('inst-stale','owner-1','o2','l2',1,9999999999,'active')`,
		`INSERT INTO license_authority_bindings(instance_id,owner_id,order_id,license_id,revision,entitlement_end,status) VALUES('inst-1','owner-1','o','l',1,9999999999,'active')`,
	} {
		if _, err := a.DB().Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	l, err := n.Perform(ctx, "list", map[string]any{}, "actor")
	if err != nil || len(l["rows"].([]any)) != 2 {
		t.Fatalf("list %v %v", l, err)
	}
	c, _ := n.Perform(ctx, "cleanup_candidates", map[string]any{}, "actor")
	rows := c["rows"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["instance_id"] != "inst-stale" {
		t.Fatalf("cleanup candidates %v", rows)
	}
	if d, err := n.Perform(ctx, "dashboard", map[string]any{}, "actor"); err != nil || d["users"] != int64(1) || d["nodes"] != int64(2) || len(d["users_14d"].([]any)) != 14 {
		t.Fatalf("dashboard %v %v", d, err)
	}
	del := func(id, confirm string, force bool) map[string]any {
		t.Helper()
		r, err := n.Perform(ctx, "deregister", map[string]any{"instance_id": id, "confirm": confirm, "force": force}, "actor")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := del("inst-1", "wrong", true); r["state"] != "confirm_mismatch" {
		t.Fatalf("mismatch %v", r)
	}
	if r := del("inst-1", "inst-1", false); r["state"] != "has_seats" || r["seats"] != int64(1) || r["buyers"] != int64(1) {
		t.Fatalf("live seats not refused %v", r)
	}
	if r := del("inst-1", "inst-1", true); r["state"] != "deleted" || r["cloudflare"] != "queued" {
		t.Fatalf("force delete %v", r)
	}
	var queued int
	_ = a.DB().QueryRow(`SELECT count(*) FROM node_removals WHERE instance_id='inst-1' AND purged=0`).Scan(&queued)
	if queued != 1 {
		t.Fatal("Cloudflare purge not queued for the worker")
	}
	if d, _ := n.Perform(ctx, "detail", map[string]any{"instance_id": "inst-1"}, "actor"); d != nil && d["cloudflare"] != "queued:0" {
		t.Fatalf("detail cloudflare %v", d["cloudflare"])
	}
	if r := del("inst-1", "inst-1", true); r["state"] != "already_deleted" {
		t.Fatalf("second delete %v", r)
	}
	var status, pending string
	_ = a.DB().QueryRow(`SELECT status FROM license_authority_bindings WHERE instance_id='inst-1'`).Scan(&status)
	_ = a.DB().QueryRow(`SELECT pending_action FROM seat_subscriptions WHERE seat_ref='seat-1'`).Scan(&pending)
	var regs int
	_ = a.DB().QueryRow(`SELECT count(*) FROM instance_registrations WHERE instance_id='inst-1'`).Scan(&regs)
	if status != "revoked" || pending != "cancel_at_period_end" || regs != 0 {
		t.Fatalf("binding %q pending %q registrations %d", status, pending, regs)
	}
	svc := &nodeconfig.Service{DB: a.DB(), Now: a.Now}
	if _, err := svc.BuyerAccountSSOLang("owner-1", "owner@example.invalid", true, "inst-1", "h.example.invalid", "0123456789abcdef0123456789abcdef", "en"); !errors.Is(err, nodeconfig.ErrNodeSuspended) {
		t.Fatalf("deleted node still issues sign-in: %v", err)
	}
	l, _ = n.Perform(ctx, "list", map[string]any{}, "actor")
	for _, x := range l["rows"].([]any) {
		m := x.(map[string]any)
		if m["instance_id"] == "inst-1" && m["deleted"] != true {
			t.Fatal("deleted flag missing in list")
		}
	}
	var audit int
	_ = a.DB().QueryRow(`SELECT count(*) FROM auth_audit WHERE action LIKE 'node.delete:inst-1:%' OR action='node.cloudflare_purge:inst-1:queued'`).Scan(&audit)
	if audit != 2 {
		t.Fatalf("delete audit %d", audit)
	}
}
