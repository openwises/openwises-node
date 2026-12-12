package liveentry

import (
	"context"
	"strings"
	"testing"

	"openwises/platform/internal/nodeconfig"
)

func TestNodeAdminRotateSSO(t *testing.T) {
	a := nodeSeatAccounts(t)
	svc := &nodeconfig.Service{DB: a.DB(), Now: a.Now}
	if err := svc.Initialize(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB().Exec(`INSERT INTO node_config(instance_id,rev,applied_rev,applied_at,polled,sso_secret,prices,seeded,updated) VALUES('inst-1',7,7,1,1,'old-secret-value','',0,1)`); err != nil {
		t.Fatal(err)
	}
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return &HubAssembly{NodeConfig: svc} }}
	ctx := context.Background()
	if r, _ := n.Perform(ctx, "rotate_sso", map[string]any{"instance_id": "inst-1", "confirm": "nope"}, "actor"); r["state"] != "confirm_mismatch" {
		t.Fatalf("mismatch %v", r)
	}
	r, err := n.Perform(ctx, "rotate_sso", map[string]any{"instance_id": "inst-1", "confirm": "inst-1"}, "actor")
	if err != nil || r["state"] != "rotated" || r["rev"] != int64(8) {
		t.Fatalf("rotate %v %v", r, err)
	}
	for k, v := range r {
		if s, ok := v.(string); ok && len(s) == 64 && k != "instance_id" {
			t.Fatal("secret returned")
		}
	}
	var secret, action string
	var rev int64
	_ = a.DB().QueryRow(`SELECT sso_secret,rev FROM node_config WHERE instance_id='inst-1'`).Scan(&secret, &rev)
	_ = a.DB().QueryRow(`SELECT action FROM auth_audit WHERE action LIKE 'node.rotate_sso:%'`).Scan(&action)
	if secret == "old-secret-value" || rev != 8 || action != "node.rotate_sso:inst-1:rev=8" || strings.Contains(action, secret) {
		t.Fatalf("rev %d audit %q", rev, action)
	}
	if r, _ := n.Perform(ctx, "rotate_sso", map[string]any{"instance_id": "inst-stale-none", "confirm": "inst-stale-none"}, "actor"); r["state"] != "no_config" {
		t.Fatalf("no config %v", r)
	}
	n0 := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	if r, _ := n0.Perform(ctx, "rotate_sso", map[string]any{"instance_id": "inst-1", "confirm": "inst-1"}, "actor"); r["state"] != "unavailable" {
		t.Fatalf("no hub %v", r)
	}
}
