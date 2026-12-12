package instanceweb

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeCodeServer(t *testing.T, present bool) {
	t.Helper()
	old := codeServerPath
	codeServerPath = filepath.Join(t.TempDir(), "code-server")
	if present {
		if err := os.WriteFile(codeServerPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { codeServerPath = old })
}

// Every piece present: the switch turns workspaces on and off, the choice
// is audited and survives a restart.
func TestWorkspaceSwitchOnOff(t *testing.T) {
	a, ck := simpleAdmin(t)
	fakeCodeServer(t, true)
	SetWorkspaceParts(a, WorkspaceParts{OpsWorker: true, ServiceJob: true, ProvisionJob: true, ExtensionsJob: true})
	a.Settings.IDEEnabled = false
	body := adminPage(t, a, ck, "/admin/settings", "zh")
	if !strings.Contains(body, `id="workspace-switch">开启`) || strings.Contains(body, "workspace-repair") {
		t.Fatal("no on switch")
	}
	if rec := postForm(a, "/admin/settings/workspace", url.Values{"csrf": {"c"}, "on": {"1"}}, ck); rec.Code != 303 {
		t.Fatalf("on: %d", rec.Code)
	}
	if !a.Settings.IDEEnabled {
		t.Fatal("not on")
	}
	if !strings.Contains(adminPage(t, a, ck, "/admin/settings", "en"), `id="workspace-switch">Turn off`) {
		t.Fatal("no off switch")
	}
	postForm(a, "/admin/settings/workspace", url.Values{"csrf": {"c"}, "on": {"0"}}, ck)
	a.Settings.IDEEnabled = true // a restart reads the env (on) ...
	ApplyWorkspaceSwitch(context.Background(), a)
	if a.Settings.IDEEnabled { // ... and the owner's choice wins
		t.Fatal("off not kept")
	}
	n := countRows(t, a, "SELECT count(*) FROM audit_log WHERE action='settings.workspace'")
	if n != 2 {
		t.Fatalf("audit rows %d", n)
	}
}

// Pieces missing: one copyable command, no switch, and turning on is refused.
func TestWorkspaceMissingShowsRepairCommand(t *testing.T) {
	a, ck := simpleAdmin(t)
	fakeCodeServer(t, false)
	SetWorkspaceParts(a, WorkspaceParts{OpsWorker: true})
	a.Settings.IDEEnabled = false
	body := adminPage(t, a, ck, "/admin/settings", "zh")
	if !strings.Contains(body, "网页编辑器（code-server）") || !strings.Contains(body, "工作区管理任务") ||
		!strings.Contains(body, "curl -fsSL https://center.test/install/node.sh -o ow-node.sh &amp;&amp; sudo bash ow-node.sh --enable-workspaces") ||
		strings.Contains(body, `id="workspace-switch"`) {
		t.Fatalf("repair card: %s", body[strings.Index(body, `id="settings-workspace"`):][:900])
	}
	postForm(a, "/admin/settings/workspace", url.Values{"csrf": {"c"}, "on": {"1"}}, ck)
	if a.Settings.IDEEnabled {
		t.Fatal("turned on with pieces missing")
	}
}

// The installer's one-shot also allows desktop connections for the site
// when the node has them configured (the audited site policy).
func TestWorkspaceEnableAllowsDesktopSite(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	ctx := context.Background()
	if err := AdminCLIWorkspaceEnable(ctx, a); err != nil {
		t.Fatal(err)
	}
	dc, err := a.deskContext(true)
	if err != nil {
		t.Fatal(err)
	}
	st, err := dc.store.SiteSettings()
	if err != nil || !st.Allowed {
		t.Fatalf("site policy %+v %v", st, err)
	}
	if n := countRows(t, a, "SELECT count(*) FROM audit_log WHERE action='desktop.site_enabled'"); n != 1 {
		t.Fatalf("desktop audit %d", n)
	}
	if v, _, _ := a.Store.KVGet(ctx, kvWorkspaceEnabled); v != "1" {
		t.Fatalf("kv %q", v)
	}
}
