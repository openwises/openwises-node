package instanceweb

// admin_workspace.go — 设置 → 「云端工作区」 (owner 2026-11-13: a node owner
// turns cloud workspaces on or off; selling seats needs them).
//
// A workspace needs these host pieces: code-server, the ops worker and the
// IDE service, provision and extensions jobs (pinned root jobs wired with
// the instance's -ide-* flags). When they are all present the switch just
// works: it flips the IDE on in this process and keeps the choice in kv
// (workspace_enabled), applied again at every start. When pieces are
// missing the page shows one command that installs only those
// (node.sh --enable-workspaces), which turns the switch on when it ends.
// Turning workspaces on also allows desktop connections for this site
// when the node has them configured (the audited site policy).

import (
	"context"
	"net/http"
	"os"
	"sync"
)

const kvWorkspaceEnabled = "workspace_enabled"

// WorkspaceParts are the wired root jobs of this process.
type WorkspaceParts struct {
	OpsWorker, ServiceJob, ProvisionJob, ExtensionsJob bool
}

// codeServerPath is where the bundled code-server package installs it.
var codeServerPath = "/usr/bin/code-server"

var workspaceParts sync.Map // *App -> WorkspaceParts

// SetWorkspaceParts records which workspace jobs cmd/instance wired.
func SetWorkspaceParts(a *App, p WorkspaceParts) { workspaceParts.Store(a, p) }

// workspaceMissing lists the missing pieces in plain words.
func (a *App) workspaceMissing(en bool) []string {
	p, _ := workspaceParts.Load(a)
	parts, _ := p.(WorkspaceParts)
	var out []string
	add := func(ok bool, zh, enS string) {
		if !ok {
			if en {
				out = append(out, enS)
			} else {
				out = append(out, zh)
			}
		}
	}
	_, err := os.Stat(codeServerPath)
	add(err == nil, "网页编辑器（code-server）", "the web editor (code-server)")
	add(parts.OpsWorker, "账号管理任务", "the account job")
	add(parts.ServiceJob && parts.ProvisionJob && parts.ExtensionsJob, "工作区管理任务", "the workspace jobs")
	return out
}

// ApplyWorkspaceSwitch applies the owner's stored choice at start: off
// stays off; on needs every piece.
func ApplyWorkspaceSwitch(ctx context.Context, a *App) {
	v, ok, err := a.Store.KVGet(ctx, kvWorkspaceEnabled)
	if err != nil || !ok {
		return
	}
	switch v {
	case "0":
		a.Settings.IDEEnabled = false
	case "1":
		a.Settings.IDEEnabled = len(a.workspaceMissing(false)) == 0
	}
}

// workspaceEnable turns workspaces on (and the desktop site policy when
// desktop connections are configured); actor goes into the audit log.
func (a *App) workspaceEnable(ctx context.Context, actor string) error {
	if err := a.Store.KVSet(ctx, kvWorkspaceEnabled, "1", a.nowUnix()); err != nil {
		return err
	}
	a.Settings.IDEEnabled = true
	if err := a.audit(ctx, nil, actor, "settings.workspace", "on", ""); err != nil {
		return err
	}
	return a.desktopSiteAllow(ctx, actor)
}

// desktopSiteAllow switches the per-site desktop policy on (audited by the
// identity store) when desktop pairing is configured on this node.
func (a *App) desktopSiteAllow(ctx context.Context, actor string) error {
	if !a.deskEnabled() {
		return nil
	}
	dc, err := a.deskContext(true)
	if err != nil {
		if deskUnconfigured(err) {
			return nil
		}
		return err
	}
	return dc.store.SetSiteAllowed(true, actor)
}

// AdminCLIWorkspaceEnable is the installer's one-shot (-workspace-enable):
// after node.sh installed the workspace pieces it turns the switch on.
func AdminCLIWorkspaceEnable(ctx context.Context, a *App) error {
	return a.workspaceEnable(ctx, "installer")
}

func init() {
	registerRoutes(route{methods("POST"), exact("/admin/settings/workspace"), (*App).admWorkspaceSwitch})
}

// POST /admin/settings/workspace  on=1|0
func (a *App) admWorkspaceSwitch(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.admForm(r, s)
	if err != nil {
		return nil, err
	}
	ctx := r.Context()
	en := a.lang(r) == "en"
	if form.str("on") == "1" {
		if len(a.workspaceMissing(en)) > 0 {
			return a.redirect("/admin/settings", s, "", a.nodeText(r, "还缺少部分组件，请先在服务器上运行页面上的命令。", "Some pieces are missing. Run the command on this page on the server first.")), nil
		}
		if err := a.workspaceEnable(ctx, actorOf(s)); err != nil {
			return nil, err
		}
		return a.redirect("/admin/settings", s, a.nodeText(r, "云端工作区已开启。", "Cloud workspaces are on."), ""), nil
	}
	if err := a.Store.KVSet(ctx, kvWorkspaceEnabled, "0", a.nowUnix()); err != nil {
		return nil, err
	}
	a.Settings.IDEEnabled = false
	if err := a.audit(ctx, nil, actorOf(s), "settings.workspace", "off", ""); err != nil {
		return nil, err
	}
	return a.redirect("/admin/settings", s, a.nodeText(r, "云端工作区已关闭。", "Cloud workspaces are off."), ""), nil
}

// workspaceContext adds the 「云端工作区」 card's values to the settings hub.
func (a *App) workspaceContext(r *http.Request, ctx map[string]any) {
	en := a.lang(r) == "en"
	missing := a.workspaceMissing(en)
	list := make([]any, 0, len(missing))
	for _, m := range missing {
		list = append(list, m)
	}
	ctx["ws_on"] = a.Settings.IDEEnabled && len(missing) == 0
	ctx["ws_missing"] = list
	ctx["ws_repair"] = "curl -fsSL " + a.accountCenterURL(r.Context(), "/install/node.sh") + " -o ow-node.sh && sudo bash ow-node.sh --enable-workspaces"
}
