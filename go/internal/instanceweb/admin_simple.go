package instanceweb

// admin_simple.go — the node admin, simple (owner rule 2026-11-11/13:
// 「节点管理侧越简洁越好」, one main action per screen, defaults over
// settings, plain words). The sidebar has six places: 概览, 用户, 上游账号,
// 用量 (with tabs), 审核 (with tabs) and 设置. 设置 is this page: the few
// settings a node owner still changes, and 「更多」 for the rest. Retired
// from the sidebar: 部署初始化, 用户指南 and 登录与注册 (sign-in is the
// OpenWises account only); their routes stay for old links.

import (
	"net/http"
)

func init() {
	registerRoutes(route{methods("GET"), exact("/admin/settings"), (*App).admSettingsHub})
}

// GET /admin/settings
func (a *App) admSettingsHub(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	ctx := map[string]any{}
	a.workspaceContext(r, ctx)
	a.autoUpdateContext(r, ctx)
	a.reserveContext(r, ctx)
	return a.admRender(r, "admin_settings_hub", s, ctx)
}

// nodeMainSitePage is the owner's node list on the main site (我的节点).
func (a *App) nodeMainSitePage(r *http.Request) string {
	return a.accountCenterURL(r.Context(), "/account#nodes")
}

// nodeMainSitePlans is this node's plan page on the main site, or 我的节点
// while the node has no instance id from the main site yet.
func (a *App) nodeMainSitePlans(r *http.Request) string {
	if a.Store.DBExists() {
		if _, instance, _ := a.nodeSSO(r.Context()); instance != "" {
			return a.accountCenterURL(r.Context(), "/account/nodes/plans?instance_id="+instance)
		}
	}
	return a.nodeMainSitePage(r)
}
