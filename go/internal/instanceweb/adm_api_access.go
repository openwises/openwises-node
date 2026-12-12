package instanceweb

import (
	"net/http"
	"time"

	"openwises/platform/internal/modproxy"
)

// /admin/api-access: the node setting 「只允许在工作区内调用 API」
// (kv_store api_workspace_only, enforced by the moderation proxy) and, per
// key, how many API calls came from outside the key owner's cloud
// workspace in the last 30 days, so users can be told before enforcing.

func init() {
	registerRoutes(
		route{methods("GET"), exact("/admin/api-access"), (*App).apiAccessPage},
		route{methods("POST"), exact("/admin/api-access"), (*App).apiAccessSave},
	)
}

const apiAccessDays = 30

func (a *App) apiAccessMode(r *http.Request) (string, error) {
	v, ok, err := a.Store.KVGet(r.Context(), modproxy.WorkspaceOnlyKey)
	if err != nil {
		return "", err
	}
	switch {
	case !ok:
		return modproxy.WorkspaceOnlyDefault, nil
	case v == modproxy.WorkspaceOnlyOff || v == modproxy.WorkspaceOnlyEnforce || v == modproxy.WorkspaceOnlyReport:
		return v, nil
	}
	return modproxy.WorkspaceOnlyReport, nil
}

// GET /admin/api-access
func (a *App) apiAccessPage(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	mode, err := a.apiAccessMode(r)
	if err != nil {
		return nil, err
	}
	rows, err := modproxy.ExternalCallers(r.Context(), a.Store.DB, a.Now().Add(-apiAccessDays*24*time.Hour))
	if err != nil {
		return nil, err
	}
	list := []any{}
	users := map[int64]bool{}
	for _, o := range rows {
		users[o.UserID] = true
		list = append(list, map[string]any{"user_id": o.UserID, "username": o.Username, "origin": o.Origin,
			"requests": o.Requests, "refused": o.Refused, "country": o.LastCountry,
			"last": time.Unix(o.LastAt, 0).UTC().Format("2006-01-02 15:04 UTC")})
	}
	return a.admRender(r, "admin_api_access", s, map[string]any{"mode": mode, "rows": list,
		"user_count": int64(len(users)), "days": int64(apiAccessDays)})
}

// POST /admin/api-access
func (a *App) apiAccessSave(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	f, err := a.admForm(r, s)
	if err != nil {
		return nil, err
	}
	mode := f.str("mode")
	if mode != modproxy.WorkspaceOnlyOff && mode != modproxy.WorkspaceOnlyReport && mode != modproxy.WorkspaceOnlyEnforce {
		bad := "无效的设置。"
		if a.lang(r) == "en" {
			bad = "Invalid setting."
		}
		return a.redirect("/admin/api-access", s, "", bad), nil
	}
	c := r.Context()
	if err := a.Store.KVSet(c, modproxy.WorkspaceOnlyKey, mode, a.Now().Unix()); err != nil {
		return nil, err
	}
	if err := a.audit(c, nil, actorOf(s), "api.workspace-only", mode, ""); err != nil {
		return nil, err
	}
	msg := "已保存，约 15 秒内生效。"
	if a.lang(r) == "en" {
		msg = "Saved; takes effect within about 15 seconds."
	}
	return a.redirect("/admin/api-access", s, msg, ""), nil
}
