package instanceweb

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
	"text/template"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/nodeidentity"
)

// Device management (desktop_management_routes.py): own devices for
// portal users, the site switch and all devices for administrators.
// Default OFF: the site switch starts disabled and cannot be enabled while
// the deployment-level PLATFORM_DESKTOP_PAIRING_ENABLED is off.

var deskLabelsEN = map[string]any{"title": "Desktop connections", "intro": "Manage future Mac and Windows client connections to this site. Web access and Web IDE are unaffected.",
	"not_configured": "Desktop connection setup is incomplete. No connection can be enabled here yet.",
	"operator_off":   "The deployment-level desktop switch is off. An operator must complete the reviewed setup before connections can be allowed.",
	"allowed":        "Site connections allowed", "blocked": "Site connections disabled", "enable": "Allow desktop connections", "disable": "Disable and revoke all devices",
	"warning":  "Disabling revokes all existing and pending device authorizations. Enabling again does not restore them.",
	"reverify": "Sign in again before changing the site switch or revoking another user's device.",
	"empty":    "No devices on this page.", "device": "Device", "owner": "User", "state": "Status", "scopes": "Permissions", "created": "Created (UTC)", "expires": "Expires (UTC)", "revoke": "Revoke", "next": "Next page", "back": "Back to panel", "saved": "Desktop authorization updated.",
	"pending": "Awaiting connection", "connected": "Connected", "expired": "Expired", "revoked": "Revoked"}

var deskLabelsZH = map[string]any{"title": "桌面连接", "intro": "管理未来 Mac、Windows 客户端与本站的连接，不影响现有网页或 Web IDE。",
	"not_configured": "桌面连接尚未完成部署配置，当前无法在此开启。",
	"operator_off":   "部署总开关处于关闭状态，需先由部署方完成审核与配置，才可允许连接。",
	"allowed":        "本站允许桌面连接", "blocked": "本站桌面连接已关闭", "enable": "允许桌面连接", "disable": "关闭并撤销全部设备",
	"warning":  "关闭将撤销已有及等待中的设备授权，再次开启不会恢复旧授权。",
	"reverify": "修改站点开关或撤销其他用户的设备前，请重新登录。",
	"empty":    "本页没有设备。", "device": "设备", "owner": "用户", "state": "状态", "scopes": "权限", "created": "创建时间（UTC）", "expires": "到期时间（UTC）", "revoke": "撤销", "next": "下一页", "back": "返回面板", "saved": "桌面授权已更新。",
	"pending": "等待连接", "connected": "已连接", "expired": "已到期", "revoked": "已撤销"}

func init() {
	templateFuncHooks = append(templateFuncHooks, func(*Renderer, string) template.FuncMap {
		return template.FuncMap{"join": deskJoin}
	})
}

// deskJoin is Jinja's |join(sep) for plain (autoescaped) values.
func deskJoin(v any, sep string) string {
	var parts []string
	switch x := v.(type) {
	case []any:
		for _, it := range x {
			parts = append(parts, pyStr(it))
		}
	case []string:
		parts = x
	}
	return strings.Join(parts, sep)
}

// deskMgmtSecure mirrors desktop_management_routes.secure (no X-Robots-Tag).
func deskMgmtSecure(resp *response) *response {
	resp.header.Set("Cache-Control", "no-store")
	resp.header.Set("Pragma", "no-cache")
	resp.header.Set("Referrer-Policy", "no-referrer")
	return resp
}

func (a *App) deskLabels(r *http.Request) map[string]any {
	if a.lang(r) == "zh" {
		return deskLabelsZH
	}
	if ul := a.uiCookieLang(r); ul != "" {
		out := map[string]any{}
		for k, v := range deskLabelsEN {
			if s, ok := v.(string); ok {
				out[k] = l8(ul, s, s)
			} else {
				out[k] = v
			}
		}
		return out
	}
	return deskLabelsEN
}

// deskManagementContext mirrors management_context(): None when not
// configured. Database errors propagate.
func (a *App) deskManagementContext() (*deskCtx, error) {
	ctx, err := a.deskContext(true)
	if err != nil {
		if deskUnconfigured(err) {
			return nil, nil
		}
		return nil, err
	}
	return ctx, nil
}

// deskRecent mirrors recent(session, now).
func deskRecent(s *OMap, now int64) bool {
	m := map[string]any{"uid": s.Value("admin_id"), "auth_at": int64(0)}
	if v, ok := s.Get("iat"); ok {
		m["auth_at"] = v
	}
	return identity.RequireRecentIdentityAuth(m, now, 300) == nil
}

var errDeskCursor = errors.New("Invalid cursor")

// deskCursor mirrors cursor(req): the optional ?before=[created_at, id].
func deskCursor(r *http.Request) (*identity.DeviceCursor, error) {
	value, _ := lastQuery(r.URL.Query(), "before")
	if value == "" {
		return nil, nil
	}
	if utf8.RuneCountInString(value) > 160 {
		return nil, errDeskCursor
	}
	v, err := parsePyJSON([]byte(value))
	if err != nil {
		return nil, errDeskCursor
	}
	list, ok := v.([]any)
	if !ok || len(list) != 2 {
		return nil, errDeskCursor
	}
	created, ok := list[0].(int64)
	id, ok2 := list[1].(string)
	if !ok || !ok2 || utf8.RuneCountInString(id) > 64 {
		return nil, errDeskCursor
	}
	return &identity.DeviceCursor{CreatedAt: created, ID: id}, nil
}

// deskForm mirrors form(req, session, origin): exact Origin, form media
// type, 8 KiB, ASCII, strict parse_qsl (max 5 fields, no repeats), then
// the CSRF-checked web._form. Every failure is errDeskForm.
var errDeskForm = errors.New("Invalid form")

func (a *App) deskForm(r *http.Request, s *OMap, origin string) (map[string][]string, error) {
	if vals := r.Header.Values("Origin"); len(vals) == 0 || vals[0] != origin {
		return nil, errDeskForm
	}
	if deskMediaType(r) != deskFormType {
		return nil, errDeskForm
	}
	body, tooLarge, err := deskReadBody(r, 8192)
	if err != nil {
		return nil, err
	}
	if tooLarge || !isASCIIString(string(body)) {
		return nil, errDeskForm
	}
	pairs, err := deskParseQSL(string(body), true, 5, false)
	if err != nil {
		return nil, errDeskForm
	}
	seen := map[string]bool{}
	for _, p := range pairs {
		if seen[p[0]] {
			return nil, errDeskForm
		}
		seen[p[0]] = true
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	f, err := a.form(r, s)
	if err != nil {
		var perm errPermission
		if errors.As(err, &perm) {
			return nil, errDeskForm
		}
		return nil, err
	}
	return f, nil
}

func deskTS(ts int64) string { return time.Unix(ts, 0).UTC().Format("2006-01-02 15:04:05") }

// deskRenderDevices mirrors render(req, session, admin=..., user=...).
func (a *App) deskRenderDevices(r *http.Request, s *OMap, admin bool, user map[string]any) (*response, error) {
	ctx, err := a.deskManagementContext()
	if err != nil {
		return nil, err
	}
	labels := a.deskLabels(r)
	list := &identity.DeviceList{}
	if ctx != nil {
		before, err := deskCursor(r)
		if err != nil {
			return deskMgmtSecure(jsonResponse(400, deskErrBody("invalid_request"))), nil
		}
		page := identity.PageRequest{Before: before}
		if admin {
			list, err = ctx.store.DevicesForAdmin(page)
		} else {
			list, err = ctx.store.DevicesForOwner(user["id"], page)
		}
		if err != nil {
			return nil, err
		}
	}
	devices := make([]any, 0, len(list.Devices))
	for _, d := range list.Devices {
		devices = append(devices, map[string]any{"id": d.ID, "user_id": d.UserID, "scopes": deskStrings(d.Scopes),
			"created_at": d.CreatedAt, "expires_at": d.ExpiresAt, "status": d.Status,
			"created_at_display": deskTS(d.CreatedAt), "expires_at_display": deskTS(d.ExpiresAt)})
	}
	path := "/portal/desktop/devices"
	if admin {
		path = "/admin/settings/desktop"
	}
	var next any
	if list.Next != nil {
		raw, err := pyJSON([]any{list.Next.CreatedAt, list.Next.ID}, false)
		if err != nil {
			return nil, err
		}
		next = path + "?" + pyURLEncode([][2]string{{"before", string(raw)}})
	}
	allowed, recent := false, true
	if ctx != nil {
		st, err := ctx.store.SiteSettings()
		if err != nil {
			return nil, err
		}
		allowed = st.Allowed
		if admin {
			recent = deskRecent(s, a.nowUnix())
		}
	}
	resp, err := a.render(r, "desktop_devices", s, map[string]any{"desktop_labels": labels, "desktop_admin": admin,
		"desktop_configured": ctx != nil, "desktop_operator": a.deskEnabled(), "desktop_allowed": allowed,
		"desktop_recent": recent, "desktop_devices": devices, "desktop_next": next})
	if err != nil {
		return nil, err
	}
	a.setSession(resp, s)
	return deskMgmtSecure(resp), nil
}

// GET /portal/desktop/devices
func (a *App) deskOwnDevices(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return deskMgmtSecure(redirectResponse("/portal/login", 303)), nil
	}
	return a.deskRenderDevices(r, s, false, u)
}

// POST /portal/desktop/devices/{device_id}/revoke
func (a *App) deskOwnRevoke(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	deviceID, bad := deskPathUUID(p["device_id"])
	if bad != nil {
		return bad, nil
	}
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return deskMgmtSecure(redirectResponse("/portal/login", 303)), nil
	}
	ctx, err := a.deskManagementContext()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		return deskMgmtSecure(jsonResponse(503, deskErrBody("site_not_configured"))), nil
	}
	if _, err := a.deskForm(r, s, ctx.store.Origin); err != nil {
		if errors.Is(err, errDeskForm) {
			return deskMgmtSecure(jsonResponse(403, deskErrBody("invalid_request"))), nil
		}
		return nil, err
	}
	if err := ctx.store.RevokeOwner(deviceID, u["id"]); err != nil {
		return nil, err
	}
	return deskMgmtSecure(a.redirect("/portal/desktop/devices", s, pyStr(a.deskLabels(r)["saved"]), "")), nil
}

// GET /admin/settings/desktop
func (a *App) deskAdminDevices(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return deskMgmtSecure(resp), nil
	}
	return a.deskRenderDevices(r, s, true, nil)
}

// POST /admin/settings/desktop/policy
func (a *App) deskAdminPolicy(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return deskMgmtSecure(resp), nil
	}
	ctx, err := a.deskManagementContext()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		return deskMgmtSecure(jsonResponse(503, deskErrBody("site_not_configured"))), nil
	}
	if !deskRecent(s, a.nowUnix()) {
		return deskMgmtSecure(redirectResponse("/admin/login", 303)), nil
	}
	fields, err := a.deskForm(r, s, ctx.store.Origin)
	if err != nil {
		if errors.Is(err, errDeskForm) {
			return deskMgmtSecure(jsonResponse(403, deskErrBody("invalid_request"))), nil
		}
		return nil, err
	}
	value, _ := formGet(fields, "allowed")
	if value != "0" && value != "1" {
		return deskMgmtSecure(jsonResponse(403, deskErrBody("invalid_request"))), nil
	}
	if value == "1" && !a.deskEnabled() {
		return deskMgmtSecure(jsonResponse(409, deskErrBody("deployment_disabled"))), nil
	}
	if err := ctx.store.SetSiteAllowed(value == "1", actorOf(s)); err != nil {
		return nil, err
	}
	return deskMgmtSecure(a.redirect("/admin/settings/desktop", s, pyStr(a.deskLabels(r)["saved"]), "")), nil
}

// POST /admin/settings/desktop/devices/{device_id}/revoke
func (a *App) deskAdminRevoke(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	deviceID, bad := deskPathUUID(p["device_id"])
	if bad != nil {
		return bad, nil
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return deskMgmtSecure(resp), nil
	}
	ctx, err := a.deskManagementContext()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		return deskMgmtSecure(jsonResponse(503, deskErrBody("site_not_configured"))), nil
	}
	if !deskRecent(s, a.nowUnix()) {
		return deskMgmtSecure(redirectResponse("/admin/login", 303)), nil
	}
	if _, err := a.deskForm(r, s, ctx.store.Origin); err != nil {
		if errors.Is(err, errDeskForm) {
			return deskMgmtSecure(jsonResponse(403, deskErrBody("invalid_request"))), nil
		}
		return nil, err
	}
	if _, err := ctx.store.RevokeAdmin(deviceID, actorOf(s)); err != nil {
		return nil, err
	}
	return deskMgmtSecure(a.redirect("/admin/settings/desktop", s, pyStr(a.deskLabels(r)["saved"]), "")), nil
}
