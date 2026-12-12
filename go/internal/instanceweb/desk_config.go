package instanceweb

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata" // zoneinfo for user timezones even without system tzdata

	"openwises/platform/internal/nodeidentity"
)

// POST /portal/desktop/config (web.portal_desktop_config): explicit
// own-session export of the non-secret connection profile; never grants a
// desktop session.
func (a *App) deskConfig(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	reply := func(status int, body any) *response {
		resp := jsonResponse(status, body)
		resp.header.Set("Cache-Control", "no-store, private")
		resp.header.Set("Pragma", "no-cache")
		resp.header.Set("Vary", "Cookie")
		resp.header.Set("X-Content-Type-Options", "nosniff")
		return resp
	}
	u, s, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return reply(401, deskErrBody(a.tr(r, "请先登录自己的账号。"))), nil
	}
	if _, err := a.form(r, s); err != nil {
		var perm errPermission
		if errors.As(err, &perm) {
			return reply(403, deskErrBody(a.tr(r, "页面已过期，请刷新后重试。"))), nil
		}
		return nil, err
	}
	c := r.Context()
	plan, err := a.Store.Row(c, "SELECT * FROM plans WHERE id=?", u["plan_id"])
	if err != nil {
		return nil, err
	}
	now := a.nowUnix()
	if !a.deskEligible(u, plan, now) {
		return reply(403, deskErrBody(a.tr(r, "账号或套餐没有可用的 SSH 访问权限。"))), nil
	}
	profile := a.desktopProfile(u, plan, now)
	tz := "UTC"
	row, err := a.Store.Row(c, "SELECT timezone FROM user_profiles WHERE user_id=?", u["id"])
	if err != nil {
		return nil, err
	}
	if row != nil {
		tz = pyStr(row["timezone"])
	}
	resp := reply(200, deskProfileOMap(profile))
	resp.header.Set("Content-Disposition", `attachment; filename="`+a.deskDownloadFilename(u, tz, now)+`"`)
	return resp, nil
}

// deskEligible mirrors desktop_profile.eligible.
func (a *App) deskEligible(u, plan map[string]any, now int64) bool {
	exp, _ := toInt64(u["expires_at"])
	return pyStr(u["status"]) == "active" && (!truthy(u["expires_at"]) || exp > now) &&
		a.Settings.SSHEnabled && effectiveSSH(u, plan)
}

// deskProfileOMap orders desktop_profile.build's dict as Python does.
func deskProfileOMap(p map[string]any) *OMap {
	ssh, _ := p["ssh"].(map[string]any)
	readiness, _ := p["readiness"].(map[string]any)
	sm := NewOMap()
	for _, k := range []string{"host", "port", "username", "public_key_fingerprint"} {
		sm.Set(k, ssh[k])
	}
	rm := NewOMap()
	rm.Set("ready", readiness["ready"])
	rm.Set("missing", readiness["missing"])
	m := NewOMap()
	m.Set("schema_version", p["schema_version"])
	m.Set("profile_type", p["profile_type"])
	m.Set("platform_url", p["platform_url"])
	m.Set("ssh", sm)
	m.Set("workspace", p["workspace"])
	m.Set("readiness", rm)
	return m
}

var deskFilePart = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func deskPart(value, fallback string, limit int) string {
	cleaned := strings.Trim(deskFilePart.ReplaceAllString(value, "_"), "._-")
	if len(cleaned) > limit { // ASCII only after the substitution
		cleaned = cleaned[:limit]
	}
	cleaned = strings.TrimRight(cleaned, "._-")
	if cleaned == "" {
		return fallback
	}
	return cleaned
}

// deskZone mirrors ZoneInfo(name or "UTC") with the UTC fallback for
// unknown or invalid keys (ZoneInfo never resolves "Local", absolute or
// relative-escaping paths).
func deskZone(name string) *time.Location {
	if name == "" || name == "Local" || strings.HasPrefix(name, "/") || strings.Contains(name, "..") ||
		strings.ContainsRune(name, 0) {
		return time.UTC
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}

// deskDownloadFilename mirrors desktop_profile.download_filename: own
// account and configured site only; never the request Host or form data.
func (a *App) deskDownloadFilename(u map[string]any, tz string, now int64) string {
	host := "site"
	if origin := identity.CanonicalHTTPSOrigin(a.Settings.BaseURL); origin != "" {
		if p, err := url.Parse(origin); err == nil && p.Hostname() != "" {
			host = strings.ToLower(p.Hostname())
		}
	}
	date := time.Unix(now, 0).In(deskZone(tz)).Format("20060102")
	return deskPart(host, "site", 96) + "_" + deskPart(pyStr(u["username"]), "user", 64) + "_" + date + deskProfileFileSuffix
}
