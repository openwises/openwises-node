package instanceweb

import (
	"bytes"
	"net/http"
	"strings"
	"text/template"
)

// The ops-pages area (ops_*): the last instance-side admin pages of
// web.py, previously served by the Python fallback.
//
//   GET  /admin/server                     deployment initialization
//   GET  /admin/software                   software list / official updates
//   POST /admin/update/check|apply|settings vendor update channel (ops_update.go)
//   GET+POST /admin/settings/ide-ai        managed Codex preferences
//   /admin/dist, /admin/dist/token, /admin/dist/issue,
//   /admin/dist/{id}, /admin/dist/{id}/renew|revoke   vendor distribution (ops_dist.go)

func init() {
	registerRoutes(
		route{methods("GET"), exact("/admin/server"), (*App).opsServer},
		route{methods("GET"), exact("/admin/software"), (*App).opsSoftware},
		route{methods("POST"), exact("/admin/update/check"), (*App).opsUpdateCheck},
		route{methods("POST"), exact("/admin/update/apply"), (*App).opsUpdateApply},
		route{methods("POST"), exact("/admin/update/settings"), (*App).opsUpdateSettingsSave},
		route{methods("GET"), exact("/admin/settings/ide-ai"), (*App).opsIdeAIPage},
		route{methods("POST"), exact("/admin/settings/ide-ai"), (*App).opsIdeAISave},
		route{methods("POST"), exact("/admin/dist/token"), (*App).opsDistToken},
		route{methods("GET"), exact("/admin/dist"), (*App).opsDistPage},
		route{methods("POST"), exact("/admin/dist/issue"), (*App).opsDistIssue},
		route{methods("GET"), pattern("/admin/dist/{dist_id}"), (*App).opsDistDetail},
		route{methods("POST"), pattern("/admin/dist/{dist_id}/renew"), (*App).opsDistRenew},
		route{methods("POST"), pattern("/admin/dist/{dist_id}/revoke"), (*App).opsDistRevoke},
	)
	templateFuncHooks = append(templateFuncHooks, func(*Renderer, string) template.FuncMap {
		return template.FuncMap{
			// str.partition(sep)[0]
			"ops_partition0": func(s, sep any) string {
				before, _, _ := strings.Cut(pyStr(s), pyStr(sep))
				return before
			},
		}
	})
}

// GET /admin/server
func (a *App) opsServer(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	st := a.Settings
	return a.admRender(r, "admin_server", s, map[string]any{"script_url": st.BaseURL + "/server-setup.sh",
		"ssh_port": int64(st.SSHPort), "ssh_host": st.SSHHost, "ssh_enabled": st.SSHEnabled})
}

// GET /admin/settings/ide-ai
func (a *App) opsIdeAIPage(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	p := a.opsCodexPreferences(r)
	return a.admRender(r, "admin_ide_ai", s, map[string]any{"codex_preferences": map[string]any{
		"enabled": p.enabled, "model": p.model, "responses_verified": p.responsesVerified}})
}

// opsCodexPreferences is ide_codex.preferences(): the default when the
// gateway URL normalizer is not wired (Python's except branch).
func (a *App) opsCodexPreferences(r *http.Request) ideCodexPrefs {
	base := a.ideDeps().baseURL
	if base == nil {
		return ideCodexPrefs{}
	}
	return a.ideCodexPreferences(r.Context(), base)
}

// POST /admin/settings/ide-ai
func (a *App) opsIdeAISave(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if expected := canonicalOrigin(a.Settings.BaseURL); expected == "" || r.Header.Get("Origin") != expected {
		return textResponse(403, "Request origin rejected"), nil
	}
	form, err := a.form(r, s)
	if err != nil {
		return nil, err
	}
	get := func(k string) string { v, _ := formGet(form, k); return v }
	enabled, verified := get("enabled") == "1", get("responses_verified") == "1"
	model := admStrip(get("model"))
	invalid := func() (*response, error) {
		msg := "启用前请填写有效模型，并确认接口兼容性。"
		if a.lang(r) == "en" {
			msg = "Enter a valid model and confirm compatibility before enabling."
		}
		return a.redirect("/admin/settings/ide-ai", s, "", msg), nil
	}
	if (model != "" && !ideCodexModel.MatchString(model)) || (enabled && (model == "" || !verified)) {
		return invalid()
	}
	base := a.ideDeps().baseURL
	if base == nil {
		return invalid() // gateway_base_url unavailable: CodexConfigError (a ValueError)
	}
	gw, err := base(a.Settings.GatewayPublicURL)
	if err != nil {
		return invalid()
	}
	profile := NewOMap()
	profile.Set("schema", int64(1))
	profile.Set("enabled", enabled)
	profile.Set("model", model)
	profile.Set("responses_verified", verified)
	profile.Set("gateway_url", gw)
	var b bytes.Buffer
	if err := (pyEncoder{ascii: true, sep: ", ", kv: ": "}).encode(&b, profile); err != nil {
		return nil, err
	}
	blob, err := a.Store.Encrypt(b.String())
	if err != nil {
		return nil, err
	}
	c := r.Context()
	if _, err := a.Store.DB.ExecContext(c, "INSERT INTO kv_store(key,value,updated_at) VALUES(?,?,?) "+
		"ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
		"ide_codex_profile", blob, a.nowUnix()); err != nil {
		return nil, err
	}
	if err := a.audit(c, nil, actorOf(s), "ide.codex.preferences", "",
		"model and compatibility attestation; no credentials or model request"); err != nil {
		return nil, err
	}
	return a.redirect("/admin/settings/ide-ai", s, a.tr(r, "已保存"), ""), nil
}
