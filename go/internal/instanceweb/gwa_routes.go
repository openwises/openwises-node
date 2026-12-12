package instanceweb

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"text/template"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/upstreamauth"
)

// web.py gateway admin pages: native upstream authentication
// (/admin/upstream-auth*), upstream configuration (/admin/upstreams*) and
// channel monitoring (/admin/channels*). Seams: gwa_deps.go.

func init() {
	registerRoutes(
		route{methods("GET"), exact("/admin/upstream-auth"), (*App).gwaAuthPage},
		route{methods("POST"), exact("/admin/upstream-auth/connect"), (*App).gwaAuthConnect},
		route{methods("POST"), exact("/admin/upstream-auth/begin"), (*App).gwaAuthBegin},
		route{methods("GET"), pattern("/admin/upstream-auth/flow/{flow_id}"), (*App).gwaAuthFlow},
		route{methods("POST"), pattern("/admin/upstream-auth/flow/{flow_id}"), (*App).gwaAuthAction},
		route{methods("GET"), exact("/admin/upstreams"), (*App).gwaUpstreams},
		route{methods("POST"), exact("/admin/upstreams"), (*App).gwaUpstreamAdd},
		route{methods("POST"), pattern("/admin/upstreams/{pid}/{action}"), (*App).gwaUpstreamAction},
		route{methods("POST"), exact("/admin/upstreams/import-env"), (*App).gwaUpstreamImportEnv},
		route{methods("GET"), exact("/admin/upstreams/scan"), (*App).gwaUpstreamScan},
		route{methods("POST"), exact("/admin/upstreams/import"), (*App).gwaUpstreamImport},
		route{methods("GET"), exact("/admin/channels"), (*App).gwaChannels},
		route{methods("POST"), pattern("/admin/channels/{pid}/test"), (*App).gwaChannelTest},
	)
	templateFuncHooks = append(templateFuncHooks, gwaTemplateFuncs)
}

func gwaTemplateFuncs(_ *Renderer, _ string) template.FuncMap {
	return template.FuncMap{
		// s[0] of a non-empty str (the upstream logo letter).
		"gwa_first": func(v any) string {
			for _, r := range pyStr(v) {
				return string(r)
			}
			return ""
		},
	}
}

const (
	gwaAuthURL      = "/admin/upstream-auth"
	gwaUpstreamsURL = "/admin/upstreams"
	gwaChannelsURL  = "/admin/channels"
)

// ---------- /admin/upstream-auth ----------

func gwaIsAuthErr(err error) (string, bool) {
	var ae *upstreamauth.AuthError
	if errors.As(err, &ae) {
		return ae.Msg, true
	}
	return "", false
}

// gwaAuthOwner mirrors web._auth_owner: "admin:<id>" for an int admin_id > 0.
func gwaAuthOwner(s *OMap) (string, error) {
	if id, ok := s.Value("admin_id").(int64); ok && id > 0 {
		return "admin:" + strconv.FormatInt(id, 10), nil
	}
	return "", &upstreamauth.AuthError{Msg: "请重新登录管理员账号。"}
}

// gwaAuthFail is `except upstream_auth.AuthError: redirect(error=tr(str(e)))`;
// any other error propagates (500), as in Python.
func (a *App) gwaAuthFail(r *http.Request, s *OMap, err error) (*response, error) {
	if msg, ok := gwaIsAuthErr(err); ok {
		return a.redirect(gwaAuthURL, s, "", a.tr(r, msg)), nil
	}
	return nil, err
}

// gwaAuthRender is web._auth_page.
func (a *App) gwaAuthRender(r *http.Request, s *OMap, ctx map[string]any) (*response, error) {
	resp, err := a.admRender(r, "admin_upstream_auth", s, ctx)
	if err != nil {
		return nil, err
	}
	resp.header.Set("Cache-Control", "no-store")
	resp.header.Set("Referrer-Policy", "no-referrer")
	return resp, nil
}

// gwaMethodMaps: catalog rows as the template reads them (type is str()).
func gwaMethodMaps(ms []upstreamauth.Method) []any {
	out := make([]any, 0, len(ms))
	for _, m := range ms {
		row := map[string]any{"id": m.ID, "name": m.Name, "label": m.Label, "type": gwaPyStr(m.Type)}
		if m.Kind == upstreamauth.KindPlugin {
			row["supported"] = m.Supported
		}
		out = append(out, row)
	}
	return out
}

// gwaFlowMap: AuthFlows.view() as the template reads it.
func gwaFlowMap(v *upstreamauth.View) (map[string]any, error) {
	m := map[string]any{"id": v.ID, "name": v.Name, "state": gwaScalar(v.State), "state_label": v.StateLabel,
		"url": v.URL, "code": v.Code, "paste_callback": v.PasteCallback, "instructions": v.Instructions}
	if v.Prompt != nil {
		p := v.Prompt
		opts := []any{}
		if gwaTruthy(p.Options) {
			items, err := gwaIter(p.Options)
			if err != nil {
				return nil, err
			}
			for _, it := range items {
				o := map[string]any{"value": "", "label": ""}
				if obj, ok := it.(*upstreamauth.Object); ok {
					for _, k := range []string{"value", "label"} {
						if x, ok := obj.Lookup(k); ok {
							o[k] = gwaPyStr(x)
						}
					}
				}
				opts = append(opts, o)
			}
		}
		placeholder := ""
		if gwaTruthy(p.Placeholder) {
			placeholder = gwaPyStr(p.Placeholder)
		}
		m["prompt"] = map[string]any{"type": gwaScalar(p.Type), "message": gwaPyStr(p.Message),
			"placeholder": placeholder, "options": opts}
	}
	return m, nil
}

// GET /admin/upstream-auth
func (a *App) gwaAuthPage(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	ready := true
	methods, err := a.gwaAuth().flows.Methods()
	if err != nil {
		if _, ok := gwaIsAuthErr(err); !ok {
			return nil, err
		}
		methods, ready = nil, false
	}
	// 「重新生成链接」 after this admin's sign-in link expired (1.0.13).
	again := ""
	if owner, e := gwaAuthOwner(s); e == nil {
		if le, ok := a.gwaAuth().flows.(interface{ LastExpired(string) string }); ok {
			if want := le.LastExpired(owner); want != "" {
				for _, m := range methods {
					if m.ID == want {
						again = want
					}
				}
			}
		}
	}
	return a.gwaAuthRender(r, s, map[string]any{"methods": gwaMethodMaps(methods), "ready": ready, "flow": nil, "again_method": again})
}

// POST /admin/upstream-auth/connect
func (a *App) gwaAuthConnect(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.usrFormOf(r, s); err != nil {
		return nil, err
	}
	if err := a.gwaAuth().start(); err != nil {
		return a.gwaAuthFail(r, s, err)
	}
	return a.redirect(gwaAuthURL, s, "", ""), nil
}

// POST /admin/upstream-auth/begin
func (a *App) gwaAuthBegin(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	f, err := a.usrFormOf(r, s)
	if err != nil {
		return nil, err
	}
	methodID := f.Str("method")
	if c, ok := f.Get("confirm"); !ok || c != "yes" {
		return a.redirect(gwaAuthURL, s, "", a.tr(r, "请确认开始账号授权。")), nil
	}
	owner, err := gwaAuthOwner(s)
	if err != nil {
		return a.gwaAuthFail(r, s, err)
	}
	flows := a.gwaAuth().flows
	fid, err := flows.Prepare(owner, methodID)
	if err != nil {
		return a.gwaAuthFail(r, s, err)
	}
	if _, err := flows.Advance(owner, fid, nil, nil); err != nil {
		return a.gwaAuthFail(r, s, err)
	}
	if err := a.audit(r.Context(), nil, owner, "upstream.auth.begin", methodID, "native authentication"); err != nil {
		return nil, err
	}
	return a.redirect(gwaAuthURL+"/flow/"+fid, s, "", ""), nil
}

// GET /admin/upstream-auth/flow/{flow_id}
func (a *App) gwaAuthFlow(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	owner, err := gwaAuthOwner(s)
	if err != nil {
		return a.gwaAuthFail(r, s, err)
	}
	v, err := a.gwaAuth().flows.View(owner, p["flow_id"])
	if err != nil {
		return a.gwaAuthFail(r, s, err)
	}
	flow, err := gwaFlowMap(v)
	if err != nil {
		return nil, err
	}
	return a.gwaAuthRender(r, s, map[string]any{"methods": []any{}, "ready": true, "flow": flow})
}

// POST /admin/upstream-auth/flow/{flow_id}
func (a *App) gwaAuthAction(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	f, err := a.usrFormOf(r, s)
	if err != nil {
		return nil, err
	}
	id := p["flow_id"]
	owner, err := gwaAuthOwner(s)
	if err != nil {
		return a.gwaAuthFail(r, s, err)
	}
	flows := a.gwaAuth().flows
	action := f.Str("action") // None and "" both match no action
	switch action {
	case "cancel":
		if err := flows.Cancel(owner, id); err != nil {
			return a.gwaAuthFail(r, s, err)
		}
		return a.redirect(gwaAuthURL, s, "", ""), nil
	case "poll":
		_, err = flows.Poll(owner, id)
	case "callback":
		_, err = flows.Callback(owner, id, f.Str("callback"))
	case "answer":
		answer, apiKey := f.Str("answer"), f.Str("api_key")
		_, err = flows.Advance(owner, id, &answer, &apiKey)
	default:
		err = &upstreamauth.AuthError{Msg: "未知认证操作。"}
	}
	if err != nil {
		return a.gwaAuthFail(r, s, err)
	}
	return a.redirect(gwaAuthURL+"/flow/"+id, s, "", ""), nil
}

// ---------- /admin/upstreams ----------

// gwaCNKeywords is web._CN_VENDOR_KEYWORDS.
var gwaCNKeywords = []string{"deepseek", "moonshot", "kimi", "zhipu", "glm", "qwen",
	"doubao", "wenxin", "ernie", "spark", "xfyun", "minimax",
	"yi-", "lingyi", "hunyuan", "tencent", "baidu", "alibaba",
	"bytedance", "stepfun", "baichuan", "01.ai"}

// gwaGroupPresets is web._group_presets.
func gwaGroupPresets(presets []gateway.Preset) map[string]any {
	cn, foreign := []any{}, []any{}
	for _, p := range presets {
		hay := gateway.PyLower(p.Name + " " + p.Code)
		hit := false
		for _, k := range gwaCNKeywords {
			if strings.Contains(hay, k) {
				hit = true
				break
			}
		}
		pair := []any{p.Name, p.Code}
		if hit {
			cn = append(cn, pair)
		} else {
			foreign = append(foreign, pair)
		}
	}
	return map[string]any{"cn": cn, "foreign": foreign}
}

// gwaPlansUsing is web._plans_using_provider.
func gwaPlansUsing(plans []map[string]any, providerID string) []any {
	hit := []any{}
	pid := gateway.PyLower(providerID)
	for _, p := range plans {
		pats := gateway.PySplit(pyStrOrEmpty(p["models"]))
		if len(pats) == 0 {
			hit = append(hit, p["name"])
			continue
		}
		for _, pat := range pats {
			base := gateway.PyLower(strings.SplitN(pat, "/", 2)[0])
			if base == pid || gateway.PyLower(pat) == pid {
				hit = append(hit, p["name"])
				break
			}
		}
	}
	return hit
}

// pyStrOrEmpty is `(value or "")` for a text column.
func pyStrOrEmpty(v any) string {
	if !truthy(v) {
		return ""
	}
	return pyStr(v)
}

// GET /admin/upstreams
func (a *App) gwaUpstreams(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	ups, err := a.Store.Rows(c, "SELECT * FROM upstreams ORDER BY created_at")
	if err != nil {
		return nil, err
	}
	plans, err := a.Store.Rows(c, "SELECT id, name, models FROM plans ORDER BY name")
	if err != nil {
		return nil, err
	}
	gw := a.gwaGW()
	presets, err := gw.Presets(c)
	if err != nil {
		if !gwaIsGatewayErr(err) {
			return nil, err
		}
		presets = nil
	}
	enriched := []any{}
	for _, up := range ups {
		d := map[string]any{}
		for k, v := range up {
			d[k] = v
		}
		pid := pyStr(up["provider_id"])
		all := gw.ProviderModels(c, pid)
		if len(all) == 0 {
			all = gateway.PySplit(pyStrOrEmpty(up["models"]))
		}
		list := []any{}
		for i, m := range all {
			if i == 12 {
				break
			}
			list = append(list, m)
		}
		more := int64(0)
		if len(all) > 12 {
			more = int64(len(all) - 12)
		}
		d["model_count"], d["model_list"], d["model_more"] = int64(len(all)), list, more
		d["used_by"] = gwaPlansUsing(plans, pid)
		d["key_status"] = "set"
		if pyEq(up["kind"], "local") {
			d["key_status"] = "none"
		}
		enriched = append(enriched, d)
	}
	importable := []any{}
	for _, src := range gw.ScanImportable(c, true) {
		importable = append(importable, gwaImportableMap(src).Map())
	}
	page := map[string]any{"ups": enriched, "preset_groups": gwaGroupPresets(presets), "importable": importable}
	a.gwaSeatContext(r, page)
	return a.admRender(r, "admin_upstreams", s, page)
}

// gwaImportableMap is one scan_importable dict, keys in source order
// ({**tool, path, exists, found, context_ready, imported, can_import,
// **summary}).
func gwaImportableMap(src gateway.ImportSource) *OMap {
	m := NewOMap()
	m.Set("tool", src.Tool)
	m.Set("name", src.Name)
	m.Set("relpath", src.RelPath)
	m.Set("desc", src.Desc)
	m.Set("path", src.Path)
	m.Set("exists", src.Exists)
	m.Set("found", src.Found)
	m.Set("context_ready", src.ContextReady)
	m.Set("imported", src.Imported)
	m.Set("can_import", src.CanImport)
	if sm := src.Summary; sm != nil {
		m.Set("account_state_known", sm.AccountStateKnown)
		m.Set("account_count", int64(sm.AccountCount))
		m.Set("current_account_known", sm.CurrentAccountKnown)
		m.Set("enabled_count", int64(sm.EnabledCount))
		m.Set("quota_exhausted", sm.QuotaExhausted)
	} else {
		// absent keys: Jinja Undefined (falsy); the JSON scan omits them.
		m.Set("account_state_known", false)
		m.Set("account_count", int64(0))
		m.Set("quota_exhausted", false)
	}
	return m
}

// gwaIsGatewayErr is gateway.GatewayError.
func gwaIsGatewayErr(err error) bool {
	var ie *I18nError
	if errors.As(err, &ie) {
		return ie.Kind == "GatewayError"
	}
	return gateway.IsGatewayError(err)
}

func gwaIsValueErr(err error) bool {
	var ve *gateway.ValueError
	var ie *I18nError
	return errors.As(err, &ve) || errors.As(err, &ie) && ie.Kind == "UserError"
}

// POST /admin/upstreams
func (a *App) gwaUpstreamAdd(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	f, err := a.usrFormOf(r, s)
	if err != nil {
		return nil, err
	}
	pid := gateway.PyLower(gateway.PyStrip(f.Str("provider_id")))
	kind, _ := f.Get("kind")
	fail := func(err error) (*response, error) {
		if gwaIsValueErr(err) || gwaIsGatewayErr(err) {
			return a.redirect(gwaUpstreamsURL, s, "", a.trf(r, "添加失败：{e}", "e", a.emsgAny(r, err))), nil
		}
		return nil, err
	}
	row, err := a.Store.Row(c, "SELECT 1 FROM upstreams WHERE provider_id=?", pid)
	if err != nil {
		return nil, err
	}
	if row != nil {
		return fail(userErr("这个 ID 已经用过了"))
	}
	var name, url, models string
	gw := a.gwaGW()
	switch kind {
	case "preset":
		preset := f.Str("preset")
		key := gateway.PyStrip(f.Str("key"))
		if key == "" {
			return fail(userErr("请填写 API key"))
		}
		if err := gw.AddPreset(c, preset, key, pid); err != nil {
			return fail(err)
		}
		name, url, models = preset, "（"+preset+" 官方接口）", ""
	case "api", "local":
		name = gateway.PyStrip(f.Str("name"))
		url = gateway.PyStrip(f.Str("url"))
		models = strings.Join(gateway.PySplit(strings.ReplaceAll(f.Str("models"), ",", " ")), " ")
		key := gateway.PyStrip(f.Str("key"))
		if kind == "api" && key == "" {
			return fail(userErr("按用量计费的 API 需要填写 key"))
		}
		if err := gw.AddUpstream(c, pid, name, url, key, strings.Join(gateway.PySplit(models), ",")); err != nil {
			return fail(err)
		}
	default:
		return fail(userErr("请选择上游类型"))
	}
	dbKind := "api"
	if kind == "local" {
		dbKind = "local"
	}
	if _, err := a.Store.DB.ExecContext(c, "INSERT INTO upstreams (provider_id, name, kind, url, models, created_at) VALUES (?,?,?,?,?,?)",
		pid, name, dbKind, url, models, a.nowUnix()); err != nil {
		return nil, err
	}
	if err := a.audit(c, nil, actorOf(s), "upstream.add", pid, name); err != nil {
		return nil, err
	}
	return a.redirect(gwaUpstreamsURL, s, a.trf(r, "已添加上游 {pid}。建议点一下「自检」确认可用。", "pid", pid), ""), nil
}

// gwaTail is s[-n:] over code points.
func gwaTail(s string, n int) string {
	rs := []rune(s)
	if len(rs) > n {
		rs = rs[len(rs)-n:]
	}
	return string(rs)
}

// gwaHead is s[:n] over code points.
func gwaHead(s string, n int) string {
	rs := []rune(s)
	if len(rs) > n {
		rs = rs[:n]
	}
	return string(rs)
}

func gwaBit(ok bool) int64 {
	if ok {
		return 1
	}
	return 0
}

// POST /admin/upstreams/{pid}/{action}
func (a *App) gwaUpstreamAction(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.usrFormOf(r, s); err != nil {
		return nil, err
	}
	pid, gw := p["pid"], a.gwaGW()
	switch p["action"] {
	case "test":
		ok, out, err := gw.TestUpstream(c, pid)
		if err != nil {
			return nil, err
		}
		if _, err := a.Store.DB.ExecContext(c, "UPDATE upstreams SET last_test_at=?, last_test_ok=?, last_test_out=? WHERE provider_id=?",
			a.nowUnix(), gwaBit(ok), gwaTail(out, 2000), pid); err != nil {
			return nil, err
		}
		detail := "failed"
		if ok {
			detail = "ok"
		}
		if err := a.audit(c, nil, actorOf(s), "upstream.test", pid, detail); err != nil {
			return nil, err
		}
		if ok {
			return a.redirect(gwaUpstreamsURL, s, pid+" 自检通过", ""), nil
		}
		return a.redirect(gwaUpstreamsURL, s, "", pid+" 自检失败"), nil
	case "delete":
		if err := gw.RemoveUpstream(c, pid); err != nil {
			if !gwaIsGatewayErr(err) {
				return nil, err
			}
			return a.redirect(gwaUpstreamsURL, s, "", a.trf(r, "删除失败：{e}", "e", a.emsgAny(r, err))), nil
		}
		if _, err := a.Store.DB.ExecContext(c, "DELETE FROM upstreams WHERE provider_id=?", pid); err != nil {
			return nil, err
		}
		if err := a.audit(c, nil, actorOf(s), "upstream.delete", pid, ""); err != nil {
			return nil, err
		}
		return a.redirect(gwaUpstreamsURL, s, a.trf(r, "已删除上游 {pid}", "pid", pid), ""), nil
	}
	return a.redirect(gwaUpstreamsURL, s, "", a.tr(r, "未知操作")), nil
}

// POST /admin/upstreams/import-env
func (a *App) gwaUpstreamImportEnv(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	f, err := a.usrFormOf(r, s)
	if err != nil {
		return nil, err
	}
	preset := gateway.PyStrip(f.Str("preset"))
	envName := ""
	for _, e := range gateway.EnvKeyMap {
		if e.Preset == preset {
			envName = e.Env
			break
		}
	}
	if envName == "" {
		return a.redirect(gwaUpstreamsURL, s, "", a.trf(r, "未知的厂商：{preset}", "preset", preset)), nil
	}
	key := a.gwaGetenv(envName)
	if key == "" {
		return a.redirect(gwaUpstreamsURL, s, "", a.trf(r, "环境变量 {env_name} 未设置", "env_name", envName)), nil
	}
	if err := a.gwaGW().AddPreset(c, preset, key, preset); err != nil {
		if !gwaIsGatewayErr(err) {
			return nil, err
		}
		return a.redirect(gwaUpstreamsURL, s, "", a.trf(r, "导入失败：{e}", "e", a.emsgAny(r, err))), nil
	}
	if err := a.audit(c, nil, actorOf(s), "upstream.import-env", preset, "从环境变量 "+envName+" 导入"); err != nil {
		return nil, err
	}
	return a.redirect(gwaUpstreamsURL, s, a.trf(r, "已从环境变量导入 {preset}。", "preset", preset), ""), nil
}

// GET /admin/upstreams/scan
func (a *App) gwaUpstreamScan(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	if _, resp := a.needAdmin(r); resp != nil {
		return resp, nil
	}
	out := []any{}
	for _, src := range a.gwaGW().ScanImportable(r.Context(), true) {
		m := gwaImportableMap(src)
		if src.Summary == nil {
			for _, k := range []string{"account_state_known", "account_count", "quota_exhausted"} {
				m.Pop(k)
			}
		}
		out = append(out, m)
	}
	return jsonResponse(200, out), nil
}

var gwaImportMessages = map[string]string{
	"added":   "网关已新增账号。原配置文件会保留；请查看账号状态和剩余额度。",
	"updated": "网关已有账号，登录信息已更新。原配置文件会保留。",
	"exists":  "该登录信息已在网关中，无需重复导入。原配置文件会保留。",
}

// POST /admin/upstreams/import
func (a *App) gwaUpstreamImport(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	f, err := a.usrFormOf(r, s)
	if err != nil {
		return nil, err
	}
	tool, path := gateway.PyStrip(f.Str("tool")), gateway.PyStrip(f.Str("path"))
	unconfirmed := a.redirect(gwaUpstreamsURL, s, "", a.tr(r, gateway.ImportUnconfirmed))
	receipt, err := a.gwaGW().ImportAccounts(c, tool, path)
	if err != nil {
		// Never put CLI errors, submitted paths or tools into signed cookies.
		if gwaIsGatewayErr(err) || gwaIsValueErr(err) {
			return unconfirmed, nil
		}
		return nil, err
	}
	msg, ok := gwaImportMessages[receipt]
	if !ok {
		return unconfirmed, nil
	}
	action := "upstream.import"
	if receipt == "exists" {
		action = "upstream.import.skip"
	}
	if err := a.audit(c, nil, actorOf(s), action, tool, receipt); err != nil {
		return nil, err
	}
	return a.redirect(gwaUpstreamsURL, s, a.tr(r, msg), ""), nil
}

// ---------- /admin/channels ----------

// GET /admin/channels
func (a *App) gwaChannels(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	// {p["id"]: p for p in providers_status()}: first position, last value.
	var order []string
	byID := map[string]gateway.ProviderRow{}
	for _, p := range a.gwaGW().ProvidersStatus(c) {
		if _, ok := byID[p.ID]; !ok {
			order = append(order, p.ID)
		}
		byID[p.ID] = p
	}
	ups, err := a.Store.Rows(c, "SELECT * FROM upstreams ORDER BY created_at")
	if err != nil {
		return nil, err
	}
	channels := []any{}
	seen := map[string]bool{}
	for _, u := range ups {
		pid := pyStr(u["provider_id"])
		gp, in := byID[pid]
		seen[pid] = true
		channels = append(channels, map[string]any{
			"provider_id": u["provider_id"], "name": u["name"], "kind": u["kind"], "url": u["url"],
			"models": u["models"], "gw_models": gp.Models, "in_gateway": in,
			"last_test_at": u["last_test_at"], "last_test_ok": u["last_test_ok"], "last_test_ms": u["last_test_ms"],
			"last_test_out": u["last_test_out"], "created_at": u["created_at"]})
	}
	for _, pid := range order {
		if seen[pid] {
			continue
		}
		gp := byID[pid]
		channels = append(channels, map[string]any{
			"provider_id": pid, "name": gp.Name, "kind": "external", "url": "", "models": gp.Models,
			"gw_models": gp.Models, "in_gateway": true, "last_test_at": nil, "last_test_ok": nil,
			"last_test_ms": nil, "last_test_out": "", "created_at": nil})
	}
	return a.admRender(r, "admin_channels", s, map[string]any{"channels": channels})
}

// POST /admin/channels/{pid}/test
func (a *App) gwaChannelTest(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	c := r.Context()
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.usrFormOf(r, s); err != nil {
		return nil, err
	}
	pid := p["pid"]
	ok, ms, out, err := a.gwaGW().ProviderHealth(c, pid)
	if err != nil {
		return nil, err
	}
	var msArg any
	msText := "?"
	if ms != nil {
		msArg, msText = *ms, strconv.FormatInt(*ms, 10)
	}
	row, err := a.Store.Row(c, "SELECT 1 FROM upstreams WHERE provider_id=?", pid)
	if err != nil {
		return nil, err
	}
	if row != nil {
		if _, err := a.Store.DB.ExecContext(c, "UPDATE upstreams SET last_test_at=?, last_test_ok=?, last_test_ms=?, last_test_out=? WHERE provider_id=?",
			a.nowUnix(), gwaBit(ok), msArg, gwaTail(out, 2000), pid); err != nil {
			return nil, err
		}
	}
	state := "failed"
	if ok {
		state = "ok"
	}
	if err := a.audit(c, nil, actorOf(s), "channel.test", pid, state+"/"+msText+"ms"); err != nil {
		return nil, err
	}
	if ok {
		lat := ""
		if ms != nil {
			lat = "（" + msText + "ms）"
		}
		return a.redirect(gwaChannelsURL, s, a.trf(r, "{pid} 连通正常{lat}", "pid", pid, "lat", lat), ""), nil
	}
	return a.redirect(gwaChannelsURL, s, "", a.trf(r, "{pid} 测试失败：{out}", "pid", pid, "out", gwaHead(out, 200))), nil
}

// ---------- Python value helpers for native JSON values ----------

// gwaScalar keeps strings for template comparisons and str()s the rest.
func gwaScalar(v any) any {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return nil
	}
	return gwaPyStr(v)
}

func gwaTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case upstreamauth.Int:
		return x.String() != "0"
	case float64:
		return x != 0
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case *upstreamauth.Object:
		return x.Len() > 0
	}
	return true
}

// gwaIter is Jinja iteration over a native JSON value.
func gwaIter(v any) ([]any, error) {
	switch x := v.(type) {
	case []any:
		return x, nil
	case string:
		out := []any{}
		for _, r := range x {
			out = append(out, string(r))
		}
		return out, nil
	case *upstreamauth.Object:
		out := []any{}
		for _, k := range x.Keys() {
			out = append(out, k)
		}
		return out, nil
	}
	return nil, errors.New("upstream auth prompt options are not iterable")
}

// gwaPyStr is Python str() of a native JSON value.
func gwaPyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case upstreamauth.Int:
		return x.String()
	case float64:
		switch {
		case math.IsNaN(x):
			return "nan"
		case math.IsInf(x, 1):
			return "inf"
		case math.IsInf(x, -1):
			return "-inf"
		}
		return gateway.PyFloatRepr(x)
	case string:
		return x
	case []any:
		parts := make([]string, len(x))
		for i, it := range x {
			parts[i] = gwaPyRepr(it)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case *upstreamauth.Object:
		keys := x.Keys()
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, gwaPyRepr(k)+": "+gwaPyRepr(x.Get(k)))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return pyStr(v)
}

// gwaPyRepr is repr() for the same values (str repr for printable text).
func gwaPyRepr(v any) string {
	s, ok := v.(string)
	if !ok {
		return gwaPyStr(v)
	}
	q := "'"
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		q = `"`
	}
	var b strings.Builder
	b.WriteString(q)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case string(r) == q:
			b.WriteString(`\` + q)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			b.WriteString(`\x` + strconv.FormatInt(int64(r)|0x100, 16)[1:])
		default:
			b.WriteRune(r)
		}
	}
	b.WriteString(q)
	return b.String()
}
