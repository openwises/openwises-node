package instanceweb

import (
	"errors"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/modproxy"
)

// web.py admin routes of the moderation / review / request-log area (mdp):
// the legacy combined moderation history (read-only archive), the retired
// legacy settings POST, the review centre (prompt audit and content
// moderation settings), the captured request text and the gateway
// request log.
//
// Tables: moderation_events is created by the moderation proxy, and
// review_events / request_audit_records by prompt_audit.init (Python web
// lifespan or modproxy); this package never creates them. The history page
// reproduces Python's absent-table empty state itself; the review centre
// and the record view need the prompt_audit tables (feature gate).

func init() {
	registerRoutes(
		route{methods("GET"), exact("/admin/moderation/history"), (*App).mdpHistory},
		route{methods("POST"), exact("/admin/moderation"), (*App).mdpLegacySave},
		route{methods("GET"), exact("/admin/moderation"), (*App).mdpEntry},
		route{methods("GET"), pattern("/admin/review/{kind}"), (*App).mdpReviewPage},
		route{methods("POST"), pattern("/admin/review/{kind}"), (*App).mdpReviewSave},
		route{methods("GET"), pattern("/admin/prompt-record/{record_id}"), (*App).mdpPromptRecord},
		route{methods("GET"), exact("/admin/requests"), (*App).mdpRequests},
	)
	templateFuncHooks = append(templateFuncHooks, mdpTemplateFuncs)
}

// mdpTemplateFuncs: Jinja tests used by this area's templates (none
// returns Safe).
func mdpTemplateFuncs(_ *Renderer, _ string) template.FuncMap {
	return template.FuncMap{
		// x is sameas true
		"mdp_istrue": func(v any) bool { b, ok := v.(bool); return ok && b },
	}
}

// _MOD_CATS
var mdpModCats = map[string]string{"jailbreak": "破甲/越狱", "extraction": "套取信息",
	"malware": "恶意代码", "severe": "严重违规"}

// mdpKVOr is `kv_get(key) or def`.
func (a *App) mdpKVOr(r *http.Request, key, def string) (string, error) {
	v, ok, err := a.Store.KVGet(r.Context(), key)
	if err != nil {
		return "", err
	}
	if !ok || v == "" {
		return def, nil
	}
	return v, nil
}

// GET /admin/moderation/history
func (a *App) mdpHistory(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	c := r.Context()
	mode, err := a.mdpKVOr(r, "mod_mode", "shadow")
	if err != nil {
		return nil, err
	}
	block, err := a.mdpKVOr(r, "mod_block_score", "10")
	if err != nil {
		return nil, err
	}
	flag, err := a.mdpKVOr(r, "mod_flag_score", "5")
	if err != nil {
		return nil, err
	}
	stats := map[string]any{"total": int64(0), "blocked": int64(0), "users": int64(0), "day": int64(0)}
	perUser, rows := []map[string]any{}, []map[string]any{}
	// One try block in Python: the first failing query (moderation_events
	// absent until the proxy has run) leaves the rest at their defaults.
	func() {
		st, err := a.Store.Row(c, "SELECT COUNT(*) AS total,"+
			" COALESCE(SUM(blocked),0) AS blocked,"+
			" COUNT(DISTINCT user_id) AS users,"+
			" COALESCE(SUM(CASE WHEN created_at>=? THEN 1 ELSE 0 END),0)"+
			" AS day FROM moderation_events", a.nowUnix()-86400)
		if err != nil || st == nil {
			return
		}
		stats = st
		pu, err := a.Store.Rows(c, "SELECT e.user_id AS user_id, u.username AS username,"+
			" COUNT(*) AS hits, COALESCE(SUM(e.blocked),0) AS blocked,"+
			" MAX(e.created_at) AS last_at"+
			" FROM moderation_events e"+
			" LEFT JOIN users u ON u.id = e.user_id"+
			" GROUP BY e.user_id ORDER BY hits DESC LIMIT 50")
		if err != nil {
			return
		}
		perUser = pu
		rs, err := a.Store.Rows(c, "SELECT e.*, u.username AS username FROM moderation_events e"+
			" LEFT JOIN users u ON u.id = e.user_id"+
			" ORDER BY e.id DESC LIMIT 200")
		if err != nil {
			return
		}
		rows = rs
	}()
	for _, row := range rows {
		labels := []any{}
		for _, tok := range strings.Split(pyStr(row["categories"]), ",") {
			if tok == "" {
				continue
			}
			if l, ok := mdpModCats[tok]; ok {
				labels = append(labels, l)
			} else {
				labels = append(labels, tok)
			}
		}
		row["cat_labels"] = labels
	}
	return a.admRender(r, "admin_moderation", s, map[string]any{"stats": stats, "per_user": rowsList(perUser),
		"rows": rowsList(rows), "mode": mode, "block": block, "flag": flag})
}

// POST /admin/moderation: retired (audit #16), the legacy combined
// settings are a read-only archive; the review centre manages them.
func (a *App) mdpLegacySave(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.form(r, s); err != nil {
		return nil, err
	}
	msg := "旧版混合审核设置已停用，请在审核中心修改"
	if a.lang(r) == "en" {
		msg = "Legacy combined moderation settings are retired; change them in the review centre."
	}
	return a.redirect("/admin/review/content", s, "", msg), nil
}

// GET /admin/moderation
func (a *App) mdpEntry(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	if _, resp := a.needAdmin(r); resp != nil {
		return resp, nil
	}
	return redirectResponse("/admin/review/content", 303), nil
}

func mdpKind(kind string) bool { return kind == "prompt" || kind == "content" }

func mdpUserName(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func mdpUserID(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func mdpBit(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// GET /admin/review/{kind}
func (a *App) mdpReviewPage(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	kind := p["kind"]
	if !mdpKind(kind) {
		return newResponse(404), nil
	}
	c := r.Context()
	pa := a.mdpAudit()
	events, records, err := pa.Page(c, kind)
	if err != nil {
		return nil, err
	}
	cfg, err := pa.Config(c, kind)
	if err != nil {
		return nil, err
	}
	ev := []any{}
	for _, e := range events {
		ev = append(ev, map[string]any{"id": e.ID, "created_at": e.CreatedAt, "user_id": mdpUserID(e.UserID),
			"kind": e.Kind, "model": e.Model, "score": e.Score, "rules": e.Rules, "blocked": mdpBit(e.Blocked),
			"mode": e.Mode, "username": mdpUserName(e.Username)})
	}
	rec := []any{}
	for _, x := range records {
		rec = append(rec, map[string]any{"id": x.ID, "created_at": x.CreatedAt, "user_id": mdpUserID(x.UserID),
			"model": x.Model, "session_fp": x.SessionFP, "truncated": mdpBit(x.Truncated),
			"username": mdpUserName(x.Username)})
	}
	cm := map[string]any{"mode": cfg.Mode, "effective": cfg.Effective, "flag": cfg.Flag.String(),
		"block": cfg.Block.String(), "capture": cfg.Capture, "days": cfg.Days.String()}
	return a.admRender(r, "admin_review", s, map[string]any{"kind": kind, "cfg": cm, "events": ev, "records": rec})
}

// mdpValueError: prompt_audit.save's ValueError (validation, or config's
// int(default) on a non-numeric legacy kv value).
func mdpValueError(err error) bool {
	var re *modproxy.ErrReview
	if errors.As(err, &re) {
		return true
	}
	_, perr := modproxy.PyInt("x")
	return perr != nil && err.Error() == perr.Error()
}

// POST /admin/review/{kind}
func (a *App) mdpReviewSave(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	kind := p["kind"]
	if !mdpKind(kind) {
		return newResponse(404), nil
	}
	f, err := a.form(r, s)
	if err != nil {
		return nil, err
	}
	form := map[string]string{}
	for k := range f {
		if v, ok := formGet(f, k); ok {
			form[k] = v
		}
	}
	c := r.Context()
	if err := a.mdpAudit().Save(c, kind, form); err != nil {
		if mdpValueError(err) {
			return a.redirect("/admin/review/"+kind, s, "", a.tr(r, "审核设置无效")), nil
		}
		return nil, err
	}
	if err := a.audit(c, nil, actorOf(s), "review.settings", kind, ""); err != nil {
		return nil, err
	}
	return a.redirect("/admin/review/"+kind, s, a.tr(r, "已保存"), ""), nil
}

// GET /admin/prompt-record/{record_id}
func (a *App) mdpPromptRecord(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	id, bad := admPathInt(p["record_id"], "record_id")
	if bad != nil {
		return bad, nil
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	c := r.Context()
	pa := a.mdpAudit()
	if err := pa.Purge(c); err != nil {
		return nil, err
	}
	text, ok, err := pa.Text(c, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return newResponse(404), nil
	}
	if err := a.audit(c, nil, actorOf(s), "prompt_record.view", strconv.FormatInt(id, 10), ""); err != nil {
		return nil, err
	}
	out := textResponse(200, text)
	out.header.Set("Cache-Control", "no-store")
	out.header.Set("X-Content-Type-Options", "nosniff")
	out.header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	return out, nil
}

// mdpQueryInt is FastAPI's `name: int` query parameter (pydantic lax int
// from str, as admPathInt); values beyond int64 saturate (Python ints are
// unbounded; request_logs clamps them to 1..90 anyway).
var mdpIntRE = regexp.MustCompile(`^[+-]?\d+(_\d+)*(\.0+)?$`)

func mdpQueryInt(raw, name string) (int64, *response) {
	s := strings.TrimSpace(raw)
	if mdpIntRE.MatchString(s) {
		digits := strings.SplitN(s, ".", 2)[0]
		if n, ok := pyInt(digits); ok {
			return n, nil
		}
		if strings.HasPrefix(digits, "-") {
			return math.MinInt64, nil
		}
		return math.MaxInt64, nil
	}
	e := NewOMap()
	e.Set("type", "int_parsing")
	e.Set("loc", []any{"query", name})
	e.Set("msg", "Input should be a valid integer, unable to parse string as an integer")
	e.Set("input", raw)
	body := NewOMap()
	body.Set("detail", []any{e})
	return 0, jsonResponse(422, body)
}

func mdpLogMap(x gateway.LogRow) map[string]any {
	return map[string]any{"time": x.Time, "key_name": x.KeyName, "requested_model": x.RequestedModel,
		"served_model": x.ServedModel, "input_tokens": x.InputTokens, "output_tokens": x.OutputTokens,
		"cache_write_tokens": x.CacheWriteTokens, "cache_read_tokens": x.CacheReadTokens,
		"reasoning_tokens": x.ReasoningTokens, "total_tokens": x.TotalTokens, "cost_usd": x.CostUSD,
		"cost_known": x.CostKnown, "status": x.Status, "provider_account": x.ProviderAccount,
		"duration_ms": x.DurationMS}
}

// GET /admin/requests
func (a *App) mdpRequests(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	query := r.URL.Query()
	days := int64(7)
	if raw, ok := lastQuery(query, "days"); ok {
		n, bad := mdpQueryInt(raw, "days")
		if bad != nil {
			return bad, nil
		}
		days = n
	}
	q, _ := lastQuery(query, "q")
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	var gwErr any
	rows, err := a.mdpGateway().RequestLogs(r.Context(), days)
	if err != nil {
		// CLI diagnostics can contain account or request data.
		rows, gwErr = nil, a.tr(r, "请求记录暂不可用，请稍后重试。")
	}
	if q != "" {
		ql := gateway.PyLower(q)
		kept := rows[:0:0]
		for _, x := range rows {
			if strings.Contains(gateway.PyLower(x.RequestedModel), ql) || strings.Contains(gateway.PyLower(x.ServedModel), ql) ||
				strings.Contains(gateway.PyLower(x.KeyName), ql) || strings.Contains(gateway.PyLower(x.ProviderAccount), ql) {
				kept = append(kept, x)
			}
		}
		rows = kept
	}
	// newest first (Python's stable reverse sort)
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Time > rows[j].Time })
	var totalTokens, unknown int64
	totalCost := 0.0
	for _, x := range rows {
		totalTokens += x.TotalTokens
		if x.CostKnown {
			totalCost += x.CostUSD
		} else {
			unknown++
		}
	}
	shown := []any{}
	for i, x := range rows {
		if i >= 500 {
			break
		}
		shown = append(shown, mdpLogMap(x))
	}
	return a.admRender(r, "admin_requests", s, map[string]any{"rows": shown, "days": days, "q": q,
		"total": int64(len(rows)), "total_tokens": totalTokens, "total_cost": totalCost,
		"unknown_cost_requests": unknown, "gw_err": gwErr})
}
