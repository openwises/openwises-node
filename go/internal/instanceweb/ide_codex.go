package instanceweb

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Port of ide_codex.connection_status / prepare and the ai_access checks
// they use (account_access, assert_current_key, model_allowed). Host
// effects go through IdeCodexRuntime; gateway.usage(strict=True) is
// App.Gateway; gateway_base_url is IdeGatewayBaseURL.

// IdeCodexState is ide_codex.ConnectionState.
type IdeCodexState struct {
	Code       string
	CanPrepare bool
	ExpiresAt  *int64
	Model      string
	PlanID     any // plans.id of the decision (users.plan_id), nil when absent
}

// ideCodexMessages mirrors ide_codex.MESSAGES (zh label, en label, zh msg, en msg).
var ideCodexMessages = map[string][4]string{
	"not_configured":    {"未配置", "Not configured", "本站暂未开放 Codex 套餐连接，请联系管理方。", "This site has not enabled its Codex plan connection. Contact its administrator."},
	"no_plan":           {"本套餐不含 Codex", "Not in this plan", "本套餐不含 Codex。需要 Codex 时，请换一个包含 Codex 的套餐。", "This plan does not include Codex. To use Codex, choose a plan that includes it."},
	"expired":           {"已到期", "Expired", "套餐已到期，请在本站续费。历史和项目会保留。", "Your plan expired. Renew on this site; history and project files are kept."},
	"unavailable":       {"账号不可用", "Account unavailable", "账号当前不可用，请联系本站管理方。", "Your account is unavailable. Contact this site's administrator."},
	"quota_exhausted":   {"额度不足", "Quota exhausted", "当前套餐额度不足，请等待额度恢复或联系管理方。", "Your current plan quota is exhausted. Wait for it to reset or contact the administrator."},
	"setup_ready":       {"可接入", "Setup ready", "套餐连接条件已就绪。首次使用或仍提示登录时，可同步本人套餐配置。", "Your plan is eligible for setup. Sync your own plan connection if this is your first use or a sign-in prompt remains."},
	"configured":        {"已配置", "Configured", "已配置本人运营站网关，不是个人 ChatGPT 登录。请求仍由服务端核验套餐和额度。", "Your own site's gateway is configured; this is not a personal ChatGPT sign-in. The server still checks plan and quota on each request."},
	"connection_failed": codexMessages["connection_failed"],
	"conflict":          {"需选择配置", "Configuration choice needed", "检测到个人或自定义 Codex 配置，未自动覆盖。请联系管理方确认接入方式。", "Personal or custom Codex settings were found and were not overwritten. Confirm the setup with the administrator."},
	"not_installed":     {"组件待就绪", "Component unavailable", "Codex 组件尚未就绪，请联系管理方；无需填写个人 Key。", "The Codex component is not ready. Contact the administrator; do not enter a personal key."},
}

// Public mirrors ConnectionState.public(lang) (key order kept).
func (s IdeCodexState) Public(lang string) *OMap {
	m, ok := ideCodexMessages[s.Code]
	if !ok {
		m = ideCodexMessages["connection_failed"]
	}
	label, msg := m[0], m[2]
	if lang == "en" {
		label, msg = m[1], m[3]
	}
	out := NewOMap()
	out.Set("code", s.Code)
	out.Set("label", label)
	out.Set("message", msg)
	out.Set("can_prepare", s.CanPrepare)
	if s.ExpiresAt != nil {
		out.Set("expires_at", *s.ExpiresAt)
	} else {
		out.Set("expires_at", nil)
	}
	return out
}

func ideCodexFailed(exp *int64) IdeCodexState {
	return IdeCodexState{Code: "connection_failed", ExpiresAt: exp}
}

// errIdeAccess stands for AccessUnavailable / AccessDenied / any raise
// inside connection_status's try block.
var errIdeAccess = errors.New("AI access verification is temporarily unavailable.")

// ideAccessDecision is ai_access.AccessDecision (the fields used here).
type ideAccessDecision struct {
	allowed   bool
	reason    string
	planID    any
	expiresAt *int64
}

var ideKnownTools = map[string]bool{"codex": true, "claude": true}

// ideAccessRow mirrors ai_access._read; nil row = no such account.
func (a *App) ideAccessRow(ctx context.Context, uid int64, withSecret bool) (map[string]any, error) {
	if uid <= 0 {
		return nil, nil
	}
	cols := ""
	if withSecret {
		cols = ", g.secret_enc"
	}
	row, err := a.Store.Row(ctx, "SELECT u.id AS user_id,u.status,u.expires_at,u.ugroup,u.plan_id,"+
		" p.id AS resolved_plan_id,p.models,u.concurrency AS user_concurrency,"+
		" p.concurrency AS plan_concurrency,"+
		" CASE WHEN g.key_id IS NOT NULL AND length(trim(g.key_id))>0"+
		" AND length(g.secret_enc)>0 THEN 1 ELSE 0 END AS key_present"+cols+
		" FROM users u LEFT JOIN plans p ON p.id=u.plan_id"+
		" LEFT JOIN gateway_keys g ON g.user_id=u.id WHERE u.id=?", uid)
	if err != nil {
		return nil, errIdeAccess
	}
	return row, nil
}

// ideDecision mirrors ai_access._decision.
func (a *App) ideDecision(row map[string]any, tool string) (ideAccessDecision, error) {
	if row == nil {
		return ideAccessDecision{reason: "account_missing"}, nil
	}
	var exp *int64
	switch v := row["expires_at"].(type) {
	case nil:
	case int64:
		exp = &v
	default:
		return ideAccessDecision{}, errIdeAccess
	}
	for _, c := range []any{row["user_concurrency"], row["plan_concurrency"]} {
		if c == nil {
			continue
		}
		n, ok := c.(int64)
		if !ok || n < 0 {
			return ideAccessDecision{}, errIdeAccess
		}
		if n > 0 {
			break
		}
	}
	reason := "allowed"
	switch {
	case pyStr(row["status"]) != "active":
		reason = "inactive"
	case exp == nil || *exp <= a.nowUnix():
		reason = "expired"
	case row["resolved_plan_id"] == nil:
		reason = "plan_missing"
	case tool != "" && !ideKnownTools[tool]:
		reason = "tool_not_supported"
	case !truthy(row["key_present"]):
		reason = "key_missing"
	}
	return ideAccessDecision{allowed: reason == "allowed", reason: reason, planID: row["plan_id"], expiresAt: exp}, nil
}

// ideAssertCurrentKey mirrors ai_access.assert_current_key(uid, key).
func (a *App) ideAssertCurrentKey(ctx context.Context, uid int64, presented string) error {
	if presented == "" {
		return errIdeAccess
	}
	row, err := a.ideAccessRow(ctx, uid, true)
	if err != nil {
		return err
	}
	d, err := a.ideDecision(row, "")
	if err != nil {
		return err
	}
	if !d.allowed {
		return errIdeAccess
	}
	current, err := a.Store.Decrypt(ideBlob(row["secret_enc"]))
	if err != nil || current == "" {
		return errIdeAccess
	}
	if subtle.ConstantTimeCompare([]byte(current), []byte(presented)) != 1 {
		return errIdeAccess
	}
	return nil
}

func ideBlob(v any) []byte {
	switch b := v.(type) {
	case []byte:
		return b
	case string:
		return []byte(b)
	}
	return nil
}

var ideCodexModel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$`)

type ideCodexPrefs struct {
	enabled, responsesVerified bool
	model                      string
}

// ideCodexPreferences mirrors ide_codex.preferences().
func (a *App) ideCodexPreferences(ctx context.Context, baseURL IdeGatewayBaseURL) ideCodexPrefs {
	raw, ok, err := a.Store.KVGet(ctx, "ide_codex_profile")
	if err != nil || !ok || raw == "" {
		return ideCodexPrefs{}
	}
	v, err := parsePyJSON([]byte(raw))
	if err != nil {
		return ideCodexPrefs{}
	}
	m, isMap := v.(*OMap)
	if !isMap {
		return ideCodexPrefs{}
	}
	en, ok1 := m.Value("enabled").(bool)
	rv, ok2 := m.Value("responses_verified").(bool)
	model, ok3 := m.Value("model").(string)
	if !ideSchemaOne(m.Value("schema")) || !ok1 || !ok2 || !ok3 {
		return ideCodexPrefs{}
	}
	want, err := baseURL(a.Settings.GatewayPublicURL)
	if err != nil {
		return ideCodexPrefs{}
	}
	if gw, ok := m.Value("gateway_url").(string); !ok || gw != want {
		return ideCodexPrefs{}
	}
	return ideCodexPrefs{enabled: en, responsesVerified: rv, model: model}
}

// ideSchemaOne is Python `value.get("schema") == 1` (True and 1.0 too).
func ideSchemaOne(v any) bool {
	switch n := v.(type) {
	case bool:
		return n
	case int64:
		return n == 1
	case float64:
		return n == 1
	}
	return false
}

// ideURLParts is the subset of urllib.parse.urlsplit connection_status reads.
type ideURLParts struct {
	scheme, hostname, query, fragment string
	username, password                bool // present and non-empty
}

// ideURLSplit mirrors urlsplit for the server gateway URL; an error is the
// ValueError urlsplit raises for unbalanced or invalid IPv6 brackets.
func ideURLSplit(raw string) (ideURLParts, error) {
	var p ideURLParts
	raw = strings.TrimLeft(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	raw = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(raw)
	if i := strings.IndexByte(raw, ':'); i > 0 {
		ok := raw[0] >= 'a' && raw[0] <= 'z' || raw[0] >= 'A' && raw[0] <= 'Z'
		for j := 1; ok && j < i; j++ {
			c := raw[j]
			ok = c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'
		}
		if ok {
			p.scheme, raw = strings.ToLower(raw[:i]), raw[i+1:]
		}
	}
	netloc := ""
	if strings.HasPrefix(raw, "//") {
		rest := raw[2:]
		end := strings.IndexAny(rest, "/?#")
		if end < 0 {
			end = len(rest)
		}
		netloc, raw = rest[:end], rest[end:]
		if strings.Contains(netloc, "[") != strings.Contains(netloc, "]") {
			return p, errors.New("Invalid IPv6 URL")
		}
	}
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		p.fragment, raw = raw[i+1:], raw[:i]
	}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		p.query = raw[i+1:]
	}
	host := netloc
	if i := strings.LastIndexByte(netloc, '@'); i >= 0 {
		info := netloc[:i]
		host = netloc[i+1:]
		user, pass, hasPass := strings.Cut(info, ":")
		p.username = user != ""
		p.password = hasPass && pass != ""
	}
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return p, errors.New("Invalid IPv6 URL")
		}
		inner := host[1:end]
		if !strings.HasPrefix(inner, "v") {
			if _, err := netip.ParseAddr(strings.SplitN(inner, "%", 2)[0]); err != nil || !strings.Contains(inner, ":") {
				return p, errors.New("Invalid IPv6 URL")
			}
		}
		p.hostname = strings.ToLower(inner)
	} else {
		h, _, _ := strings.Cut(host, ":")
		p.hostname = strings.ToLower(h)
	}
	return p, nil
}

// ideFnmatch mirrors fnmatch.fnmatchcase (Python 3.13 translate()).
func ideFnmatch(name, pat string) bool {
	var b strings.Builder
	b.WriteString(`(?s)^`)
	for i := 0; i < len(pat); {
		c, size := utf8.DecodeRuneInString(pat[i:])
		i += size
		switch c {
		case '*':
			b.WriteString(".*")
			for i < len(pat) && pat[i] == '*' {
				i++
			}
		case '?':
			b.WriteString(".")
		case '[':
			j := i
			if j < len(pat) && pat[j] == '!' {
				j++
			}
			if j < len(pat) && pat[j] == ']' {
				j++
			}
			for j < len(pat) && pat[j] != ']' {
				j++
			}
			if j >= len(pat) {
				b.WriteString(`\[`)
				continue
			}
			stuff := pat[i:j]
			i = j + 1
			if stuff == "" {
				b.WriteString(`[^\x{0}-\x{10FFFF}]`) // never matches, like (?!)
				continue
			}
			if stuff == "!" {
				b.WriteString(".")
				continue
			}
			neg := false
			if stuff[0] == '!' {
				neg, stuff = true, stuff[1:]
			}
			var cls strings.Builder
			for _, r := range stuff {
				switch r {
				case '\\', '[', ']', '^':
					cls.WriteByte('\\')
					cls.WriteRune(r)
				case '-':
					cls.WriteRune('-')
				default:
					cls.WriteRune(r)
				}
			}
			if neg {
				b.WriteString("[^" + cls.String() + "]")
			} else {
				b.WriteString("[" + cls.String() + "]")
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString(`$`)
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(name)
}

// ideModelAllowed mirrors ai_access.model_allowed(plan, model) for an
// already MODEL-validated identifier; an error is AccessUnavailable.
func ideModelAllowed(plan map[string]any, model string) (bool, error) {
	if plan == nil {
		return false, errIdeAccess
	}
	models, ok := plan["models"].(string)
	if !ok {
		return false, errIdeAccess
	}
	patterns := strings.Fields(models)
	if len(patterns) == 0 {
		return true, nil
	}
	for _, p := range patterns {
		if ideFnmatch(model, p) {
			return true, nil
		}
	}
	return false, nil
}

var ideReasonCode = map[string]string{"expired": "expired", "plan_missing": "no_plan",
	"group_not_allowed": "no_plan", "key_missing": "not_configured"}

// ideCodexStatus mirrors ide_codex.connection_status(uid, usage=...,
// usage_error=...). supplied=false means usage=None (fetch it).
func (a *App) ideCodexStatus(ctx context.Context, uid int64, usage []UsageRow, supplied, usageErr bool) IdeCodexState {
	deps := a.ideDeps()
	if deps.baseURL == nil {
		return ideCodexFailed(nil)
	}
	st, err := a.ideCodexStatusTry(ctx, deps.baseURL, uid, usage, supplied, usageErr)
	if err != nil {
		return ideCodexFailed(nil)
	}
	return st
}

func (a *App) ideCodexStatusTry(ctx context.Context, baseURL IdeGatewayBaseURL, uid int64, usage []UsageRow, supplied, usageErr bool) (IdeCodexState, error) {
	row, err := a.ideAccessRow(ctx, uid, false)
	if err != nil {
		return IdeCodexState{}, err
	}
	d, err := a.ideDecision(row, "codex")
	if err != nil {
		return IdeCodexState{}, err
	}
	exp := d.expiresAt
	if !d.allowed {
		code, ok := ideReasonCode[d.reason]
		if !ok {
			code = "unavailable"
		}
		return IdeCodexState{Code: code, ExpiresAt: exp}, nil
	}
	prefs := a.ideCodexPreferences(ctx, baseURL)
	parsed, err := ideURLSplit(a.Settings.GatewayPublicURL)
	if err != nil {
		return IdeCodexState{}, err
	}
	if !a.Settings.IDEEnabled || !prefs.enabled || !prefs.responsesVerified || !ideCodexModel.MatchString(prefs.model) ||
		parsed.scheme != "https" || parsed.hostname == "" || parsed.username || parsed.password ||
		parsed.query != "" || parsed.fragment != "" {
		return IdeCodexState{Code: "not_configured", ExpiresAt: exp}, nil
	}
	db := a.Store.DB
	plan, err := usrRow(ctx, db, "SELECT models FROM plans WHERE id=?", d.planID)
	if err != nil {
		return IdeCodexState{}, err
	}
	user, err := usrRow(ctx, db, "SELECT username,ssh_access FROM users WHERE id=?", uid)
	if err != nil {
		return IdeCodexState{}, err
	}
	fullPlan, err := usrRow(ctx, db, "SELECT * FROM plans WHERE id=?", d.planID)
	if err != nil {
		return IdeCodexState{}, err
	}
	if user == nil || fullPlan == nil || !effectiveSSH(user, fullPlan) {
		return IdeCodexState{Code: "unavailable", ExpiresAt: exp}, nil
	}
	key, err := usrRow(ctx, db, "SELECT key_id FROM gateway_keys WHERE user_id=?", uid)
	if err != nil {
		return IdeCodexState{}, err
	}
	if plan == nil {
		return IdeCodexState{Code: "no_plan", ExpiresAt: exp}, nil
	}
	allowed, err := ideModelAllowed(plan, prefs.model)
	if err != nil {
		return IdeCodexState{}, err
	}
	if !allowed {
		return IdeCodexState{Code: "no_plan", ExpiresAt: exp}, nil
	}
	if usageErr {
		return ideCodexFailed(exp), nil
	}
	limits := usage
	if !supplied {
		if key == nil || a.Gateway == nil {
			return IdeCodexState{}, errIdeAccess
		}
		limits, err = a.Gateway.Usage(ctx, pyStr(key["key_id"]))
		if err != nil {
			return IdeCodexState{}, err
		}
	}
	for _, l := range limits {
		tcap, tok := toInt64(l.TokensCap)
		ccap, cok := toFloatIf(l.CostCap)
		if l.Spent || (l.TokensCap != nil && tok && l.TokensUsed >= tcap) || (l.CostCap != nil && cok && l.CostUsed >= ccap) {
			return IdeCodexState{Code: "quota_exhausted", ExpiresAt: exp}, nil
		}
	}
	model := prefs.model
	if models := a.ideCodexModels(); models != nil {
		// RC4 model authority (off by default): the current server-selected
		// model from a fresh strict observation; any refusal fails closed.
		m, _, _, err := models(ctx, uid)
		if err != nil {
			return ideCodexFailed(exp), nil
		}
		model = m
	}
	return IdeCodexState{Code: "setup_ready", CanPrepare: true, ExpiresAt: exp, Model: model, PlanID: d.planID}, nil
}

// ideCodexPrepare mirrors ide_codex.prepare(uid, username) (automatic=False).
func (a *App) ideCodexPrepare(ctx context.Context, uid int64, username string) IdeCodexState {
	rt := a.ideDeps().codex
	st := a.ideCodexStatus(ctx, uid, nil, false, false)
	if !st.CanPrepare {
		_ = rt.PublishSnapshot(ctx, uid, username, st)
		return st
	}
	st, done := a.ideCodexPrepareTry(ctx, rt, uid, username, st)
	if done {
		return st
	}
	if err := rt.PublishSnapshot(ctx, uid, username, st); err != nil {
		return ideCodexFailed(st.ExpiresAt)
	}
	return st
}

// ideCodexPrepareTry is prepare's try block; done is the early
// eligibility return that skips the final publish_snapshot.
func (a *App) ideCodexPrepareTry(ctx context.Context, rt IdeCodexRuntime, uid int64, username string, st IdeCodexState) (IdeCodexState, bool) {
	failed := ideCodexFailed(st.ExpiresAt)
	elig, err := a.usrIDEEligibility(ctx, uid)
	if err != nil {
		return failed, false
	}
	if elig != "" {
		return IdeCodexState{Code: "unavailable", ExpiresAt: st.ExpiresAt}, true
	}
	db := a.Store.DB
	row, err := usrRow(ctx, db, "SELECT u.username,u.plan_id,k.secret_enc FROM users u "+
		"JOIN gateway_keys k ON k.user_id=u.id WHERE u.id=?", uid)
	if err != nil {
		return failed, false
	}
	if _, err := usrRow(ctx, db, "SELECT models FROM plans WHERE id=?", st.PlanID); err != nil {
		return failed, false
	}
	if row == nil || pyStr(row["username"]) != username || !pyEq(row["plan_id"], st.PlanID) {
		return failed, false
	}
	own, err := a.Store.Decrypt(ideBlob(row["secret_enc"]))
	if err != nil {
		return failed, false
	}
	if a.ideAssertCurrentKey(ctx, uid, own) != nil {
		return failed, false
	}
	sys, err := usrSystemUsername(username)
	if err != nil {
		return failed, false
	}
	model, permitted, responses := st.Model, []string{st.Model}, true
	if models := a.ideCodexModels(); models != nil {
		m, p, resp, err := models(ctx, uid)
		if err != nil || m != st.Model {
			return failed, false
		}
		model, permitted, responses = m, p, resp
	}
	code, err := rt.PrepareGateway(ctx, IdeCodexGatewayRequest{SysUser: sys, GatewayPublicURL: a.Settings.GatewayPublicURL,
		Model: model, PermittedModels: permitted, OwnKey: own, OwnerID: uid,
		PortalOrigin: a.Settings.BaseURL, ProviderSupportsResponses: responses})
	if err != nil {
		return failed, false
	}
	if a.ideAssertCurrentKey(ctx, uid, own) != nil {
		return failed, false
	}
	switch code {
	case "configured", "conflict", "not_installed", "connection_failed":
	default:
		code = "connection_failed"
	}
	st.Code, st.CanPrepare = code, code != "configured"
	if err := a.audit(ctx, nil, "user:"+strconv.FormatInt(uid, 10), "ide.codex.configure", username,
		code+"; no credentials logged"); err != nil {
		return failed, false
	}
	return st, false
}

// ideCodexPublic adapts this port to the slice-1 CodexState seam.
type ideCodexPublic struct{ a *App }

func (p ideCodexPublic) Public(ctx context.Context, uid int64, usage []UsageRow, usageErr bool, lang string) map[string]any {
	st := p.a.ideCodexStatus(ctx, uid, usage, usage != nil, usageErr)
	return st.Public(lang).Map()
}
