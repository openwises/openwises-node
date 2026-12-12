package instanceweb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"openwises/platform/internal/ops"
)

// Port of platform/app/update.py's state machine (vendor update channel:
// feed check, reminder, verified package apply) over the same kv keys and
// JSON as Python: update_auto_check (default on), update_auto_apply
// (default off), update_hot_restart (default on), update_notify_email and
// update_state. The transports and the pinned apply-update.sh runner are in
// internal/ops.
//
// Hot-update red line: an apply never restarts the service on its own.
// The administrator's POST /admin/update/apply honours the customer's
// update_hot_restart setting exactly as Python does (the restart is then
// triggered by that instance administrator). The scheduled path
// (OpsRunScheduledUpdate, Python run_scheduled) always applies in "cold"
// mode: the code is swapped in place, the restart is only staged
// (update_state.pending_restart) and announced by the admin banner, and it
// waits for the administrator. Python's scheduled auto-apply restarted when
// update_hot_restart was on; that is the one intentional difference.

// OpsDefaultFeedURL is update.DEFAULT_FEED_URL.
const OpsDefaultFeedURL = "https://openwises.com/releases/latest.json"

// opsUpdateTrigger tells apply who asked.
type opsUpdateTrigger int

const (
	opsTriggerAdmin opsUpdateTrigger = iota
	opsTriggerScheduled
)

func (a *App) opsEnv(k string) string {
	if a.Settings.Env == nil {
		return ""
	}
	return a.Settings.Env(k)
}

func (a *App) opsKV(ctx context.Context, k string) (string, bool, error) {
	return a.Store.KVGet(ctx, k)
}

type opsUpdSettings struct {
	autoCheck, autoApply, hotRestart bool
	notifyEmail                      string
}

func (s opsUpdSettings) templateMap() map[string]any {
	return map[string]any{"auto_check": s.autoCheck, "auto_apply": s.autoApply, "hot_restart": s.hotRestart,
		"notify_email": s.notifyEmail}
}

// opsUpdateSettings mirrors update.get_settings.
func (a *App) opsUpdateSettings(ctx context.Context) (opsUpdSettings, error) {
	var s opsUpdSettings
	get := func(k string) (string, bool, error) { return a.opsKV(ctx, k) }
	v, ok, err := get("update_auto_check")
	if err != nil {
		return s, err
	}
	s.autoCheck = !ok || v != "0"
	if v, ok, err = get("update_auto_apply"); err != nil {
		return s, err
	}
	s.autoApply = ok && v == "1"
	if v, ok, err = get("update_hot_restart"); err != nil {
		return s, err
	}
	s.hotRestart = !ok || v != "0"
	if v, _, err = get("update_notify_email"); err != nil {
		return s, err
	}
	s.notifyEmail = v
	return s, nil
}

// opsUpdateState mirrors update.get_state: the parsed update_state, or an
// empty dict when missing or not JSON. A JSON value that is not an object
// is returned as is (raw) with st=nil.
func (a *App) opsUpdateState(ctx context.Context) (st *OMap, raw any, err error) {
	v, ok, err := a.opsKV(ctx, "update_state")
	if err != nil {
		return nil, nil, err
	}
	if !ok || v == "" {
		m := NewOMap()
		return m, m, nil
	}
	parsed, perr := parsePyJSON([]byte(v))
	if perr != nil {
		m := NewOMap()
		return m, m, nil
	}
	if m, isMap := parsed.(*OMap); isMap {
		return m, m, nil
	}
	return nil, parsed, nil
}

func (a *App) opsSaveUpdateState(ctx context.Context, st *OMap) error {
	var b bytes.Buffer
	if err := (pyEncoder{ascii: false, sep: ", ", kv: ": "}).encode(&b, st); err != nil {
		return err
	}
	return a.Store.KVSet(ctx, "update_state", b.String(), a.nowUnix())
}

// opsAvailableUpdate mirrors update.available_update.
func (a *App) opsAvailableUpdate(st *OMap) *OMap {
	if st == nil {
		return nil
	}
	rel, _ := st.Value("available").(*OMap)
	if rel == nil || rel.Len() == 0 {
		return nil
	}
	if newer, ok := a.admIsNewer(rel.Value("version")); ok && newer {
		return rel
	}
	return nil
}

func opsSliceRunes(v any, n int) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func opsOrEmpty(v any) any {
	if !truthy(v) {
		return ""
	}
	return v
}

func opsGetDefault(m *OMap, k string, def any) any {
	if v, ok := m.Get(k); ok {
		return v
	}
	return def
}

// opsPyJSONError mirrors the json.JSONDecodeError text for the common
// "Expecting value" case; other syntax errors keep Go's text.
func opsPyJSONError(raw []byte, err error) string {
	var se *json.SyntaxError
	if errors.As(err, &se) {
		off := int(se.Offset) - 1
		if off < 0 {
			off = 0
		}
		trimmed := bytes.TrimLeft(raw, " \t\r\n")
		pos := len(raw) - len(trimmed)
		if strings.Contains(se.Error(), "looking for beginning of value") && off == pos {
			line, col := 1, 1
			for _, r := range string(raw[:pos]) {
				if r == '\n' {
					line, col = line+1, 1
				} else {
					col++
				}
			}
			return fmt.Sprintf("Expecting value: line %d column %d (char %d)", line, col, utf8.RuneCount(raw[:pos]))
		}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return "Expecting value: line 1 column 1 (char 0)"
	}
	return err.Error()
}

func (a *App) opsGitDir() string { return strings.TrimSpace(a.opsEnv("PLATFORM_UPDATE_GIT_DIR")) }

func (a *App) opsUpdateHTTP() ops.UpdateHTTP {
	return ops.UpdateHTTP{Client: a.opsDeps().updateHTTP, UserAgent: ops.UpdateUserAgentPrefix + "/" + a.UIVersion}
}

func (a *App) opsGitUpdates() ops.GitUpdates {
	return ops.GitUpdates{RepoDir: a.opsGitDir(), Git: a.opsDeps().git}
}

// opsFeedError is a fetch failure check() records as "检查更新失败：<e>".
type opsFeedError struct{ msg string }

func (e opsFeedError) Error() string { return e.msg }

// opsFetchFeed mirrors update.fetch_feed: *ops.UpdateError for a feed
// without a version, opsFeedError for every other failure.
func (a *App) opsFetchFeed(ctx context.Context) (*OMap, error) {
	if gitDir := a.opsGitDir(); gitDir != "" {
		raw, rev, err := a.opsGitUpdates().ReadManifest(ctx)
		if err != nil {
			return nil, opsFeedError{err.Error()}
		}
		v, err := parsePyJSON(raw)
		if err != nil {
			return nil, opsFeedError{opsPyJSONError(raw, err)}
		}
		feed, isMap := v.(*OMap)
		if !isMap || !truthy(feed.Value("version")) {
			return nil, opsFeedError{"Invalid private update manifest"}
		}
		pu, _ := opsGetDefault(feed, "package_url", "").(string)
		if _, err := ops.GitPackagePath(pu); err != nil {
			return nil, opsFeedError{err.Error()}
		}
		feed.Set("_git_commit", rev)
		return feed, nil
	}
	url := strings.TrimSpace(a.opsEnv("PLATFORM_UPDATE_FEED_URL"))
	if url == "" {
		url = OpsDefaultFeedURL
	}
	raw, err := a.opsUpdateHTTP().ReadFeed(ctx, url)
	if err != nil {
		return nil, opsFeedError{err.Error()}
	}
	if !utf8.Valid(raw) {
		return nil, opsFeedError{"'utf-8' codec can't decode the update feed"}
	}
	v, err := parsePyJSON(raw)
	if err != nil {
		return nil, opsFeedError{opsPyJSONError(raw, err)}
	}
	feed, isMap := v.(*OMap)
	if !isMap || !truthy(feed.Value("version")) {
		return nil, &ops.UpdateError{Msg: "更新源格式不对（缺 version）"}
	}
	return feed, nil
}

// opsCheckUpdate mirrors update.check(actor, notify).
func (a *App) opsCheckUpdate(ctx context.Context, actor string, notify bool) (*OMap, error) {
	st, _, err := a.opsUpdateState(ctx)
	if err != nil {
		return nil, err
	}
	if st == nil {
		st = NewOMap()
	}
	feed, err := a.opsFetchFeed(ctx)
	if err != nil {
		if ops.IsUpdateError(err) {
			return nil, err
		}
		var fe opsFeedError
		if !errors.As(err, &fe) {
			return nil, err
		}
		st.Set("checked_at", a.nowUnix())
		st.Set("error", string(opsSliceRunes(fe.msg, 200).(string)))
		if err := a.opsSaveUpdateState(ctx, st); err != nil {
			return nil, err
		}
		return nil, &ops.UpdateError{Msg: "检查更新失败：" + fe.msg}
	}
	latest := pyStr(feed.Value("version"))
	firstSight := false
	newer, _ := a.admIsNewer(latest)
	if newer {
		prev, _ := st.Value("available").(*OMap)
		if prev == nil || !pyEq(prev.Value("version"), latest) {
			firstSight = true
		}
		rel := NewOMap()
		rel.Set("version", latest)
		rel.Set("released_at", opsGetDefault(feed, "released_at", ""))
		rel.Set("notes", opsSliceRunes(opsOrEmpty(feed.Value("notes")), 500))
		rel.Set("notes_url", opsGetDefault(feed, "notes_url", ""))
		rel.Set("package_url", opsGetDefault(feed, "package_url", ""))
		rel.Set("sha256", strings.ToLower(pyStr(opsOrEmpty(feed.Value("sha256")))))
		rel.Set("restart", opsGetDefault(feed, "restart", ""))
		rel.Set("_git_commit", opsGetDefault(feed, "_git_commit", ""))
		var seen any
		if prev != nil {
			seen = prev.Value("seen_at")
		}
		if !truthy(seen) {
			seen = a.nowUnix()
		}
		rel.Set("seen_at", seen)
		st.Set("available", rel)
	} else {
		st.Pop("available")
	}
	st.Set("checked_at", a.nowUnix())
	st.Set("latest", latest)
	st.Set("error", "")
	if err := a.opsSaveUpdateState(ctx, st); err != nil {
		return nil, err
	}
	detail := "current"
	if truthy(st.Value("available")) {
		detail = "new"
	}
	if err := a.audit(ctx, nil, actor, "update.check", latest, detail); err != nil {
		return nil, err
	}
	if firstSight && notify {
		if err := a.opsNotifyNewVersion(ctx, st.Value("available").(*OMap)); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// opsNotifyNewVersion mirrors update._notify_new_version.
func (a *App) opsNotifyNewVersion(ctx context.Context, rel *OMap) error {
	ver := pyStr(rel.Value("version"))
	notes := pyStr(opsOrEmpty(rel.Value("notes")))
	if err := a.audit(ctx, nil, "system", "update.available", ver, opsSliceRunes(notes, 120).(string)); err != nil {
		return err
	}
	cfg, err := a.opsUpdateSettings(ctx)
	if err != nil {
		return err
	}
	if cfg.notifyEmail != "" && a.mailConfigured(ctx) && a.Mail != nil {
		// a failed reminder does not affect the check (banner + audit landed)
		a.Mail.Send(ctx, cfg.notifyEmail, "平台有新版本 "+ver+" 可更新",
			"你部署的 OpenWises 发现新版本 "+ver+"（当前 "+a.UIVersion+"）。\n"+notes+"\n"+
				"登录后台「软件清单」页可一键检查并更新。", "")
	}
	return nil
}

// opsRestartCommand mirrors update.restart_command.
func (a *App) opsRestartCommand() string {
	if v := a.opsEnv("PLATFORM_RESTART_CMD"); v != "" {
		return v
	}
	if a.opsEnv("PLATFORM_SYSTEMD_SCOPE") == "user" {
		return "/bin/systemctl --user restart api-platform.service"
	}
	return "sudo -n /bin/systemctl restart api-platform.service"
}

// opsAppDir is update.app_dir(): the installed platform/ directory.
func (a *App) opsAppDir() string {
	if a.StaticDir == "" {
		return ""
	}
	return filepath.Dir(filepath.Dir(a.StaticDir))
}

type opsApplyResult struct {
	version   string
	restarted bool
	detail    string
}

func opsTail(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[len(r)-n:])
	}
	return s
}

// opsApplyUpdate mirrors update.apply (see the red line above for the
// scheduled trigger).
func (a *App) opsApplyUpdate(ctx context.Context, actor string, trigger opsUpdateTrigger) (opsApplyResult, error) {
	st0, _, err := a.opsUpdateState(ctx)
	if err != nil {
		return opsApplyResult{}, err
	}
	rel := a.opsAvailableUpdate(st0)
	if rel == nil {
		return opsApplyResult{}, &ops.UpdateError{Msg: "当前没有可用的新版本"}
	}
	cfg, err := a.opsUpdateSettings(ctx)
	if err != nil {
		return opsApplyResult{}, err
	}
	version := pyStr(rel.Value("version"))
	updates := filepath.Join(a.Settings.DataDir, "updates")
	stage, err := ops.StageUpdate(ctx, ops.StageRequest{
		Version: version, PackageURL: pyStr(opsOrEmpty(rel.Value("package_url"))),
		SHA256: pyStr(opsOrEmpty(rel.Value("sha256"))), GitCommit: pyStr(opsGetDefault(rel, "_git_commit", "")),
		UpdatesDir: updates, GitMode: a.opsGitDir() != "", HTTP: a.opsUpdateHTTP(), Git: a.opsGitUpdates(),
	})
	if err != nil {
		return opsApplyResult{}, err
	}
	runner := a.opsDeps().apply
	if runner == nil {
		return opsApplyResult{}, ops.ErrUpdateScriptMissing
	}
	script, err := runner.Script()
	if err != nil {
		return opsApplyResult{}, err
	}
	if err := os.MkdirAll(updates, 0o700); err != nil {
		return opsApplyResult{}, err
	}
	backups := filepath.Join(updates, "backups")
	if err := os.Mkdir(backups, 0o777); err != nil && !os.IsExist(err) {
		return opsApplyResult{}, err
	}
	mode := "cold"
	if cfg.hotRestart && trigger == opsTriggerAdmin {
		mode = "hot"
	}
	res, err := runner.Run(ctx, ops.ApplyRequest{Script: script, Stage: stage, AppDir: a.opsAppDir(), Mode: mode,
		BackupDir: backups, RestartCmd: a.opsRestartCommand()})
	if err != nil {
		return opsApplyResult{}, err
	}
	out, errText := opsTail(res.Stdout, 500), opsTail(res.Stderr, 500)
	st, _, err := a.opsUpdateState(ctx)
	if err != nil {
		return opsApplyResult{}, err
	}
	if st == nil {
		st = NewOMap()
	}
	if res.ExitCode != 0 {
		if err := a.audit(ctx, nil, actor, "update.apply_failed", version, opsSliceRunes(errText, 200).(string)); err != nil {
			return opsApplyResult{}, err
		}
		shown := errText
		if shown == "" {
			shown = out
		}
		return opsApplyResult{}, &ops.UpdateError{Msg: fmt.Sprintf("更新失败（脚本退出 %d）：%s", res.ExitCode, shown)}
	}
	restarted := mode == "hot"
	last := NewOMap()
	last.Set("version", rel.Value("version"))
	last.Set("at", a.nowUnix())
	last.Set("restarted", restarted)
	last.Set("by", actor)
	st.Set("last_applied", last)
	st.Pop("available")
	if !restarted {
		st.Set("pending_restart", rel.Value("version"))
	}
	if err := a.opsSaveUpdateState(ctx, st); err != nil {
		return opsApplyResult{}, err
	}
	detail := "pending-manual-restart"
	if restarted {
		detail = "hot-restart"
	}
	if err := a.audit(ctx, nil, actor, "update.apply", version, detail); err != nil {
		return opsApplyResult{}, err
	}
	return opsApplyResult{version: version, restarted: restarted, detail: out}, nil
}

// OpsScheduledResult is run_scheduled's result dict.
type OpsScheduledResult struct {
	Skipped, Error, Checked, ApplyError string
	Applied                             bool
	AppliedVersion                      string
	// AppliedDetail is the apply script's output (Python applied["detail"]).
	// A scheduled apply never restarts, so applied["restarted"] is false.
	AppliedDetail string
}

// PythonJSON renders the result as `python -m app.admin update-check`
// prints it (json.dumps(run_scheduled(), ensure_ascii=False)): the same
// keys in the same order, Python's ", " / ": " separators, UTF-8 kept.
func (r OpsScheduledResult) PythonJSON() string {
	type kv struct {
		k string
		v any
	}
	var pairs []kv
	switch {
	case r.Skipped != "":
		pairs = []kv{{"skipped", r.Skipped}}
	case r.Error != "":
		pairs = []kv{{"error", r.Error}}
	default:
		pairs = []kv{{"checked", r.Checked}}
		if r.Applied {
			pairs = append(pairs, kv{"applied", rawPyJSON(`{"version": ` + pyJSONString(r.AppliedVersion) +
				`, "restarted": false, "detail": ` + pyJSONString(r.AppliedDetail) + `}`)})
		} else if r.ApplyError != "" {
			pairs = append(pairs, kv{"apply_error", r.ApplyError})
		}
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, p := range pairs {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(pyJSONString(p.k))
		b.WriteString(": ")
		switch v := p.v.(type) {
		case rawPyJSON:
			b.WriteString(string(v))
		case string:
			b.WriteString(pyJSONString(v))
		}
	}
	b.WriteByte('}')
	return b.String()
}

type rawPyJSON string

// pyJSONString is json.dumps(s, ensure_ascii=False) for one string.
func pyJSONString(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	out := strings.TrimRight(buf.String(), "\n")
	// Go escapes U+2028/U+2029 even without HTML escaping; Python does not.
	return strings.NewReplacer(`\u2028`, "\u2028", `\u2029`, "\u2029").Replace(out)
}

// OpsRunScheduledUpdate mirrors update.run_scheduled (the daily timer
// entry; never returns an error for update failures). An automatic apply
// is always cold: the restart is staged and announced, never performed.
func OpsRunScheduledUpdate(ctx context.Context, a *App, actor string) (OpsScheduledResult, error) {
	if actor == "" {
		actor = "system"
	}
	cfg, err := a.opsUpdateSettings(ctx)
	if err != nil {
		return OpsScheduledResult{}, err
	}
	if !cfg.autoCheck {
		return OpsScheduledResult{Skipped: "auto_check off"}, nil
	}
	st, err := a.opsCheckUpdate(ctx, actor, true)
	if err != nil {
		if ops.IsUpdateError(err) {
			return OpsScheduledResult{Error: err.Error()}, nil
		}
		return OpsScheduledResult{}, err
	}
	res := OpsScheduledResult{Checked: pyStr(st.Value("latest"))}
	if cfg.autoApply && truthy(st.Value("available")) {
		r, err := a.opsApplyUpdate(ctx, actor, opsTriggerScheduled)
		switch {
		case ops.IsUpdateError(err):
			res.ApplyError = err.Error()
		case err != nil:
			return res, err
		default:
			res.Applied, res.AppliedVersion, res.AppliedDetail = true, r.version, r.detail
		}
	}
	return res, nil
}

// ---------- routes ----------

func (a *App) opsUpdateRedirect(r *http.Request, s *OMap, err error) (*response, error) {
	if ops.IsUpdateError(err) {
		return a.redirect("/admin/software", s, "", a.tr(r, err.Error())), nil
	}
	return nil, err
}

// POST /admin/update/check
func (a *App) opsUpdateCheck(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.form(r, s); err != nil {
		return nil, err
	}
	st, err := a.opsCheckUpdate(r.Context(), actorOf(s), true)
	if err != nil {
		return a.opsUpdateRedirect(r, s, err)
	}
	if rel, _ := st.Value("available").(*OMap); truthy(st.Value("available")) && rel != nil {
		return a.redirect("/admin/software", s, a.trf(r, "发现新版本 {v}", "v", pyStr(rel.Value("version"))), ""), nil
	}
	return a.redirect("/admin/software", s, a.tr(r, "已是最新版本"), ""), nil
}

// POST /admin/update/apply
func (a *App) opsUpdateApply(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if _, err := a.form(r, s); err != nil {
		return nil, err
	}
	res, err := a.opsApplyUpdate(r.Context(), actorOf(s), opsTriggerAdmin)
	if err != nil {
		return a.opsUpdateRedirect(r, s, err)
	}
	if res.restarted {
		return a.redirect("/admin/software", s, a.trf(r, "已更新到 {v}，服务正在热重启，稍等十几秒刷新即可", "v", res.version), ""), nil
	}
	return a.redirect("/admin/software", s, a.trf(r, "已更新到 {v}，重启平台服务后生效", "v", res.version), ""), nil
}

// POST /admin/update/settings
func (a *App) opsUpdateSettingsSave(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	form, err := a.form(r, s)
	if err != nil {
		return nil, err
	}
	c := r.Context()
	get := func(k string) string { v, _ := formGet(form, k); return v }
	flag := func(k string) string {
		if get(k) != "" {
			return "1"
		}
		return "0"
	}
	now := a.nowUnix()
	for _, k := range []string{"auto_check", "auto_apply", "hot_restart"} {
		if err := a.Store.KVSet(c, "update_"+k, flag(k), now); err != nil {
			return nil, err
		}
	}
	if err := a.Store.KVSet(c, "update_notify_email", admStrip(get("notify_email")), now); err != nil {
		return nil, err
	}
	if err := a.audit(c, nil, actorOf(s), "update.settings", "",
		"auto_check="+flag("auto_check")+" auto_apply="+flag("auto_apply")+" hot_restart="+flag("hot_restart")); err != nil {
		return nil, err
	}
	return a.redirect("/admin/software", s, a.tr(r, "更新设置已保存"), ""), nil
}

// ---------- GET /admin/software ----------

const opsDocsBase = "https://github.com/openwises/openwises/blob/main/"

// opsDoc mirrors web._doc.
func opsDoc(file string) string { return opsDocsBase + miscPyQuote("平台文档/"+file) }

type opsSoftwareItem struct{ name, use, get, doc, docName, note string }

var opsAdminItems = []opsSoftwareItem{
	{name: "海外服务器（VPS）", use: "跑网关和平台的主机",
		get: "云厂商官网购买（Vultr、DigitalOcean、AWS 等），机房选新加坡/马来西亚/美西；" +
			"服务器必须在国外，国内和香港机房 AI 接口受限、不能用。" +
			"若用苹果设备在其 App 内购买，Apple ID 的国家/地区要和所买服务的地区一致" +
			"（如买美西服务，Apple ID 须为美区），不一致会付款失败，严重时触发风控锁号",
		doc: "6-服务器准备指南.md", docName: "服务器准备指南"},
	{name: "网关程序", use: "转发 AI 请求、管上游账号和 Key", get: "随平台交付包安装", doc: "7-网关部署指南.md", docName: "网关部署指南"},
	{name: "本平台", use: "你正在用的这个管理后台", get: "平台方交付安装", doc: "8-平台部署指南.md", docName: "平台部署指南"},
	{name: "Python 3.11+", use: "平台的运行环境", get: "随服务器准备脚本一键装好", doc: "14-环境变量配置清单.md", docName: "环境变量配置清单"},
	{name: "SSH 密钥", use: "登录服务器、给员工开远程开发账号", get: "本机用 ssh-keygen 生成，公钥交管理员", doc: "9-管理员操作手册.md", docName: "管理员操作手册"},
}

var opsUserItems = []opsSoftwareItem{
	{name: "VS Code", use: "员工的工作界面（免费）", note: "官网下载，按《用户使用手册》配置网关地址"},
	{name: "Continue 插件", use: "代码补全 / 侧边栏助手（可选）", note: "在 VS Code 插件市场安装，同样接公司网关"},
	{name: "Claude 类工具", use: "VS Code Remote-SSH 连部署主机使用", note: "员工本机不装 Claude 官方客户端/插件（封号红线），一律远程到主机"},
}

// GET /admin/software
func (a *App) opsSoftware(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	c := r.Context()
	admin := make([]any, 0, len(opsAdminItems))
	for _, it := range opsAdminItems {
		admin = append(admin, map[string]any{"name": it.name, "use": it.use, "get": it.get, "doc": it.doc,
			"doc_name": it.docName, "doc_url": opsDoc(it.doc)})
	}
	user := make([]any, 0, len(opsUserItems))
	for _, it := range opsUserItems {
		user = append(user, map[string]any{"name": it.name, "use": it.use, "note": it.note})
	}
	st, raw, err := a.opsUpdateState(c)
	if err != nil {
		return nil, err
	}
	cfg, err := a.opsUpdateSettings(c)
	if err != nil {
		return nil, err
	}
	var updState any = raw
	if st != nil {
		updState = st.Map()
	}
	var rel any
	if r := a.opsAvailableUpdate(st); r != nil {
		rel = r.Map()
	}
	return a.admRender(r, "admin_software", s, map[string]any{"admin_items": admin, "user_items": user,
		"user_doc_url": opsDoc("10-用户使用手册.md"),
		"cur_version":  a.UIVersion, "upd_state": updState, "upd_settings": cfg.templateMap(), "upd_rel": rel})
}
