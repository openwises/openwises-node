package instanceweb

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"openwises/platform/internal/ops"
)

// Port of platform/app/distribute.py's records and the web.py /admin/dist*
// routes (vendor instances only: PLATFORM_ROLE=vendor on openwises.com with
// PLATFORM_DISTRIBUTE; customer instances answer 403 in the vendor-boundary
// middleware before any of this runs). The GitHub transport, scan, zip and
// key pair are in internal/ops.

// distOrgDefault is the organization the token form pre-fills on an
// installation that never saved one (web.admin_dist's canonical default).
const distOrgDefault = "openwises"

const opsVendorOnly = "客户实例不提供厂商发布或分发功能。"

var opsDistStatus = map[string]any{"active": "有效", "expired": "已到期", "revoked": "已撤销"}
var opsDistMode = map[string]any{"repo": "临时仓库", "package": "水印包"}

func distErr(template string, kv ...string) *I18nError {
	return kindErr("DistributeError", template, kv...)
}

func (a *App) distVendor() bool { return a.Settings.EnableDistribute }

// distToken mirrors distribute._gh_token.
func (a *App) distToken(ctx context.Context) (string, error) {
	if !a.distVendor() {
		return "", distErr(opsVendorOnly)
	}
	v, _, err := a.opsKV(ctx, "github_token")
	if err != nil {
		return "", err
	}
	if v == "" {
		v = a.opsEnv("PLATFORM_GITHUB_TOKEN")
	}
	if v == "" {
		return "", distErr("未配置 GitHub Token（在分发页顶部设置，或配 PLATFORM_GITHUB_TOKEN 环境变量），无法操作 GitHub")
	}
	return v, nil
}

// distHasToken mirrors distribute.has_gh_token.
func (a *App) distHasToken(ctx context.Context) (bool, error) {
	v, _, err := a.opsKV(ctx, "github_token")
	if err != nil {
		return false, err
	}
	return v != "" || a.opsEnv("PLATFORM_GITHUB_TOKEN") != "", nil
}

// distAPI mirrors distribute._gh_api: the parsed JSON answer ({} for an
// empty body). data == nil sends no body (Python: `if data`).
func (a *App) distAPI(ctx context.Context, method, path string, data *OMap) (any, error) {
	token, err := a.distToken(ctx)
	if err != nil {
		return nil, err
	}
	var body []byte
	if data != nil && data.Len() > 0 {
		var b bytes.Buffer
		if err := (pyEncoder{ascii: true, sep: ", ", kv: ": "}).encode(&b, data); err != nil {
			return nil, err
		}
		body = b.Bytes()
	}
	raw, err := ops.GitHubClient{HTTP: a.opsDeps().github}.Call(ctx, token, method, path, body)
	if err != nil {
		var he *ops.GitHubHTTPError
		if errors.As(err, &he) {
			return nil, distErr("GitHub API 失败 ({code}): {detail}", "code", strconv.Itoa(he.Code), "detail", he.Detail)
		}
		return nil, err
	}
	if len(raw) == 0 {
		return NewOMap(), nil
	}
	return parsePyJSON(raw)
}

func distGet(v any, k string) any {
	if m, ok := v.(*OMap); ok {
		return m.Value(k)
	}
	return nil
}

func distOrgKV(ctx context.Context, a *App) (string, error) {
	v, _, err := a.opsKV(ctx, "github_org")
	return admStrip(v), err
}

// distCreateTempRepo mirrors distribute.create_temp_repo.
func (a *App) distCreateTempRepo(ctx context.Context, orderID, buyer, suffix string) (owner, repo, clone string, err error) {
	if !a.distVendor() {
		return "", "", "", distErr(opsVendorOnly)
	}
	org, err := distOrgKV(ctx, a)
	if err != nil {
		return "", "", "", err
	}
	repo = strings.ToLower("dist-" + orderID + suffix)
	payload := NewOMap()
	payload.Set("name", repo)
	payload.Set("description", "临时分发仓库 | 订单 "+orderID+" | 买家 "+buyer+" | 到期自动删除")
	payload.Set("private", true)
	payload.Set("auto_init", false)
	var res any
	if org != "" {
		owner = org
		res, err = a.distAPI(ctx, "POST", "/orgs/"+org+"/repos", payload)
	} else {
		me, err := a.distAPI(ctx, "GET", "/user", nil)
		if err != nil {
			return "", "", "", err
		}
		login := distGet(me, "login")
		if !truthy(login) {
			return "", "", "", distErr("无法获取 GitHub 用户信息")
		}
		owner = pyStr(login)
		res, err = a.distAPI(ctx, "POST", "/user/repos", payload)
		if err != nil {
			return "", "", "", err
		}
	}
	if err != nil {
		return "", "", "", err
	}
	clone = "https://github.com/" + owner + "/" + repo + ".git"
	if m, ok := res.(*OMap); ok {
		if v, ok := m.Get("clone_url"); ok {
			clone = pyStr(v)
		}
	}
	return owner, repo, clone, nil
}

func (a *App) distDeleteRepo(ctx context.Context, owner, repo string) error {
	if !a.distVendor() {
		return distErr(opsVendorOnly)
	}
	_, err := a.distAPI(ctx, "DELETE", "/repos/"+owner+"/"+repo, nil)
	if ie := (*I18nError)(nil); errors.As(err, &ie) && ie.Kind == "DistributeError" {
		return nil // may have been removed by hand
	}
	return err
}

func (a *App) distPut(ctx context.Context, owner, repo, rel, message string, content []byte) error {
	data := NewOMap()
	data.Set("message", message)
	data.Set("content", base64.StdEncoding.EncodeToString(content))
	_, err := a.distAPI(ctx, "PUT", "/repos/"+owner+"/"+repo+"/contents/"+rel, data)
	return err
}

// distPushSource mirrors distribute.push_source_to_repo.
func (a *App) distPushSource(ctx context.Context, owner, repo, src string) error {
	if !a.distVendor() {
		return distErr(opsVendorOnly)
	}
	if fi, err := os.Stat(src); err != nil || !fi.IsDir() {
		return distErr("源码目录不存在: {source_dir}", "source_dir", src)
	}
	if _, err := a.distToken(ctx); err != nil {
		return err
	}
	files, err := ops.ShippableFiles(src)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return distErr("源码目录为空: {source_dir}", "source_dir", src)
	}
	for _, f := range files {
		b, err := os.ReadFile(f.Path)
		if err != nil {
			return err
		}
		if err := a.distPut(ctx, owner, repo, f.Rel, "分发初始提交: "+f.Rel, b); err != nil {
			return err
		}
	}
	return nil
}

// distCreateDeployKey mirrors distribute.create_deploy_key.
func (a *App) distCreateDeployKey(ctx context.Context, owner, repo, title string) (any, string, error) {
	if !a.distVendor() {
		return nil, "", distErr(opsVendorOnly)
	}
	pub, priv, err := a.opsDeps().keygen()
	if err != nil {
		return nil, "", err
	}
	data := NewOMap()
	data.Set("title", title)
	data.Set("key", pub)
	data.Set("read_only", true)
	res, err := a.distAPI(ctx, "POST", "/repos/"+owner+"/"+repo+"/keys", data)
	if err != nil {
		return nil, "", err
	}
	id := distGet(res, "id")
	if !truthy(id) {
		return nil, "", distErr("创建 deploy key 失败: {res}", "res", distPyRepr(res))
	}
	return id, priv, nil
}

// distPyRepr mirrors repr() of a parsed JSON value.
func distPyRepr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case string:
		return pyRepr(x)
	case *OMap:
		var b strings.Builder
		b.WriteByte('{')
		for i, k := range x.Keys() {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(pyRepr(k) + ": " + distPyRepr(x.Value(k)))
		}
		b.WriteByte('}')
		return b.String()
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = distPyRepr(e)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return pyStr(v)
}

func (a *App) distDeleteDeployKey(ctx context.Context, owner, repo string, keyID any) error {
	if !a.distVendor() {
		return distErr(opsVendorOnly)
	}
	if !truthy(keyID) {
		return nil
	}
	_, err := a.distAPI(ctx, "DELETE", "/repos/"+owner+"/"+repo+"/keys/"+pyStr(keyID), nil)
	if ie := (*I18nError)(nil); errors.As(err, &ie) && ie.Kind == "DistributeError" {
		return nil
	}
	return err
}

// distParseRepo mirrors distribute._parse_repo.
func distParseRepo(u string) (string, string, error) {
	s := strings.TrimRight(strings.TrimSpace(u), "/")
	s = strings.TrimSuffix(s, ".git")
	var parts []string
	switch {
	case strings.HasPrefix(s, "git@github.com:"):
		parts = strings.Split(s[len("git@github.com:"):], "/")
	case strings.Contains(s, "github.com/"):
		seg := strings.Split(s, "github.com/")
		parts = strings.Split(seg[len(seg)-1], "/")
	default:
		return "", "", distErr("无法解析仓库地址: {repo_url}", "repo_url", u)
	}
	if len(parts) != 2 {
		return "", "", distErr("无法解析仓库地址: {repo_url}", "repo_url", u)
	}
	return parts[0], parts[1], nil
}

func distIsTempRepo(u string) bool {
	_, repo, err := distParseRepo(u)
	return err == nil && strings.HasPrefix(strings.ToLower(repo), "dist-")
}

// distTeardown mirrors _teardown_all (_teardown_repo + _teardown_pkg_repo).
func (a *App) distTeardown(ctx context.Context, row map[string]any) error {
	mode := pyStr(row["delivery_mode"])
	if repoURL := pyStr(row["repo_url"]); mode == "repo" && repoURL != "" {
		if owner, repo, err := distParseRepo(repoURL); err == nil {
			if distIsTempRepo(repoURL) {
				if err := a.distDeleteRepo(ctx, owner, repo); err != nil {
					return err
				}
			} else if truthy(row["deploy_key_id"]) {
				if err := a.distDeleteDeployKey(ctx, owner, repo, row["deploy_key_id"]); err != nil {
					return err
				}
			}
		}
	}
	pkgURL, _, _ := strings.Cut(pyStr(row["gh_download_url"]), "#")
	if pkgURL == "" || mode != "package" {
		return nil
	}
	owner, repo, err := distParseRepo(pkgURL)
	if err != nil {
		return nil
	}
	if strings.HasPrefix(strings.ToLower(repo), "dist-") {
		return a.distDeleteRepo(ctx, owner, repo)
	}
	return nil
}

func (a *App) distEvent(ctx context.Context, id int64, action, detail, actor string) error {
	_, err := a.Store.DB.ExecContext(ctx, "INSERT INTO distribution_events (distribution_id, action, detail, actor, created_at)"+
		" VALUES (?,?,?,?,?)", id, action, detail, actor, a.nowUnix())
	return err
}

func (a *App) distGetRow(ctx context.Context, id int64) (map[string]any, error) {
	row, err := a.Store.Row(ctx, "SELECT * FROM distributions WHERE id=?", id)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, distErr("分发记录不存在: {dist_id}", "dist_id", strconv.FormatInt(id, 10))
	}
	return row, nil
}

// distCheckBanned mirrors distribute.check_banned.
func distCheckBanned(src string) error {
	hits := ops.ScanBanned(src)
	if len(hits) == 0 {
		return nil
	}
	n := len(hits)
	if n > 10 {
		hits = hits[:10]
	}
	lines := make([]string, len(hits))
	for i, h := range hits {
		lines[i] = fmt.Sprintf("  %s:%d 「%s」", h.Path, h.Line, h.Word)
	}
	extra := ""
	if n > 10 {
		extra = fmt.Sprintf("\n  …… (%d)", n)
	}
	return distErr("源码含违禁词/作者信息，禁止分发：\n{shown}{extra}\n请清理后再发放。", "shown", strings.Join(lines, "\n"), "extra", extra)
}

type distIssued struct {
	id      int64
	orderID string
}

// distIssue mirrors distribute.issue.
func (a *App) distIssue(ctx context.Context, buyer, contact, mode, src string, days int64, note, actor string) (distIssued, error) {
	if !a.distVendor() {
		return distIssued{}, distErr(opsVendorOnly)
	}
	if mode != "repo" && mode != "package" {
		return distIssued{}, distErr("delivery_mode 须为 repo 或 package")
	}
	if days < 1 || days > 365 {
		return distIssued{}, distErr("有效期须在 1-365 天之间")
	}
	if admStrip(buyer) == "" {
		return distIssued{}, distErr("买家名不能为空")
	}
	if src == "" {
		return distIssued{}, distErr("需要源码目录")
	}
	if fi, err := os.Stat(src); err != nil || !fi.IsDir() {
		return distIssued{}, distErr("源码目录不存在: {source_dir}", "source_dir", src)
	}
	if err := distCheckBanned(src); err != nil {
		return distIssued{}, err
	}
	now := a.Now()
	orderID := "DIST-" + now.UTC().Format("20060102") + "-" + strings.ToUpper(a.opsDeps().tokenHex(3))
	expires := a.nowUnix() + days*86400
	var repoURL, keyTitle, priv, pkgPath, token, ghURL string
	var keyID any
	if mode == "repo" {
		owner, repo, clone, err := a.distCreateTempRepo(ctx, orderID, buyer, "")
		if err != nil {
			return distIssued{}, err
		}
		repoURL = clone
		if err := a.distPushSource(ctx, owner, repo, src); err != nil {
			return distIssued{}, err
		}
		keyTitle = orderID + " (" + buyer + ")"
		if keyID, priv, err = a.distCreateDeployKey(ctx, owner, repo, keyTitle); err != nil {
			return distIssued{}, err
		}
	} else {
		var err error
		pkgPath, err = ops.BuildWatermarkedPackage(orderID, buyer, src, filepath.Join(a.Settings.DataDir, "packages"), now)
		if err != nil {
			return distIssued{}, err
		}
		token = a.Token(24)
		owner, repo, clone, err := a.distCreateTempRepo(ctx, orderID, buyer, "-pkg")
		if err != nil {
			return distIssued{}, err
		}
		b, err := os.ReadFile(pkgPath)
		if err != nil {
			return distIssued{}, err
		}
		zipName := filepath.Base(pkgPath)
		if err := a.distPut(ctx, owner, repo, zipName, "分发包: "+zipName, b); err != nil {
			return distIssued{}, err
		}
		keyTitle = orderID + "-pkg (" + buyer + ")"
		if keyID, priv, err = a.distCreateDeployKey(ctx, owner, repo, keyTitle); err != nil {
			return distIssued{}, err
		}
		ghURL = clone + "#" + zipName
	}
	var tokenArg any
	if token != "" {
		tokenArg = token
	}
	res, err := a.Store.DB.ExecContext(ctx, "INSERT INTO distributions (order_id, buyer_name, buyer_contact, delivery_mode,"+
		" repo_url, deploy_key_id, deploy_key_title, package_path, download_token,"+
		" gh_download_url, status, expires_at, created_at, note)"+
		" VALUES (?,?,?,?,?,?,?,?,?,?, 'active', ?,?,?)",
		orderID, buyer, contact, mode, repoURL, keyID, keyTitle, pkgPath, tokenArg, ghURL, expires, a.nowUnix(), note)
	if err != nil {
		return distIssued{}, err
	}
	id, _ := res.LastInsertId()
	if err := a.distEvent(ctx, id, "issued", fmt.Sprintf("%s, %d天, 到期 %d", mode, days, expires), actor); err != nil {
		return distIssued{}, err
	}
	if err := a.audit(ctx, nil, actor, "dist.issue", orderID, buyer+" / "+mode); err != nil {
		return distIssued{}, err
	}
	if contact != "" && strings.Contains(contact, "@") && a.Mail != nil {
		var body string
		if mode == "repo" {
			body = fmt.Sprintf("订单 %s 已发放（%d 天有效）：\n\n临时仓库：%s\n\n只读部署私钥（请妥善保管，仅你可见）：\n%s\n\n"+
				"使用方法：把私钥保存为文件，chmod 600，然后\nGIT_SSH_COMMAND='ssh -i 私钥文件' git clone %s\n\n"+
				"到期后整个仓库会被删除，无法再下载。", orderID, days, repoURL, priv, repoURL)
		} else {
			gh, zipName, _ := strings.Cut(ghURL, "#")
			body = fmt.Sprintf("订单 %s 已发放（%d 天有效）：\n\nGitHub 临时仓库：%s\n\n只读部署私钥（请妥善保管，仅你可见）：\n%s\n\n"+
				"使用方法：把私钥保存为文件，chmod 600，然后\nGIT_SSH_COMMAND='ssh -i 私钥文件' git clone %s\n"+
				"clone 后仓库里有水印包 %s，解压即用。\n\n到期后整个仓库会被删除，无法再下载。", orderID, days, gh, priv, gh, zipName)
		}
		a.Mail.Send(ctx, contact, "代码交付 ["+orderID+"]", body, "") // a failed mail does not undo the issue
	}
	return distIssued{id: id, orderID: orderID}, nil
}

// distRenew mirrors distribute.renew.
func (a *App) distRenew(ctx context.Context, id, days int64, actor string) error {
	if !a.distVendor() {
		return distErr(opsVendorOnly)
	}
	row, err := a.distGetRow(ctx, id)
	if err != nil {
		return err
	}
	if pyStr(row["status"]) == "revoked" {
		return distErr("已撤销的发放不能续期")
	}
	if days < 1 || days > 365 {
		return distErr("有效期须在 1-365 天之间")
	}
	base := a.nowUnix()
	if exp, ok := toInt64(row["expires_at"]); ok && exp > base {
		base = exp
	}
	newExp := base + days*86400
	token := row["download_token"]
	if pyStr(row["delivery_mode"]) == "package" {
		token = a.Token(24)
	}
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE distributions SET expires_at=?, download_token=?, status='active',"+
		" renewed_at=? WHERE id=?", newExp, token, a.nowUnix(), id); err != nil {
		return err
	}
	if err := a.distEvent(ctx, id, "renewed", fmt.Sprintf("延长 %d 天，到期 %d", days, newExp), actor); err != nil {
		return err
	}
	return a.audit(ctx, nil, actor, "dist.renew", pyStr(row["order_id"]), fmt.Sprintf("+%d天", days))
}

// distRevoke mirrors distribute.revoke.
func (a *App) distRevoke(ctx context.Context, id int64, actor string) error {
	if !a.distVendor() {
		return distErr(opsVendorOnly)
	}
	row, err := a.distGetRow(ctx, id)
	if err != nil {
		return err
	}
	if pyStr(row["status"]) == "revoked" {
		return nil
	}
	if err := a.distTeardown(ctx, row); err != nil {
		return err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE distributions SET status='revoked', revoked_at=? WHERE id=?",
		a.nowUnix(), id); err != nil {
		return err
	}
	detail := ""
	if pyStr(row["delivery_mode"]) == "repo" {
		detail = "仓库已删除"
	}
	if err := a.distEvent(ctx, id, "revoked", detail, actor); err != nil {
		return err
	}
	return a.audit(ctx, nil, actor, "dist.revoke", pyStr(row["order_id"]), "")
}

// OpsDistCheckExpiry mirrors distribute.check_expiry (the dist-expire-check
// timer entry): every active distribution past its expiry is torn down and
// marked expired. It returns how many were processed.
func OpsDistCheckExpiry(ctx context.Context, a *App, logf func(string, ...any)) (int, error) {
	if !a.distVendor() {
		return 0, distErr(opsVendorOnly)
	}
	if logf == nil {
		logf = a.logf
	}
	rows, err := a.Store.Rows(ctx, "SELECT * FROM distributions WHERE status='active' AND expires_at <= ?", a.nowUnix())
	if err != nil {
		return 0, err
	}
	n := 0
	for _, row := range rows {
		id, _ := toInt64(row["id"])
		err := a.distTeardown(ctx, row)
		if err == nil {
			_, err = a.Store.DB.ExecContext(ctx, "UPDATE distributions SET status='expired' WHERE id=?", id)
		}
		if err == nil {
			err = a.distEvent(ctx, id, "expired", "到期自动失效，仓库已删除", "system")
		}
		if err != nil {
			logf("distribute: 过期处理失败 %s: %v", pyStr(row["order_id"]), err)
			continue
		}
		n++
	}
	if n > 0 {
		logf("distribute: %d 个发放已到期失效", n)
	}
	return n, nil
}

// ---------- routes ----------

func (a *App) distGuard() *response {
	if !a.distVendor() {
		return textResponse(403, opsVendorOnly)
	}
	return nil
}

// opsPyIntForm mirrors int(value) for a form string (ok=false: ValueError,
// msg = Python's "invalid literal" text).
func opsPyIntForm(raw string) (int64, string, bool) {
	s := admStrip(raw)
	var digits strings.Builder
	sign := ""
	body := s
	if strings.HasPrefix(body, "+") || strings.HasPrefix(body, "-") {
		sign, body = body[:1], body[1:]
	}
	prevUnderscore := true
	valid := body != ""
	for _, r := range body {
		if r == '_' {
			if prevUnderscore {
				valid = false
				break
			}
			prevUnderscore = true
			continue
		}
		v, ok := miscPyDigit(r)
		if !ok || v < 0 {
			valid = false
			break
		}
		digits.WriteByte(byte('0' + v))
		prevUnderscore = false
	}
	if prevUnderscore {
		valid = false
	}
	msg := "invalid literal for int() with base 10: " + pyRepr(raw)
	if !valid {
		return 0, msg, false
	}
	n, err := strconv.ParseInt(sign+digits.String(), 10, 64)
	if err != nil {
		return 0, msg, false
	}
	return n, "", true
}

// distPlatformDir is web.admin_dist's platform_dir: the parent of the
// installed platform/ (three dirname() of app/web.py).
func (a *App) distPlatformDir() string {
	if a.StaticDir == "" {
		return ""
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(a.StaticDir)))
}

// GET /admin/dist
func (a *App) opsDistPage(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if g := a.distGuard(); g != nil {
		return g, nil
	}
	c := r.Context()
	rows, err := a.Store.Rows(c, "SELECT * FROM distributions ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	orgRaw, orgSet, err := a.opsKV(c, "github_org")
	if err != nil {
		return nil, err
	}
	_, touched, err := a.opsKV(c, "github_org_touched")
	if err != nil {
		return nil, err
	}
	touched = orgSet || touched
	org := admStrip(orgRaw)
	orgInput := distOrgDefault
	if touched {
		orgInput = org
	}
	gh, err := a.distHasToken(c)
	if err != nil {
		return nil, err
	}
	return a.admRender(r, "admin_dist", s, map[string]any{"rows": rowsList(rows), "gh_ok": gh, "gh_org": org,
		"org_input": orgInput, "platform_dir": a.distPlatformDir(), "DIST_STATUS": opsDistStatus, "DIST_MODE": opsDistMode})
}

// POST /admin/dist/token
func (a *App) opsDistToken(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if g := a.distGuard(); g != nil {
		return g, nil
	}
	form, err := a.form(r, s)
	if err != nil {
		return nil, err
	}
	get := func(k string) string { v, _ := formGet(form, k); return v }
	token, org := admStrip(get("token")), admStrip(get("org"))
	c := r.Context()
	now := a.nowUnix()
	if err := a.Store.KVSet(c, "github_org_touched", "1", now); err != nil {
		return nil, err
	}
	if org != "" {
		err = a.Store.KVSet(c, "github_org", org, now)
	} else {
		_, err = a.Store.DB.ExecContext(c, "DELETE FROM kv_store WHERE key=?", "github_org")
	}
	if err != nil {
		return nil, err
	}
	if token == "" {
		if _, err := a.Store.DB.ExecContext(c, "DELETE FROM kv_store WHERE key=?", "github_token"); err != nil {
			return nil, err
		}
		if err := a.audit(c, nil, actorOf(s), "dist.token.clear", "", ""); err != nil {
			return nil, err
		}
		return a.redirect("/admin/dist", s, a.tr(r, "已清除 Web 配置的 GitHub Token。"), ""), nil
	}
	if !strings.HasPrefix(token, "ghp_") && !strings.HasPrefix(token, "github_pat_") {
		return a.redirect("/admin/dist", s, "", a.tr(r, "Token 格式不对，应以 ghp_ 或 github_pat_ 开头")), nil
	}
	if err := a.Store.KVSet(c, "github_token", token, now); err != nil {
		return nil, err
	}
	orgDetail := org
	if orgDetail == "" {
		orgDetail = "(个人)"
	}
	if err := a.audit(c, nil, actorOf(s), "dist.token.set", "", "org="+orgDetail); err != nil {
		return nil, err
	}
	orgShown := org
	if orgShown == "" {
		orgShown = a.tr(r, "个人账号")
	}
	return a.redirect("/admin/dist", s, a.trf(r, "GitHub Token 已保存（加密存储），即时生效，无需重启。组织：{org}。", "org", orgShown), ""), nil
}

// POST /admin/dist/issue
func (a *App) opsDistIssue(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if g := a.distGuard(); g != nil {
		return g, nil
	}
	form, err := a.form(r, s)
	if err != nil {
		return nil, err
	}
	get := func(k string) string { v, _ := formGet(form, k); return v }
	days := int64(30)
	if raw := get("days"); raw != "" {
		n, _, ok := opsPyIntForm(raw)
		if !ok {
			return a.redirect("/admin/dist", s, "", a.tr(r, "有效期天数须为数字")), nil
		}
		days = n
	}
	src := admStrip(get("source_dir"))
	if src == "" {
		src = a.distPlatformDir()
	}
	mode := get("delivery_mode")
	if mode == "" {
		mode = "package"
	}
	res, err := a.distIssue(r.Context(), admStrip(get("buyer_name")), admStrip(get("buyer_contact")), mode, src, days,
		admStrip(get("note")), actorOf(s))
	if err != nil {
		var ie *I18nError
		if errors.As(err, &ie) && ie.Kind == "DistributeError" {
			return a.redirect("/admin/dist", s, "", a.trf(r, "发放失败：{e}", "e", a.emsgAny(r, err))), nil
		}
		return nil, err
	}
	return a.redirect("/admin/dist", s, a.trf(r, "已发放：订单 {order_id}（部署密钥/下载链接已发往买家邮箱）。", "order_id", res.orderID), ""), nil
}

// GET /admin/dist/{dist_id}
func (a *App) opsDistDetail(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	id, bad := admPathInt(p["dist_id"], "dist_id")
	if bad != nil {
		return bad, nil
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if g := a.distGuard(); g != nil {
		return g, nil
	}
	c := r.Context()
	row, err := a.Store.Row(c, "SELECT * FROM distributions WHERE id=?", id)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return a.redirect("/admin/dist", s, "", a.tr(r, "分发记录不存在")), nil
	}
	events, err := a.Store.Rows(c, "SELECT * FROM distribution_events WHERE distribution_id=? ORDER BY id", id)
	if err != nil {
		return nil, err
	}
	lang := a.lang(r)
	for _, e := range events {
		e["detail"] = a.admTranslateAuditDetail(e["detail"], lang)
	}
	return a.admRender(r, "admin_dist_detail", s, map[string]any{"d": row, "events": rowsList(events),
		"base_url": strings.TrimRight(a.Settings.BaseURL, "/"), "DIST_STATUS": opsDistStatus, "DIST_MODE": opsDistMode})
}

// POST /admin/dist/{dist_id}/renew
func (a *App) opsDistRenew(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	id, bad := admPathInt(p["dist_id"], "dist_id")
	if bad != nil {
		return bad, nil
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if g := a.distGuard(); g != nil {
		return g, nil
	}
	form, err := a.form(r, s)
	if err != nil {
		return nil, err
	}
	back := fmt.Sprintf("/admin/dist/%d", id)
	days := int64(30)
	if raw, _ := formGet(form, "days"); raw != "" {
		n, msg, ok := opsPyIntForm(raw)
		if !ok {
			return a.redirect(back, s, "", a.trf(r, "续期失败：{e}", "e", a.tr(r, msg))), nil
		}
		days = n
	}
	if err := a.distRenew(r.Context(), id, days, actorOf(s)); err != nil {
		var ie *I18nError
		if errors.As(err, &ie) && ie.Kind == "DistributeError" {
			return a.redirect(back, s, "", a.trf(r, "续期失败：{e}", "e", a.emsgAny(r, err))), nil
		}
		return nil, err
	}
	return a.redirect(back, s, a.trf(r, "已续期 {days} 天。", "days", strconv.FormatInt(days, 10)), ""), nil
}

// POST /admin/dist/{dist_id}/revoke
func (a *App) opsDistRevoke(_ http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	id, bad := admPathInt(p["dist_id"], "dist_id")
	if bad != nil {
		return bad, nil
	}
	s, resp := a.needAdmin(r)
	if resp != nil {
		return resp, nil
	}
	if g := a.distGuard(); g != nil {
		return g, nil
	}
	if _, err := a.form(r, s); err != nil {
		return nil, err
	}
	if err := a.distRevoke(r.Context(), id, actorOf(s)); err != nil {
		var ie *I18nError
		if errors.As(err, &ie) && ie.Kind == "DistributeError" {
			return a.redirect(fmt.Sprintf("/admin/dist/%d", id), s, "", a.trf(r, "撤销失败：{e}", "e", a.emsgAny(r, err))), nil
		}
		return nil, err
	}
	return a.redirect("/admin/dist", s, a.tr(r, "已撤销：部署密钥已删除，链接已失效。"), ""), nil
}
