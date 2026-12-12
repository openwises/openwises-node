package instanceweb

import (
	"context"
	"database/sql"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ---------- small Python helpers ----------

// acctPyStrip mirrors str.strip() (Python whitespace includes the
// \x1c-\x1f separators that unicode.IsSpace does not).
func acctPyStrip(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) })
}

func acctRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// acctTZPath is zoneinfo.TZPATH (sysconfig TZPATH on Debian).
var acctTZPath = []string{"/usr/share/zoneinfo", "/usr/lib/zoneinfo", "/usr/share/lib/zoneinfo", "/etc/zoneinfo"}

// acctZoneValid mirrors `ZoneInfo(key)` not raising: a normalized
// relative key naming a TZif file on the system TZPATH (no tzdata
// package fallback, as on the instance hosts).
func acctZoneValid(key string) bool {
	if key == "" || strings.HasPrefix(key, "/") || strings.ContainsRune(key, 0) {
		return false
	}
	if path.Clean(key) != key || key == "." || key == ".." || strings.HasPrefix(key, "../") {
		return false
	}
	for _, dir := range acctTZPath {
		p := filepath.Join(dir, key)
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			return false
		}
		magic := make([]byte, 4)
		n, _ := f.Read(magic)
		f.Close()
		return n == 4 && string(magic) == "TZif"
	}
	return false
}

var acctUsernameRE = regexp.MustCompile(`^[a-z0-9_]{3,20}$`)

// ---------- GET /portal/register, /portal/forgot ----------

// acctSupportSettings is the part of portal_login.public_settings() the
// self-service template reads.
func (a *App) acctSupportSettings(c context.Context) map[string]any {
	return map[string]any{"registration_enabled": a.registrationEnabled(c),
		"support_timezone":       a.loginValue(c, "support_timezone", "UTC"),
		"support_hours":          a.loginValue(c, "support_hours", ""),
		"support_response_hours": a.loginValue(c, "support_response_hours", "48")}
}

func acctMode(r *http.Request) string {
	if strings.HasSuffix(r.URL.Path, "register") {
		return "register"
	}
	return "forgot"
}

func (a *App) acctSelfServicePage(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	c := r.Context()
	sess := a.session(r)
	sess.SetDefault("csrf", a.Token(16))
	resp, err := a.render(r, "portal_self_service", sess, map[string]any{"mode": acctMode(r),
		"support": a.acctSupportSettings(c)})
	if err != nil {
		return nil, err
	}
	resp.header.Set("Cache-Control", "no-store")
	resp.header.Set("Referrer-Policy", "no-referrer")
	a.setSession(resp, sess)
	return resp, nil
}

// ---------- POST /portal/register, /portal/forgot ----------

func (a *App) acctSelfServiceSubmit(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	sess := a.session(r)
	form, err := a.form(r, sess)
	if err != nil {
		return nil, err
	}
	blocked, ip := a.throttled(r)
	mode := acctMode(r)
	if blocked {
		return a.redirect("/portal/"+mode, sess, "", a.tr(r, "尝试次数太多，请稍后重试")), nil
	}
	a.recordFail(ip)
	if err := a.acctRequestSignup(r.Context(), form); err != nil {
		var ie *I18nError
		if asI18n(err, &ie) {
			return a.redirect("/portal/"+mode, sess, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	return a.redirect("/portal/"+mode, sess, a.tr(r, "若邮箱符合条件，邮件将发送，请查收并检查垃圾邮件。"), ""), nil
}

func asI18n(err error, target **I18nError) bool {
	ie, ok := err.(*I18nError)
	if ok {
		*target = ie
	}
	return ok
}

const acctRegistrationDDL = `CREATE TABLE IF NOT EXISTS registration_requests (
       id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL,
       lang TEXT NOT NULL, timezone TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
       created_at INTEGER NOT NULL, verified_at INTEGER, status TEXT NOT NULL DEFAULT 'unverified',
       user_id INTEGER);
       CREATE TABLE IF NOT EXISTS recovery_throttle (email_hash TEXT PRIMARY KEY, sent_at INTEGER NOT NULL);`

// acctRequestSignup mirrors self_service.request_signup.
func (a *App) acctRequestSignup(c context.Context, form map[string][]string) error {
	if a.loginValue(c, "registration_enabled", "") != "1" {
		return userErr("注册申请暂未开放，请联系管理员")
	}
	get := func(k string) string { v, _ := formGet(form, k); return v }
	name := strings.ToLower(acctPyStrip(get("username")))
	email := strings.ToLower(acctPyStrip(get("email")))
	zone := get("timezone")
	if zone == "" {
		zone = "UTC"
	}
	zone = acctPyStrip(zone)
	lang := "zh"
	if l := get("lang"); SiteLanguage(l) {
		lang = l // 1.0.17: any site language; users.lang gets zh/en on approval
	}
	if !acctUsernameRE.MatchString(name) {
		return userErr("用户名只能用小写字母、数字和下划线，3–20 位")
	}
	if _, addr := acctParseAddr(email); utf8.RuneCountInString(email) > 254 || !acctValidAddress(email) || addr != email {
		return userErr("邮箱格式不正确")
	}
	if !acctZoneValid(zone) {
		return userErr("时区无效")
	}
	if !a.mailConfigured(c) {
		return userErr("邮件尚未配置，请联系管理员")
	}
	token := a.Token(32)
	if _, err := a.Store.DB.ExecContext(c, acctRegistrationDDL); err != nil {
		return err
	}
	now := a.nowUnix()
	send := false
	err := a.Store.withTx(c, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(c, "DELETE FROM registration_requests WHERE status='unverified' AND created_at<?", now-86400); err != nil {
			return err
		}
		var n int64
		if err := conn.QueryRowContext(c, "SELECT COUNT(*) FROM registration_requests WHERE status IN ('unverified','pending','processing')").Scan(&n); err != nil {
			return err
		}
		if n >= 2000 {
			return userErr("注册申请繁忙，请稍后再试")
		}
		if row, err := connRow(c, conn, "SELECT 1 FROM registration_requests WHERE email=? AND created_at>?", email, now-300); err != nil || row != nil {
			return err
		}
		if row, err := connRow(c, conn, "SELECT 1 FROM users WHERE username=? OR lower(trim(email))=?", name, email); err != nil || row != nil {
			return err
		}
		if _, err := conn.ExecContext(c, "INSERT INTO registration_requests(username,email,lang,timezone,token_hash,created_at) VALUES(?,?,?,?,?,?)",
			name, email, lang, zone, sha256hex(token), now); err != nil {
			return err
		}
		send = true
		return nil
	})
	if err != nil || !send {
		return err
	}
	url := strings.TrimRight(a.Settings.BaseURL, "/") + "/portal/register/verify/" + token
	subject, body := "验证注册申请", "请验证邮箱，随后等待管理员审核开通。注册不会自动分配套餐。\n"
	if lang != "zh" {
		subject, body = mailf(lang, "Verify your registration"), mailf(lang, "Verify your email, then wait for administrator approval. No plan is assigned automatically.\n")
	}
	a.acctSendMail(c, email, subject, body+url)
	return nil
}

// ---------- GET /portal/register/verify/{token} ----------

func (a *App) acctRegistrationVerify(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	valid, err := a.acctVerifySignup(r.Context(), p["token"])
	if err != nil {
		return nil, err
	}
	var resp *response
	if valid {
		resp = a.redirect("/portal/login", NewOMap(), a.tr(r, "邮箱已验证，请等待管理员审核及激活邮件。"), "")
	} else {
		resp = a.redirect("/portal/login", NewOMap(), "", "验证链接无效、已使用或已过期。")
	}
	resp.header.Set("Cache-Control", "no-store")
	resp.header.Set("Referrer-Policy", "no-referrer")
	return resp, nil
}

// acctVerifySignup mirrors self_service.verify_signup.
func (a *App) acctVerifySignup(c context.Context, token string) (bool, error) {
	if utf8.RuneCountInString(token) > 256 {
		return false, nil
	}
	if _, err := a.Store.DB.ExecContext(c, acctRegistrationDDL); err != nil {
		return false, err
	}
	now := a.nowUnix()
	res, err := a.Store.DB.ExecContext(c, "UPDATE registration_requests SET verified_at=?,status='pending' WHERE token_hash=? AND status='unverified' AND created_at>?",
		now, sha256hex(token), now-86400)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
