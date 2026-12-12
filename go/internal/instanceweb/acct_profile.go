package instanceweb

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"unicode/utf8"
)

// Port of platform/app/profiles.py and the /portal/profile routes.

// GET /portal/profile
func (a *App) acctProfilePage(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, sess, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	c := r.Context()
	profile := a.profileMeta(c, u["id"])
	if profile == nil {
		return nil, fmt.Errorf("profile: user %v missing", u["id"])
	}
	// One account for the whole platform (owner 2026-11-12): password,
	// recovery email and passkeys are managed in the OpenWises account.
	return a.render(r, "portal_profile", sess, map[string]any{"u": u, "profile": profile,
		"account_security_url": a.accountCenterURL(c, "/account/profile")})
}

func (a *App) acctAvatarDir() (string, error) {
	root := filepath.Join(a.Settings.DataDir, "avatars")
	if fi, err := os.Lstat(root); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", userErr("头像存储不可用")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	return root, nil
}

// acctAvatarPath mirrors profiles._path.
func (a *App) acctAvatarPath(uid int64, filename string) (string, error) {
	re := regexp.MustCompile(`^` + fmt.Sprint(uid) + `-[0-9a-f]{32}\.png$`)
	if !re.MatchString(filename) {
		return "", userErr("头像不存在")
	}
	dir, err := a.acctAvatarDir()
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, filename)
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", userErr("头像不存在")
	}
	return p, nil
}

func acctUID(u map[string]any) int64 { n, _ := toInt64(u["id"]); return n }

// GET /portal/profile/avatar
func (a *App) acctAvatarGet(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, _, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		resp := acctEmpty(401)
		resp.header.Set("Cache-Control", "no-store")
		return resp, nil
	}
	data, err := a.acctAvatarBytes(r.Context(), acctUID(u))
	if _, ok := err.(*I18nError); ok {
		resp := acctEmpty(404)
		resp.header.Set("Cache-Control", "no-store")
		return resp, nil
	}
	if err != nil {
		return nil, err
	}
	resp := newResponse(200)
	resp.body = data
	resp.header.Set("Content-Type", "image/png")
	resp.header.Set("Cache-Control", "private, no-store")
	resp.header.Set("X-Content-Type-Options", "nosniff")
	return resp, nil
}

func (a *App) acctAvatarBytes(c context.Context, uid int64) ([]byte, error) {
	profile := a.profileMeta(c, uid)
	if profile == nil {
		return nil, userErr("用户不存在")
	}
	p, err := a.acctAvatarPath(uid, pyStr(profile["avatar_file"]))
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, userErr("头像不存在")
	}
	return os.ReadFile(p)
}

// POST /portal/profile/avatar
func (a *App) acctAvatarSave(w http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	u, sess, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return acctJSON(401, "error", "请先登录"), nil
	}
	token, csrf := r.Header.Get("X-Csrf-Token"), sess.Str("csrf")
	if token == "" || csrf == "" || subtle.ConstantTimeCompare([]byte(token), []byte(csrf)) != 1 {
		return acctJSON(403, "error", "请求已失效，请刷新页面"), nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, acctMaxAvatarBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > acctMaxAvatarBytes {
		return acctJSON(413, "error", "头像文件最大 2 MB"), nil
	}
	if err := a.acctSetAvatar(r.Context(), acctUID(u), raw); err != nil {
		if ie, ok := err.(*I18nError); ok {
			return acctJSON(400, "error", ie.Error()), nil
		}
		return nil, err
	}
	resp := acctJSON(200, "ok", true)
	resp.header.Set("Cache-Control", "no-store")
	return resp, nil
}

// acctSetAvatar mirrors profiles.set_avatar.
func (a *App) acctSetAvatar(c context.Context, uid int64, data []byte) error {
	clean, err := acctEncodeAvatar(data)
	if err != nil {
		return err
	}
	old := a.profileMeta(c, uid)
	if old == nil {
		return userErr("用户不存在")
	}
	filename := fmt.Sprintf("%d-%s.png", uid, a.acctTokenHex(16))
	target, err := a.acctAvatarPath(uid, filename)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	werr := func() error {
		if _, err := f.Write(clean); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		_, err := a.Store.DB.ExecContext(c, "INSERT INTO user_profiles(user_id,avatar_file,updated_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET avatar_file=excluded.avatar_file,updated_at=excluded.updated_at",
			uid, filename, a.nowUnix())
		if err != nil {
			return err
		}
		return a.audit(c, nil, pyStr(old["username"]), "profile.avatar.set", fmt.Sprint(uid), "normalized PNG; metadata removed")
	}()
	if werr != nil {
		os.Remove(target)
		return werr
	}
	if oldFile := pyStr(old["avatar_file"]); oldFile != "" {
		p, err := a.acctAvatarPath(uid, oldFile)
		if err != nil {
			return err
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// acctDeleteAvatar mirrors profiles.delete_avatar.
func (a *App) acctDeleteAvatar(c context.Context, uid int64) error {
	old := a.profileMeta(c, uid)
	if old == nil {
		return userErr("用户不存在")
	}
	if _, err := a.Store.DB.ExecContext(c, "UPDATE user_profiles SET avatar_file='',updated_at=? WHERE user_id=?", a.nowUnix(), uid); err != nil {
		return err
	}
	if err := a.audit(c, nil, pyStr(old["username"]), "profile.avatar.remove", fmt.Sprint(uid), ""); err != nil {
		return err
	}
	if oldFile := pyStr(old["avatar_file"]); oldFile != "" {
		p, err := a.acctAvatarPath(uid, oldFile)
		if err != nil {
			return err
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// acctSaveProfile mirrors profiles.save.
func (a *App) acctSaveProfile(c context.Context, uid int64, displayName, language, timezone string) error {
	name := acctPyStrip(displayName)
	bad := utf8.RuneCountInString(name) > 80
	for _, ch := range name {
		bad = bad || ch < 32
	}
	if bad {
		return userErr("显示名称最多 80 个字符，不能包含控制字符")
	}
	// 1.0.17: any of the 8 site languages; users.lang keeps the page
	// language (zh/en), the exact code goes to ui_lang:<uid>
	if !SiteLanguage(language) {
		return userErr("语言无效")
	}
	page := language
	if page != "zh" {
		page = "en"
	}
	if timezone == "" {
		timezone = "UTC"
	}
	zone := acctPyStrip(timezone)
	if !acctZoneValid(zone) {
		return userErr("请选择有效的 IANA 时区")
	}
	if err := a.Store.withTx(c, func(conn *sql.Conn) error {
		user, err := connRow(c, conn, "SELECT username FROM users WHERE id=?", uid)
		if err != nil {
			return err
		}
		if user == nil {
			return userErr("用户不存在")
		}
		if _, err := conn.ExecContext(c, "INSERT INTO user_profiles(user_id,display_name,timezone,updated_at) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET display_name=excluded.display_name,timezone=excluded.timezone,updated_at=excluded.updated_at",
			uid, name, zone, a.nowUnix()); err != nil {
			return err
		}
		if _, err := conn.ExecContext(c, "UPDATE users SET lang=? WHERE id=?", page, uid); err != nil {
			return err
		}
		return a.audit(c, conn, pyStr(user["username"]), "profile.update", fmt.Sprint(uid), "display name/language/timezone")
	}); err != nil {
		return err
	}
	ui := language
	if ui == "zh" || ui == "en" {
		ui = "" // the page language says it all
	}
	return a.Store.KVSet(c, kvUILang(uid), ui, a.nowUnix())
}

// POST /portal/profile/{action}
func (a *App) acctProfileSave(w http.ResponseWriter, r *http.Request, p map[string]string) (*response, error) {
	u, sess, err := a.portalUser(r)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return redirectResponse("/portal/login", 303), nil
	}
	form, err := a.form(r, sess)
	if err != nil {
		return nil, err
	}
	c := r.Context()
	uid := acctUID(u)
	get := func(k string) string { v, _ := formGet(form, k); return v }
	fail := func(err error) (*response, error) {
		if _, ok := err.(*I18nError); ok {
			return a.redirect("/portal/profile", sess, "", a.emsgAny(r, err)), nil
		}
		return nil, err
	}
	switch p["action"] {
	case "save":
		if err := a.acctSaveProfile(c, uid, get("display_name"), get("language"), get("timezone")); err != nil {
			return fail(err)
		}
		resp := a.redirect("/portal/profile", sess, a.tr(r, "个人资料已保存。"), "")
		if l := get("language"); l == "zh" || l == "en" {
			resp.setCookie("lang", l, cookieOpts{maxAge: intp(365 * 24 * 3600), path: "/", sameSite: "lax"})
			if _, err := r.Cookie("ui_lang"); err == nil {
				resp.setCookie("ui_lang", "", cookieOpts{maxAge: intp(0), path: "/", sameSite: "lax"})
			}
		} else {
			a.setLangCookies(resp, l) // lang=en + ui_lang=<code>
		}
		return resp, nil
	case "avatar-remove":
		if err := a.acctDeleteAvatar(c, uid); err != nil {
			return fail(err)
		}
		return a.redirect("/portal/profile", sess, a.tr(r, "头像已移除。"), ""), nil
	}
	return fail(userErr("操作无效"))
}
