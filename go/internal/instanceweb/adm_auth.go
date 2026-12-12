package instanceweb

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// Port of platform/app/admin_auth.py: administrator accounts (multi-admin),
// bootstrap from the legacy single-password files or PLATFORM_ADMIN_PASSWORD,
// the login-page initial password, lockout and the last-admin guards.
//
// The bootstrap files live in the config directory exactly as Python keeps
// them: admin_password (bcrypt hash, 0600) and admin_password.initial (the
// generation timestamp; doubles as the O_EXCL lock).

const (
	admAlphabet       = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
	admInitialTTL     = 10 * 60
	admMinPasswordLen = 12
	admMaxFailed      = 5
	admLockSeconds    = 15 * 60
)

// Python's re "$" also matches before one trailing newline.
var admUsernameRE = regexp.MustCompile(`^[A-Za-z0-9_.\-]{2,32}\n?$`)

// admError is admin_auth.AdminError (a plain Exception: str(e) is the
// already formatted Chinese text that the route translates).
func admError(msg string) *I18nError { return kindErr("AdminError", msg) }

// admDeps holds this area's App dependencies (app.go is shared and not
// edited): the gateway statistics seam and secrets.choice.
type admDeps struct {
	stats  AdmGatewayStats
	choice func(n int) int // secrets.choice index in [0, n)
}

var (
	admMu       sync.Mutex
	admRegistry = map[*App]*admDeps{}
)

func admOf(a *App) *admDeps {
	admMu.Lock()
	defer admMu.Unlock()
	d := admRegistry[a]
	if d == nil {
		d = &admDeps{choice: admCryptoChoice}
		admRegistry[a] = d
	}
	return d
}

// AdmSetGatewayStats wires the /admin/status gateway statistics (nil:
// unwired, Python's _safe fallbacks).
func AdmSetGatewayStats(a *App, s AdmGatewayStats) {
	d := admOf(a)
	admMu.Lock()
	d.stats = s
	admMu.Unlock()
}

// admSetChoice replaces secrets.choice (tests).
func admSetChoice(a *App, f func(n int) int) {
	d := admOf(a)
	admMu.Lock()
	d.choice = f
	admMu.Unlock()
}

func admCryptoChoice(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err)
	}
	return int(v.Int64())
}

func init() {
	appInits = append(appInits, func(a *App) {
		admOf(a)
		// web._lifespan runs admin_auth.ensure_admins() at startup.
		if err := a.admEnsureAdmins(context.Background()); err != nil {
			a.logf("instanceweb: ensure_admins: %v", err)
		}
	})
}

// ---------- policy ----------

// admIsDigit approximates str.isdigit (Nd plus the common superscript,
// subscript and circled digits that Python also counts).
func admIsDigit(r rune) bool {
	if unicode.IsDigit(r) {
		return true
	}
	switch {
	case r == 0xB2 || r == 0xB3 || r == 0xB9 || r == 0x2070 || (r >= 0x2074 && r <= 0x2079) || (r >= 0x2080 && r <= 0x2089),
		r >= 0x2460 && r <= 0x2468, r >= 0x2474 && r <= 0x247C, r >= 0x2488 && r <= 0x2490, r == 0x24EA,
		r >= 0x24F5 && r <= 0x24FD, r == 0x24FF, r >= 0x2776 && r <= 0x277E, r >= 0x2780 && r <= 0x2788,
		r >= 0x278A && r <= 0x2792, r >= 0x1369 && r <= 0x1371:
		return true
	}
	return false
}

func admHasAlphaDigit(pw string) bool {
	alpha, digit := false, false
	for _, r := range pw {
		alpha = alpha || unicode.IsLetter(r)
		digit = digit || admIsDigit(r)
	}
	return alpha && digit
}

// admPasswordPolicyError mirrors password_policy_error ("" = passes).
func admPasswordPolicyError(pw string) string {
	if len([]rune(pw)) < admMinPasswordLen {
		return fmt.Sprintf("密码至少 %d 位", admMinPasswordLen)
	}
	if !admHasAlphaDigit(pw) {
		return "密码须同时包含字母和数字"
	}
	return ""
}

func admUsernameError(name string) string {
	if !admUsernameRE.MatchString(name) {
		return "用户名须为 2–32 位字母、数字、_ . -"
	}
	return ""
}

// ---------- bootstrap files ----------

func (a *App) admPasswordPath() string { return filepath.Join(a.Settings.ConfigDir, "admin_password") }
func (a *App) admMarkerPath() string {
	return filepath.Join(a.Settings.ConfigDir, "admin_password.initial")
}

func admExists(p string) bool { _, err := os.Stat(p); return err == nil }

func (a *App) admEnvPassword() string {
	if a.Settings.Env == nil {
		return ""
	}
	return strings.TrimSpace(a.Settings.Env("PLATFORM_ADMIN_PASSWORD"))
}

func (a *App) admHasStoredPassword() bool { return admExists(a.admPasswordPath()) }

// admMarkerAge mirrors _marker_age (ok=false: no marker / no timestamp).
func (a *App) admMarkerAge() (float64, bool) {
	b, err := os.ReadFile(a.admMarkerPath())
	if err != nil {
		return 0, false
	}
	n, ok := pyInt(admStrip(string(b)))
	if !ok {
		return 0, false
	}
	return float64(a.Now().UnixNano())/1e9 - float64(n), true
}

func (a *App) admInitialExpired() bool {
	if !(a.admHasStoredPassword() && admExists(a.admMarkerPath())) {
		return false
	}
	age, ok := a.admMarkerAge()
	return ok && age > admInitialTTL
}

func (a *App) admHasAdmins(ctx context.Context) bool {
	// The node owner's main-site sign-in row (admin_sso.go) is not a
	// local administrator.
	row, err := a.Store.Row(ctx, "SELECT COUNT(*) AS n FROM admins WHERE password_hash<>?", adminSSOHash)
	if err != nil || row == nil {
		return false
	}
	n, _ := toInt64(row["n"])
	return n > 0
}

// admState mirrors state(): unset / initial / expired / set.
func (a *App) admState(ctx context.Context) string {
	if a.admHasAdmins(ctx) || a.admHasStoredPassword() {
		if admExists(a.admMarkerPath()) {
			if a.admInitialExpired() {
				return "expired"
			}
			return "initial"
		}
		return "set"
	}
	if a.admEnvPassword() != "" {
		return "initial"
	}
	return "unset"
}

// admInitialHoursLeft mirrors initial_hours_left (nil = None).
func (a *App) admInitialHoursLeft(ctx context.Context) any {
	if a.admState(ctx) != "initial" || !admExists(a.admMarkerPath()) {
		return nil
	}
	age, ok := a.admMarkerAge()
	if !ok {
		return nil
	}
	h := int64(math.Floor((admInitialTTL - age) / 3600))
	if h < 0 {
		h = 0
	}
	return h
}

func (a *App) admIsConfigured(ctx context.Context) bool {
	s := a.admState(ctx)
	return s != "unset" && s != "expired"
}

// admSetPassword mirrors set_password (legacy file, then drop the marker).
func (a *App) admSetPassword(pw string) error {
	p := a.admPasswordPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	h, err := HashPassword(pw)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, []byte(h), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(p, 0o600); err != nil {
		return err
	}
	if err := os.Remove(a.admMarkerPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// admGenPassword mirrors _gen_password.
func (a *App) admGenPassword() string {
	choice := admOf(a).choice
	alpha := []rune(admAlphabet)
	for {
		var b strings.Builder
		for i := 0; i < 20; i++ {
			b.WriteRune(alpha[choice(len(alpha))])
		}
		if pw := b.String(); admHasAlphaDigit(pw) {
			return pw
		}
	}
}

// admGenerateInitial mirrors generate_initial ("" = None).
func (a *App) admGenerateInitial(ctx context.Context) (string, error) {
	if a.admState(ctx) != "unset" || a.admHasAdmins(ctx) {
		return "", nil
	}
	marker := a.admMarkerPath()
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return "", nil
		}
		return "", err
	}
	_, err = f.WriteString(strconv.FormatInt(a.nowUnix(), 10))
	f.Close()
	if err != nil {
		return "", err
	}
	pw := a.admGenPassword()
	pf, err := os.OpenFile(a.admPasswordPath(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return "", nil
		}
		return "", err
	}
	hashed, err := HashPassword(pw)
	if err != nil {
		pf.Close()
		return "", err
	}
	_, err = pf.WriteString(hashed)
	pf.Close()
	if err != nil {
		return "", err
	}
	now := a.nowUnix()
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO admins (username, password_hash, status, must_change, created_at, updated_at)"+
		" VALUES ('admin', ?, 'active', 1, ?, ?)", hashed, now, now); err != nil {
		return "", err
	}
	return pw, nil
}

// ---------- accounts ----------

// admEnsureAdmins mirrors ensure_admins.
func (a *App) admEnsureAdmins(ctx context.Context) error {
	row, err := a.Store.Row(ctx, "SELECT COUNT(*) AS n FROM admins WHERE password_hash<>?", adminSSOHash)
	if err != nil {
		return err
	}
	if n, _ := toInt64(row["n"]); n > 0 {
		return nil
	}
	now := a.nowUnix()
	ins := "INSERT INTO admins (username, password_hash, status, must_change, created_at, updated_at) VALUES ('admin', ?, 'active', ?, ?, ?)"
	if a.admHasStoredPassword() {
		b, err := os.ReadFile(a.admPasswordPath())
		if err != nil {
			return err
		}
		must := 0
		if admExists(a.admMarkerPath()) {
			must = 1
		}
		_, err = a.Store.DB.ExecContext(ctx, ins, admStrip(string(b)), must, now, now)
		return err
	}
	if env := a.admEnvPassword(); env != "" {
		h, err := HashPassword(env)
		if err != nil {
			return err
		}
		_, err = a.Store.DB.ExecContext(ctx, ins, h, 1, now, now)
		return err
	}
	return nil
}

func (a *App) admListAdmins(ctx context.Context) ([]map[string]any, error) {
	return a.Store.Rows(ctx, "SELECT * FROM admins ORDER BY id")
}

func (a *App) admGetAdmin(ctx context.Context, id any) (map[string]any, error) {
	return a.Store.Row(ctx, "SELECT * FROM admins WHERE id=?", id)
}

func (a *App) admGetByUsername(ctx context.Context, name string) (map[string]any, error) {
	return a.Store.Row(ctx, "SELECT * FROM admins WHERE username=?", name)
}

// admCreateAdmin mirrors create_admin.
func (a *App) admCreateAdmin(ctx context.Context, username, password string, mustChange bool) error {
	if e := admUsernameError(username); e != "" {
		return admError(e)
	}
	if e := admPasswordPolicyError(password); e != "" {
		return admError(e)
	}
	if row, err := a.admGetByUsername(ctx, username); err != nil {
		return err
	} else if row != nil {
		return kindErr("AdminError", "管理员 {u} 已存在", "u", username)
	}
	h, err := HashPassword(password)
	if err != nil {
		return err
	}
	must := 0
	if mustChange {
		must = 1
	}
	now := a.nowUnix()
	_, err = a.Store.DB.ExecContext(ctx, "INSERT INTO admins (username, password_hash, status, must_change, created_at, updated_at)"+
		" VALUES (?, ?, 'active', ?, ?, ?)", username, h, must, now, now)
	return err
}

// admRecoverySchema is admin_recovery.schema (RecoveryService, namespace
// admin_recovery, id column admin_id).
const admRecoverySchema = `
    CREATE TABLE IF NOT EXISTS admin_recovery_accounts(
      admin_id INTEGER PRIMARY KEY, email TEXT, pending_email TEXT,
      verified_at INTEGER, revision INTEGER NOT NULL DEFAULT 0);
    CREATE UNIQUE INDEX IF NOT EXISTS admin_recovery_email_unique ON admin_recovery_accounts(email) WHERE email IS NOT NULL;
    CREATE TABLE IF NOT EXISTS admin_recovery_tokens(
      digest TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, kind TEXT NOT NULL,
      email TEXT NOT NULL, password_stamp TEXT NOT NULL, created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL, used_at INTEGER);
    CREATE TABLE IF NOT EXISTS admin_recovery_sends(
      id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS admin_recovery_requests(
      ip_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS admin_recovery_requests_ip ON admin_recovery_requests(ip_hash,created_at);
    CREATE TABLE IF NOT EXISTS admin_recovery_limits(
      id INTEGER PRIMARY KEY CHECK(id=1), cooldown INTEGER NOT NULL,
      account_hour INTEGER NOT NULL, account_day INTEGER NOT NULL,
      global_day INTEGER NOT NULL, ip_hour INTEGER NOT NULL);
    `

// admRevision mirrors admin_recovery.revision.
func (a *App) admRevision(ctx context.Context, adminID any) (int64, error) {
	if _, err := a.Store.DB.ExecContext(ctx, admRecoverySchema); err != nil {
		return 0, err
	}
	row, err := a.Store.Row(ctx, "SELECT revision FROM admin_recovery_accounts WHERE admin_id=?", adminID)
	if err != nil || row == nil {
		return 0, err
	}
	n, _ := toInt64(row["revision"])
	return n, nil
}

// admSetAdminPassword mirrors set_admin_password (bumps the recovery
// revision so other sessions of that admin end).
func (a *App) admSetAdminPassword(ctx context.Context, adminID any, password string, mustChange bool) error {
	if e := admPasswordPolicyError(password); e != "" {
		return admError(e)
	}
	row, err := a.admGetAdmin(ctx, adminID)
	if err != nil {
		return err
	}
	if row == nil {
		return admError("管理员不存在")
	}
	h, err := HashPassword(password)
	if err != nil {
		return err
	}
	if _, err := a.Store.DB.ExecContext(ctx, admRecoverySchema); err != nil {
		return err
	}
	must := 0
	if mustChange {
		must = 1
	}
	now := a.nowUnix()
	err = a.Store.withTx(ctx, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, "INSERT INTO admin_recovery_accounts(admin_id,revision) VALUES(?,1)"+
			" ON CONFLICT(admin_id) DO UPDATE SET revision=revision+1", adminID); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, "UPDATE admin_recovery_tokens SET used_at=? WHERE admin_id=? AND used_at IS NULL", now, adminID); err != nil {
			return err
		}
		_, err := c.ExecContext(ctx, "UPDATE admins SET password_hash=?, must_change=?, failed_attempts=0,"+
			" locked_until=NULL, updated_at=? WHERE id=?", h, must, now, adminID)
		return err
	})
	if err != nil {
		return err
	}
	first, err := a.admListAdmins(ctx)
	if err != nil {
		return err
	}
	if len(first) > 0 && pyEq(first[0]["id"], adminID) {
		return a.admSetPassword(password)
	}
	return nil
}

// admRenameAdmin mirrors rename_admin.
func (a *App) admRenameAdmin(ctx context.Context, adminID int64, newName string) error {
	if e := admUsernameError(newName); e != "" {
		return admError(e)
	}
	row, err := a.admGetAdmin(ctx, adminID)
	if err != nil {
		return err
	}
	if row == nil {
		return admError("管理员不存在")
	}
	other, err := a.admGetByUsername(ctx, newName)
	if err != nil {
		return err
	}
	if other != nil && !pyEq(other["id"], adminID) {
		return kindErr("AdminError", "用户名 {u} 已被占用", "u", newName)
	}
	_, err = a.Store.DB.ExecContext(ctx, "UPDATE admins SET username=?, updated_at=? WHERE id=?", newName, a.nowUnix(), adminID)
	return err
}

func (a *App) admActiveCount(ctx context.Context, exclude int64) (int64, error) {
	row, err := a.Store.Row(ctx, "SELECT COUNT(*) AS n FROM admins WHERE status='active' AND id<>?", exclude)
	if err != nil {
		return 0, err
	}
	n, _ := toInt64(row["n"])
	return n, nil
}

// admSetAdminStatus mirrors set_admin_status (actor nil = no actor).
func (a *App) admSetAdminStatus(ctx context.Context, adminID int64, status string, actor any) error {
	row, err := a.admGetAdmin(ctx, adminID)
	if err != nil {
		return err
	}
	if row == nil {
		return admError("管理员不存在")
	}
	if status != "active" && status != "disabled" {
		return admError("状态不对")
	}
	if status == "disabled" {
		if actor != nil && pyEq(actor, adminID) {
			return admError("不能停用自己")
		}
		if pyStr(row["status"]) == "active" {
			n, err := a.admActiveCount(ctx, adminID)
			if err != nil {
				return err
			}
			if n == 0 {
				return admError("不能停用最后一个可用管理员")
			}
		}
	}
	_, err = a.Store.DB.ExecContext(ctx, "UPDATE admins SET status=?, updated_at=? WHERE id=?", status, a.nowUnix(), adminID)
	return err
}

// admDeleteAdmin mirrors delete_admin.
func (a *App) admDeleteAdmin(ctx context.Context, adminID int64, actor any) error {
	row, err := a.admGetAdmin(ctx, adminID)
	if err != nil {
		return err
	}
	if row == nil {
		return admError("管理员不存在")
	}
	if actor != nil && pyEq(actor, adminID) {
		return admError("不能删除自己")
	}
	if pyStr(row["status"]) == "active" {
		n, err := a.admActiveCount(ctx, adminID)
		if err != nil {
			return err
		}
		if n == 0 {
			return admError("不能删除最后一个可用管理员")
		}
	}
	_, err = a.Store.DB.ExecContext(ctx, "DELETE FROM admins WHERE id=?", adminID)
	return err
}

// admAuthenticate mirrors authenticate: (row, "") or (nil, reason) with
// reason bad / disabled / locked / expired.
func (a *App) admAuthenticate(ctx context.Context, username, password string) (map[string]any, string, error) {
	row, err := a.admGetByUsername(ctx, username)
	if err != nil {
		return nil, "", err
	}
	if row == nil {
		return nil, "bad", nil
	}
	if pyStr(row["status"]) != "active" {
		return nil, "disabled", nil
	}
	now := a.nowUnix()
	if lu, ok := toInt64(row["locked_until"]); ok && lu != 0 && lu > now {
		return nil, "locked", nil
	}
	if truthy(row["must_change"]) && admExists(a.admMarkerPath()) && a.admInitialExpired() {
		return nil, "expired", nil
	}
	if !checkPassword(password, pyStr(row["password_hash"])) {
		fails, _ := toInt64(row["failed_attempts"])
		fails++
		if fails >= admMaxFailed {
			_, err := a.Store.DB.ExecContext(ctx, "UPDATE admins SET failed_attempts=0, locked_until=?, updated_at=? WHERE id=?",
				now+admLockSeconds, now, row["id"])
			return nil, "locked", err
		}
		_, err := a.Store.DB.ExecContext(ctx, "UPDATE admins SET failed_attempts=?, updated_at=? WHERE id=?", fails, now, row["id"])
		return nil, "bad", err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE admins SET failed_attempts=0, locked_until=NULL, last_login_at=?, updated_at=?"+
		" WHERE id=?", now, now, row["id"]); err != nil {
		return nil, "", err
	}
	row, err = a.admGetAdmin(ctx, row["id"])
	if err != nil {
		return nil, "", err
	}
	if row == nil {
		return nil, "", errors.New("admin vanished")
	}
	return row, "", nil
}

// ---------- small helpers ----------

// admStrip mirrors str.strip() (Python's whitespace set, which also
// includes U+001C..U+001F unlike unicode.IsSpace).
func admStrip(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) })
}
