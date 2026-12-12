//go:build linux

package ide

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"openwises/platform/internal/runtimes"
)

var (
	ErrPasswordReauthentication = errors.New("请先重新验证当前账号身份")
	ErrPasswordLength           = errors.New("新密码至少 8 位")
	ErrPasswordComposition      = errors.New("新密码需同时包含字母和数字")
	ErrPasswordInput            = errors.New("密码不能超过 72 字节，且不能包含换行或控制字符")
	ErrPasswordPersistence      = errors.New("IDE 配置已更新，但密码记录未保存；请联系管理员恢复服务，无需提供你的密码。")
	ErrPasswordOutcomeUnknown   = errors.New("IDE 密码保存结果尚不明确，请联系管理员检查；无需提供你的密码。")
	ErrPasswordRestartPending   = errors.New("IDE 密码已保存，但工作台启动失败，请联系管理员恢复服务；无需提供你的密码。")
)

// OwnPasswordSetter is trusted instance assembly, not HTTP authorization. All
// callbacks are mandatory server dependencies. Authorize must perform current-
// account reauthentication; it receives only the authoritative ID and username.
// Home must resolve that existing OS account, and Restart is an explicit action.
// No background retry, password generation or service operation is supplied.
type OwnPasswordSetter struct {
	Service   *Service
	DB        *sql.DB
	Bind      string
	Home      func(string) (ManagedHome, error)
	Authorize func(context.Context, int64, string) error
	Restart   func(context.Context, string) error
}

func (OwnPasswordSetter) String() string     { return "OwnPasswordSetter(server_dependencies)" }
func (s OwnPasswordSetter) GoString() string { return s.String() }

// Python15.1 str.isdigit includes these non-Nd digits in addition to decimal
// digits (e.g. superscript2). This source-derived list does not treat fractions
// or arbitrary numeric characters as digits.
func ownPasswordDigit(r rune) bool {
	if unicode.IsDigit(r) {
		return true
	}
	for _, p := range [][2]rune{{178, 179}, {185, 185}, {4969, 4977}, {6618, 6618}, {8304, 8304}, {8308, 8313}, {8320, 8329}, {9312, 9320}, {9332, 9340}, {9352, 9360}, {9450, 9450}, {9461, 9469}, {9471, 9471}, {10102, 10110}, {10112, 10120}, {10122, 10130}, {68160, 68163}, {69216, 69224}, {69714, 69722}, {127232, 127242}} {
		if r >= p[0] && r <= p[1] {
			return true
		}
	}
	return false
}
func validateOwnPassword(p string) error {
	if !utf8.ValidString(p) {
		return ErrPasswordInput
	}
	if utf8.RuneCountInString(p) < 8 {
		return ErrPasswordLength
	}
	letter, digit := false, false
	for _, r := range p {
		letter = letter || unicode.IsLetter(r)
		digit = digit || ownPasswordDigit(r)
	}
	if !letter || !digit {
		return ErrPasswordComposition
	}
	if len(p) > 72 {
		return ErrPasswordInput
	}
	for _, r := range p {
		if r < 32 || r == 127 {
			return ErrPasswordInput
		}
	}
	return nil
}

// ownPasswordPrivate: owned by the account; files owner-only, directories
// without group/other write (~/.config is 0755 on real workspaces, created
// by the login skeleton/code-server; the 0700 home keeps others out, as in
// openOwnedDir).
func ownPasswordPrivate(info os.FileInfo, home ManagedHome, dir bool) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != home.UID || int(st.Gid) != home.GID || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if dir {
		return info.IsDir() && info.Mode().Perm()&0022 == 0
	}
	return info.Mode().Perm()&0077 == 0 && info.Mode().IsRegular() && st.Nlink == 1 && info.Size() <= runtimes.MaxSettingsBytes
}

// Preliminary read-only metadata gate; the fixed runtime writer repeats its
// actual no-follow/private/owner checks while replacing the managed YAML.
func ownPasswordPreflight(home ManagedHome) error {
	if home.UID < 0 || home.GID < 0 || !strings.HasPrefix(home.Path, "/") {
		return ErrConfiguration
	}
	info, e := os.Lstat(home.Path)
	if e != nil || !ownPasswordPrivate(info, home, true) {
		return ErrConfiguration
	}
	root, e := os.OpenRoot(home.Path)
	if e != nil {
		return ErrConfiguration
	}
	defer root.Close()
	info, e = root.Stat(".")
	if e != nil || !ownPasswordPrivate(info, home, true) {
		return ErrConfiguration
	}
	parent := root
	var opened []*os.Root
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			opened[i].Close()
		}
	}()
	parts := strings.Split(runtimes.CodeServerConfigPath, "/")
	for _, part := range parts[:len(parts)-1] {
		info, e = parent.Lstat(part)
		if errors.Is(e, os.ErrNotExist) {
			return nil
		}
		if e != nil || !ownPasswordPrivate(info, home, true) {
			return ErrConfiguration
		}
		next, e := parent.OpenRoot(part)
		if e != nil {
			return ErrConfiguration
		}
		opened = append(opened, next)
		parent = next
		info, e = parent.Stat(".")
		if e != nil || !ownPasswordPrivate(info, home, true) {
			return ErrConfiguration
		}
	}
	info, e = parent.Lstat(parts[len(parts)-1])
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil || !ownPasswordPrivate(info, home, false) {
		return ErrConfiguration
	}
	return nil
}
func (s *OwnPasswordSetter) sameRepository() bool {
	switch r := s.Service.Repo.(type) {
	case SQLRepository:
		return r.DB == s.DB
	case *SQLRepository:
		return r != nil && r.DB == s.DB
	}
	return false
}

// SetOwnPassword implements only the self-set workflow. The file and SQL are
// separate resources: after a file change a later DB failure is explicitly
// reported, never represented as an untouched configuration. COMMIT failure is
// unknown and cannot trigger a restart. A successful save is never retried.
func (s *OwnPasswordSetter) SetOwnPassword(ctx context.Context, id int64, password string) error {
	if s == nil || s.Service == nil || s.DB == nil || s.Home == nil || s.Authorize == nil || s.Restart == nil || !s.sameRepository() {
		return ErrConfiguration
	}
	addr, e := netip.ParseAddr(s.Bind)
	if e != nil || addr.Zone() != "" {
		return ErrConfiguration
	}
	unlock := s.Service.lock(id)
	defer unlock()
	u, e := s.Service.user(ctx, id)
	if e != nil {
		return e
	}
	if e = s.Service.eligible(u); e != nil {
		return e
	}
	a, e := s.Service.Repo.IDE(ctx, id)
	if e != nil {
		return e
	}
	if !validAccess(a) {
		return ErrNotProvisioned
	}
	if e = s.Authorize(ctx, u.ID, u.Username); e != nil {
		return ErrPasswordReauthentication
	}
	if e = validateOwnPassword(password); e != nil {
		return e
	}
	sys, e := SystemUsername(u.Username)
	if e != nil {
		return e
	}
	home, e := s.Home(sys)
	if e != nil {
		return ErrConfiguration
	}
	if e = ownPasswordPreflight(home); e != nil {
		return e
	}
	hashed, e := bcrypt.GenerateFromPassword([]byte(password), 12)
	if e != nil {
		return ErrPasswordInput
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = s.saveOwnPassword(ctx, u, a, home, password, string(hashed)); e != nil {
		return e
	}
	if e = s.Restart(ctx, sys); e != nil {
		// The saved password remains authoritative even if this diagnostic insert
		// cannot be persisted. Never return the callback's possibly sensitive error.
		s.DB.ExecContext(ctx, `INSERT INTO main.audit_log(actor,action,target,detail,created_at) VALUES(?,?,?,?,?)`, fmt.Sprintf("user:%d", id), "ide.password_restart_failed", u.Username, "Password saved; service start needs retry", s.now())
		return ErrPasswordRestartPending
	}
	return nil
}
func (s *OwnPasswordSetter) now() int64 {
	if s.Service.Now != nil {
		return s.Service.Now().Unix()
	}
	return time.Now().Unix()
}
func (s *OwnPasswordSetter) saveOwnPassword(ctx context.Context, u User, a Access, home ManagedHome, password, hashed string) error {
	c, e := s.DB.Conn(ctx)
	if e != nil {
		return ErrConfiguration
	}
	defer c.Close()
	if _, e = c.ExecContext(ctx, "BEGIN IMMEDIATE"); e != nil {
		return ErrConfiguration
	}
	settled := false
	defer func() {
		if !settled {
			if _, e := c.ExecContext(context.Background(), "ROLLBACK"); e != nil {
				c.Raw(func(any) error { return driver.ErrBadConn })
			}
		}
	}()
	// Fresh account/plan/key and existing IDE binding are read on the writer.
	var current User
	var expiry sql.NullInt64
	var key string
	e = c.QueryRowContext(ctx, `SELECT u.id,u.username,u.status,u.expires_at,COALESCE(u.ssh_access,0)!=0,COALESCE(p.ssh_access,0)!=0,COALESCE((SELECT k.key_id FROM main.gateway_keys k WHERE k.user_id=u.id AND k.key_id IS NOT NULL LIMIT 1),'') FROM main.users u LEFT JOIN main.plans p ON p.id=u.plan_id WHERE u.id=?`, u.ID).Scan(&current.ID, &current.Username, &current.Status, &expiry, &current.UserSSH, &current.PlanSSH, &key)
	if e != nil {
		return ErrConfiguration
	}
	current.ExpiresAt = expiry.Int64
	current.GatewayKey = strings.TrimSpace(key) != ""
	if current.ID != u.ID || current.Username != u.Username {
		return ErrIdentity
	}
	if e = s.Service.eligible(current); e != nil {
		return e
	}
	var port int
	if e = c.QueryRowContext(ctx, `SELECT port FROM main.ide_access WHERE user_id=?`, u.ID).Scan(&port); e != nil {
		return ErrNotProvisioned
	}
	if port != a.Port {
		return ErrIdentity
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	result, e := runtimes.ApplyCodeServerConfig(runtimes.CodeServerConfigRequest{Root: home.Path, OwnerUID: home.UID, OwnerGID: home.GID, Bind: s.Bind, Port: port, Password: password})
	if e != nil {
		if result.Changed {
			return ErrPasswordPersistence
		}
		return ErrConfiguration
	}
	now := s.now()
	updated, e := c.ExecContext(ctx, `UPDATE main.ide_access SET pw_hash=?,secret_enc=NULL,temp=0,updated_at=? WHERE user_id=? AND port=?`, hashed, now, u.ID, port)
	if e != nil {
		return ErrPasswordPersistence
	}
	n, e := updated.RowsAffected()
	if e != nil || n != 1 {
		return ErrPasswordPersistence
	}
	if _, e = c.ExecContext(ctx, `INSERT INTO main.audit_log(actor,action,target,detail,created_at) VALUES(?,?,?,?,?)`, fmt.Sprintf("user:%d", u.ID), "ide.password_self_set", u.Username, "Portal account reauthenticated", now); e != nil {
		return ErrPasswordPersistence
	}
	if _, e = c.ExecContext(ctx, "COMMIT"); e != nil {
		return ErrPasswordOutcomeUnknown
	}
	settled = true
	return nil
}
