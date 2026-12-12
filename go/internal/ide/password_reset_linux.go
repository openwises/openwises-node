//go:build linux

package ide

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"openwises/platform/internal/runtimes"
)

var (
	ErrAdminResetAuthorization = errors.New("OpenWises IDE admin reset requires current administrator authorization")
	ErrAdminResetPermission    = errors.New("OpenWises IDE admin reset requires existing root execution context")
	ErrAdminResetPartial       = errors.New("OpenWises IDE private configuration may have changed; password record was not confirmed")
	ErrAdminResetUnknown       = errors.New("OpenWises IDE password save outcome is unknown; do not automatically reset again")
	ErrAdminResetStartPending  = errors.New("OpenWises IDE temporary password was saved; explicit service recovery is required")
)

// AdminPasswordResetter is trusted server assembly, never an HTTP request DTO.
// OwnerUID is the observed nonroot instance owner, not a grant. AdminAuthorize
// must verify the current administrator/session/intent; nil refuses. This
// producer acquires no privilege and requires an already-root execution context.
// A protected password worker/caller and HTTP authorization remain separate.
type AdminPasswordResetter struct {
	Service                              *Service
	DB                                   *sql.DB
	DataDirectory, ConfigDirectory, Bind string
	OwnerUID                             int
	Home                                 func(string) (ManagedHome, error)
	AdminAuthorize                       func(context.Context, int64, string, string) error
	Restart                              func(context.Context, string) error
	lockRoot                             string // fixed production root; private package fixtures may isolate it
}

func (AdminPasswordResetter) String() string     { return "OpenWisesAdminPasswordResetter(redacted)" }
func (s AdminPasswordResetter) GoString() string { return s.String() }
func (AdminPasswordResetter) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesAdminPasswordResetter"}`), nil
}

type AdminPasswordResetResult struct {
	userID                                         int64
	port                                           int
	attempted, changed, stored, restarted, unknown bool
	password                                       string
}

func (r AdminPasswordResetResult) UserID() int64        { return r.userID }
func (r AdminPasswordResetResult) Port() int            { return r.port }
func (r AdminPasswordResetResult) Attempted() bool      { return r.attempted }
func (r AdminPasswordResetResult) ConfigChanged() bool  { return r.changed }
func (r AdminPasswordResetResult) Stored() bool         { return r.stored }
func (r AdminPasswordResetResult) Restarted() bool      { return r.restarted }
func (r AdminPasswordResetResult) OutcomeUnknown() bool { return r.unknown }

// TemporaryPassword is sensitive and is populated only after confirmed save,
// readback and explicit restart for the already-authorized private caller.
func (r AdminPasswordResetResult) TemporaryPassword() string { return r.password }
func (AdminPasswordResetResult) String() string              { return "OpenWisesAdminPasswordResetResult(redacted)" }
func (r AdminPasswordResetResult) GoString() string          { return r.String() }
func (AdminPasswordResetResult) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesAdminPasswordResetResult"}`), nil
}

type adminResetQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}
type adminResetBinding struct {
	user            User
	key, hash       string
	plan            sql.NullInt64
	port, temporary int
	updated         int64
	ciphertext      []byte
}

func (b adminResetBinding) same(v adminResetBinding) bool {
	return b.user == v.user && b.key == v.key && b.plan == v.plan && b.hash == v.hash && b.port == v.port && b.temporary == v.temporary && b.updated == v.updated && bytes.Equal(b.ciphertext, v.ciphertext)
}
func (s *AdminPasswordResetter) current(ctx context.Context, q adminResetQuery, id int64) (adminResetBinding, error) {
	var b adminResetBinding
	var expiry sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT u.id,u.username,u.status,u.expires_at,COALESCE(u.ssh_access,0)!=0,COALESCE(p.ssh_access,0)!=0,k.key_id,u.plan_id,i.port,i.pw_hash,i.secret_enc,i.temp,i.updated_at FROM main.users u LEFT JOIN main.plans p ON p.id=u.plan_id JOIN main.gateway_keys k ON k.user_id=u.id JOIN main.ide_access i ON i.user_id=u.id WHERE u.id=?`, id).Scan(&b.user.ID, &b.user.Username, &b.user.Status, &expiry, &b.user.UserSSH, &b.user.PlanSSH, &b.key, &b.plan, &b.port, &b.hash, &b.ciphertext, &b.temporary, &b.updated)
	if err != nil || b.user.ID != id || strings.TrimSpace(b.key) == "" || !validAccess(Access{Port: b.port}) {
		return adminResetBinding{}, ErrNotProvisioned
	}
	if _, err = SystemUsername(b.user.Username); err != nil {
		return adminResetBinding{}, ErrIdentity
	}
	b.user.ExpiresAt, b.user.GatewayKey = expiry.Int64, true
	if err = s.Service.eligible(b.user); err != nil {
		return adminResetBinding{}, err
	}
	return b, nil
}

// AdminReset ports the existing admin_reset workflow, with an explicit stricter
// enabled/active/SSH/current-key gate. It does not grant admin rights, create an
// account/key, configure providers, queue retries or claim multi-resource atomicity.
func (s *AdminPasswordResetter) AdminReset(ctx context.Context, id int64, username, actor string) (out AdminPasswordResetResult, err error) {
	out.userID = id
	if s == nil || s.Service == nil || s.DB == nil || s.Home == nil || s.Restart == nil || !(&OwnPasswordSetter{Service: s.Service, DB: s.DB}).sameRepository() {
		return out, ErrConfiguration
	}
	if s.AdminAuthorize == nil {
		return out, ErrAdminResetAuthorization
	}
	if os.Geteuid() != 0 {
		return out, ErrAdminResetPermission
	}
	if id <= 0 || s.OwnerUID <= 0 || !provisionJobPath(s.DataDirectory) || !provisionJobPath(s.ConfigDirectory) || strings.TrimSpace(actor) == "" || len(actor) > 180 || !utf8.ValidString(actor) || strings.IndexFunc(actor, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return out, ErrConfiguration
	}
	addr, e := netip.ParseAddr(s.Bind)
	if e != nil || addr.Zone() != "" {
		return out, ErrConfiguration
	}
	_, info, e := jobDataDirectory(s.DataDirectory, s.OwnerUID)
	if e != nil || provisionJobPhysical(ctx, s.DB, s.DataDirectory, s.OwnerUID, info) != nil {
		return out, ErrConfiguration
	}
	root := s.lockRoot
	if root == "" {
		root = provisionJobRoot
	}
	lock, e := extensionJobLock(root, info, id)
	if e != nil {
		return out, e
	}
	defer lock.Close()
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	st := info.Sys().(*syscall.Stat_t)
	provision, e := provisionLock(filepath.Join(root, fmt.Sprintf("provision-%d-%d", st.Dev, st.Ino)), id)
	if e != nil {
		return out, e
	}
	defer provision.Close()
	defer syscall.Flock(int(provision.Fd()), syscall.LOCK_UN)
	unlock := s.Service.lock(id)
	defer unlock()
	before, e := s.current(ctx, s.DB, id)
	if e != nil {
		return out, e
	}
	if before.user.Username != username {
		return out, ErrIdentity
	}
	out.port = before.port
	if e = s.AdminAuthorize(ctx, id, username, actor); e != nil {
		return out, ErrAdminResetAuthorization
	}
	sys, _ := SystemUsername(username)
	home, e := s.Home(sys)
	if e != nil || home.UID <= 0 || ownPasswordPreflight(home) != nil {
		return out, ErrConfiguration
	}
	crypto, e := readProvisionJobCrypto(s.ConfigDirectory, s.OwnerUID)
	if e != nil {
		return out, ErrConfiguration
	}
	password, e := provisionPassword()
	if e != nil {
		return out, ErrConfiguration
	}
	hash, e := bcrypt.GenerateFromPassword([]byte(password), 12)
	if e != nil {
		return out, ErrConfiguration
	}
	encrypted, e := crypto.encrypt(password)
	if e != nil {
		return out, ErrConfiguration
	}
	defer clear(encrypted)
	if e = ctx.Err(); e != nil {
		return out, e
	}
	var config []byte
	expected, config, e := s.save(ctx, before, home, info, password, string(hash), encrypted, actor, &out)
	defer clear(config)
	if e != nil {
		return out, e
	}
	// Actual committed SQL/physical file and private YAML readback precede restart.
	if !s.confirm(ctx, expected, home, info, config, password) {
		out.unknown = true
		return out, ErrAdminResetUnknown
	}
	if e = s.Restart(ctx, sys); e != nil {
		s.DB.ExecContext(ctx, `INSERT INTO main.audit_log(actor,action,target,detail,created_at) VALUES(?,?,?,?,?)`, actor, "ide.password_restart_failed", username, "Temporary password saved; explicit service recovery required", s.now())
		return out, ErrAdminResetStartPending
	}
	out.restarted = true
	if !s.confirm(ctx, expected, home, info, config, password) {
		out.unknown = true
		return out, ErrAdminResetUnknown
	}
	out.password = password
	return out, nil
}

func (s *AdminPasswordResetter) now() int64 {
	if s.Service.Now != nil {
		return s.Service.Now().Unix()
	}
	return timeNowUnix()
}
func (s *AdminPasswordResetter) confirm(ctx context.Context, expected adminResetBinding, home ManagedHome, info os.FileInfo, config []byte, password string) bool {
	if provisionJobPhysical(ctx, s.DB, s.DataDirectory, s.OwnerUID, info) != nil {
		return false
	}
	fresh, e := s.current(ctx, s.DB, expected.user.ID)
	if e != nil || !fresh.same(expected) {
		return false
	}
	sys, _ := SystemUsername(expected.user.Username)
	again, e := s.Home(sys)
	if e != nil || again != home {
		return false
	}
	raw, e := readAdminResetConfig(home, password)
	defer clear(raw)
	return e == nil && bytes.Equal(raw, config)
}

func (s *AdminPasswordResetter) save(ctx context.Context, before adminResetBinding, home ManagedHome, info os.FileInfo, password, hash string, encrypted []byte, actor string, out *AdminPasswordResetResult) (expected adminResetBinding, config []byte, err error) {
	c, e := s.DB.Conn(ctx)
	if e != nil {
		return expected, nil, ErrConfiguration
	}
	defer c.Close()
	if _, e = c.ExecContext(ctx, "BEGIN IMMEDIATE"); e != nil {
		return expected, nil, ErrConfiguration
	}
	settled := false
	defer func() {
		if !settled {
			if _, e := c.ExecContext(context.Background(), "ROLLBACK"); e != nil {
				provisionDiscard(c)
			}
		}
	}()
	fresh, e := s.current(ctx, c, before.user.ID)
	if e != nil {
		return expected, nil, e
	}
	if !fresh.same(before) {
		return expected, nil, ErrIdentity
	}
	_, after, e := jobDataDirectory(s.DataDirectory, s.OwnerUID)
	if e != nil || !os.SameFile(info, after) || provisionJobSidecars(s.DataDirectory, s.OwnerUID) != nil {
		return expected, nil, ErrConfiguration
	}
	sys, _ := SystemUsername(before.user.Username)
	again, e := s.Home(sys)
	if e != nil || again != home || ownPasswordPreflight(home) != nil {
		return expected, nil, ErrIdentity
	}
	if e = ctx.Err(); e != nil {
		return expected, nil, e
	}
	out.attempted = true
	written, e := runtimes.ApplyCodeServerConfig(runtimes.CodeServerConfigRequest{Root: home.Path, OwnerUID: home.UID, OwnerGID: home.GID, Bind: s.Bind, Port: before.port, Password: password})
	out.changed = written.Changed
	if e != nil {
		if written.Changed {
			return expected, nil, ErrAdminResetPartial
		}
		return expected, nil, ErrConfiguration
	}
	config, e = readAdminResetConfig(home, password)
	if e != nil {
		return expected, nil, ErrAdminResetPartial
	}
	defer func() {
		if err != nil {
			clear(config)
		}
	}()
	expected = before
	expected.hash, expected.ciphertext, expected.temporary, expected.updated = hash, encrypted, 1, s.now()
	updated, e := c.ExecContext(ctx, `UPDATE main.ide_access SET pw_hash=?,secret_enc=?,temp=1,updated_at=? WHERE user_id=? AND port=? AND pw_hash=? AND secret_enc IS ? AND temp=? AND updated_at=?`, hash, encrypted, expected.updated, before.user.ID, before.port, before.hash, before.ciphertext, before.temporary, before.updated)
	if e != nil {
		return expected, config, ErrAdminResetPartial
	}
	n, e := updated.RowsAffected()
	if e != nil || n != 1 {
		return expected, config, ErrAdminResetPartial
	}
	if _, e = c.ExecContext(ctx, `INSERT INTO main.audit_log(actor,action,target,detail,created_at) VALUES(?,?,?,?,?)`, actor, "ide.password_reset", before.user.Username, "", expected.updated); e != nil {
		return expected, config, ErrAdminResetPartial
	}
	stored, e := s.current(ctx, c, before.user.ID)
	var kind string
	if e != nil || !stored.same(expected) || c.QueryRowContext(ctx, `SELECT typeof(secret_enc) FROM main.ide_access WHERE user_id=?`, before.user.ID).Scan(&kind) != nil || kind != "blob" {
		return expected, config, ErrAdminResetPartial
	}
	if _, e = c.ExecContext(ctx, "COMMIT"); e != nil {
		out.unknown = true
		return expected, config, ErrAdminResetUnknown
	}
	settled, out.stored = true, true
	return expected, config, nil
}

// Read only the fixed private YAML through owner-checked no-follow directory
// descriptors. The managed YAML is auth: none (portal sign-in, 2026-11-11):
// it must say so and carry no password line; password is not consulted. Returned bytes remain in memory and never enter logs/results.
func readAdminResetConfig(home ManagedHome, password string) ([]byte, error) {
	fd, e := syscall.Open(home.Path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrConfiguration
	}
	f := os.NewFile(uintptr(fd), "private-home")
	defer func() { f.Close() }()
	info, e := f.Stat()
	if e != nil || !ownPasswordPrivate(info, home, true) {
		return nil, ErrConfiguration
	}
	for _, part := range []string{".config", "code-server"} {
		next, e := syscall.Openat(int(f.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return nil, ErrConfiguration
		}
		f.Close()
		f = os.NewFile(uintptr(next), "private-settings-parent")
		info, e = f.Stat()
		if e != nil || !ownPasswordPrivate(info, home, true) {
			return nil, ErrConfiguration
		}
	}
	file, e := syscall.Openat(int(f.Fd()), "config.yaml", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrConfiguration
	}
	config := os.NewFile(uintptr(file), "private-code-server-config")
	defer config.Close()
	before, e := config.Stat()
	if e != nil || !ownPasswordPrivate(before, home, false) {
		return nil, ErrConfiguration
	}
	raw, e := io.ReadAll(io.LimitReader(config, runtimes.MaxSettingsBytes+1))
	after, se := config.Stat()
	if e != nil || len(raw) > runtimes.MaxSettingsBytes || se != nil || !os.SameFile(before, after) || before.ModTime() != after.ModTime() || before.Size() != after.Size() || !bytes.Contains(raw, []byte("\nauth: none\n")) || bytes.Contains(raw, []byte("\npassword:")) {
		clear(raw)
		return nil, ErrConfiguration
	}
	return raw, nil
}
