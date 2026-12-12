//go:build linux

package ide

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/runtimes"
)

const OwnPasswordJobProtocol = "openwises-ide-own-password-job-v1"
const ownPasswordConfigPrefix = ".openwises-ide-own-password-job-"

// OwnPasswordJobConfiguration is server-owned deployment DATA, not admin
// authorization. There is no credential, command, actor or approval flag.
type OwnPasswordJobConfiguration struct {
	Protocol        string `json:"protocol"`
	Enabled         bool   `json:"enabled"`
	ConfigDirectory string `json:"config_directory"`
	Bind            string `json:"bind"`
}

func (OwnPasswordJobConfiguration) String() string {
	return "OpenWisesOwnPasswordJobConfiguration(redacted)"
}
func (v OwnPasswordJobConfiguration) GoString() string { return v.String() }
func (OwnPasswordJobConfiguration) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesOwnPasswordJobConfiguration"}`), nil
}

// Explicit private manifest serialization is the only encoder of real fields.
func ownJobConfigBytes(c OwnPasswordJobConfiguration) ([]byte, error) {
	type wire OwnPasswordJobConfiguration
	return json.Marshal(wire(c))
}
func decodeOwnPasswordJob(raw []byte) (OwnPasswordJobConfiguration, error) {
	var c OwnPasswordJobConfiguration
	v, e := identity.ParseStrictJSON(raw)
	m, ok := v.(map[string]any)
	if e != nil || !ok || len(m) != 4 || len(raw) > 8192 {
		return c, ErrProvisionJob
	}
	for _, v := range m {
		if v == nil {
			return c, ErrProvisionJob
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || c.Protocol != OwnPasswordJobProtocol || !provisionJobPath(c.ConfigDirectory) {
		return OwnPasswordJobConfiguration{}, ErrProvisionJob
	}
	addr, e := netip.ParseAddr(c.Bind)
	if e != nil || addr.Zone() != "" {
		return OwnPasswordJobConfiguration{}, ErrProvisionJob
	}
	return c, nil
}
func WriteOwnPasswordJobConfiguration(dir string, c OwnPasswordJobConfiguration) (string, error) {
	if os.Geteuid() <= 0 {
		return "", ErrProvisionJobPermission
	}
	return writeOwnPasswordJobConfiguration(dir, c, os.Geteuid())
}
func writeOwnPasswordJobConfiguration(dir string, c OwnPasswordJobConfiguration, owner int) (string, error) {
	if _, _, e := jobDataDirectory(dir, owner); e != nil {
		return "", ErrProvisionJob
	}
	c.Protocol = OwnPasswordJobProtocol
	raw, e := ownJobConfigBytes(c)
	if e != nil {
		return "", ErrProvisionJob
	}
	if _, e = decodeOwnPasswordJob(raw); e != nil {
		return "", e
	}
	sum := sha256.Sum256(raw)
	path := filepath.Join(dir, ownPasswordConfigPrefix+hex.EncodeToString(sum[:])+".json")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if os.IsExist(e) {
		old, e := readOwnPasswordJobConfiguration(path, owner)
		if e != nil || old != c {
			return "", ErrProvisionJob
		}
		return path, nil
	}
	if e != nil {
		return "", ErrProvisionJob
	}
	n, we := f.Write(raw)
	se, ce := f.Sync(), f.Close()
	if n != len(raw) || we != nil || se != nil || ce != nil {
		return "", ErrProvisionJob
	}
	if _, e = readOwnPasswordJobConfiguration(path, owner); e != nil {
		return "", e
	}
	return path, nil
}
func readOwnPasswordJobConfiguration(path string, owner int) (OwnPasswordJobConfiguration, error) {
	var c OwnPasswordJobConfiguration
	if !provisionJobPath(path) {
		return c, ErrProvisionJob
	}
	if _, _, e := jobDataDirectory(filepath.Dir(path), owner); e != nil {
		return c, ErrProvisionJob
	}
	n := filepath.Base(path)
	if !strings.HasPrefix(n, ownPasswordConfigPrefix) || !strings.HasSuffix(n, ".json") {
		return c, ErrProvisionJob
	}
	digest := strings.TrimSuffix(strings.TrimPrefix(n, ownPasswordConfigPrefix), ".json")
	if !extensionDigest(digest) {
		return c, ErrProvisionJob
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return c, ErrProvisionJob
	}
	defer f.Close()
	before, e := f.Stat()
	if e != nil || !jobPrivate(before, owner, false) || before.Size() > 8192 {
		return c, ErrProvisionJob
	}
	raw, e := io.ReadAll(io.LimitReader(f, 8193))
	sum := sha256.Sum256(raw)
	after, se := os.Lstat(path)
	if e != nil || se != nil || len(raw) > 8192 || hex.EncodeToString(sum[:]) != digest || !os.SameFile(before, after) || before.ModTime() != after.ModTime() || before.Size() != after.Size() {
		return c, ErrProvisionJob
	}
	return decodeOwnPasswordJob(raw)
}

// AuthContext exposes only the fixed current portal-user/password verification.
// The password revision is the existing session's last12 hash suffix, not a new
// token or an integer admin revision. No raw SQL or credentials are returned.
var ErrOwnPasswordConfirmation = errors.New("两次输入的 IDE 密码不一致")

type OwnPasswordJobAuthContext struct {
	db        *sql.DB
	directory string
	owner     int
	now       func() int64
}

func (c OwnPasswordJobAuthContext) ConfigDirectory() string { return c.directory }
func (c OwnPasswordJobAuthContext) OwnerUID() int           { return c.owner }
func (c OwnPasswordJobAuthContext) NowUnix() int64 {
	if c.now == nil {
		return time.Now().Unix()
	}
	return c.now()
}
func (OwnPasswordJobAuthContext) String() string     { return "OpenWisesOwnPasswordAuthContext(redacted)" }
func (c OwnPasswordJobAuthContext) GoString() string { return c.String() }
func (OwnPasswordJobAuthContext) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesOwnPasswordAuthContext"}`), nil
}
func ownPasswordRevision(s string) string {
	r := []rune(s)
	if len(r) > 12 {
		r = r[len(r)-12:]
	}
	return string(r)
}
func (c OwnPasswordJobAuthContext) RequireCurrentUser(ctx context.Context, id int64, name, revision, accountPassword string) error {
	if c.db == nil || id <= 0 || name == "" || !utf8.ValidString(accountPassword) || len(accountPassword) > 4096 {
		return ErrPasswordReauthentication
	}
	var rawID, rawName, rawStatus, rawHash any
	if c.db.QueryRowContext(ctx, `SELECT id,username,status,password_hash FROM main.users WHERE id=?`, id).Scan(&rawID, &rawName, &rawStatus, &rawHash) != nil {
		return ErrPasswordReauthentication
	}
	uid, iok := rawID.(int64)
	un, nok := rawName.(string)
	state, sok := rawStatus.(string)
	hash, hok := rawHash.(string)
	if !iok || uid != id || !nok || un != name || !sok || state != "active" || !hok || hash == "" || !utf8.ValidString(hash) || subtle.ConstantTimeCompare([]byte(ownPasswordRevision(hash)), []byte(revision)) != 1 {
		return ErrPasswordReauthentication
	}
	// Canonical checkPassword uses bcrypt4.2's72-BYTE truncation for existing
	// portal passwords, including a cut within a multibyte UTF8 code point.
	b := []byte(accountPassword)
	if len(b) > 72 {
		b = b[:72]
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), b) != nil {
		return ErrPasswordReauthentication
	}
	return nil
}

type OwnPasswordJobAuthorizer func(context.Context, OwnPasswordJobAuthContext, int64, string) error

type OwnPasswordJobResult struct {
	userID                                         int64
	port                                           int
	attempted, stored, restarted, unknown, cleanup bool
	failure                                        string
}

func (r OwnPasswordJobResult) UserID() int64        { return r.userID }
func (r OwnPasswordJobResult) Port() int            { return r.port }
func (r OwnPasswordJobResult) Attempted() bool      { return r.attempted }
func (r OwnPasswordJobResult) Stored() bool         { return r.stored }
func (r OwnPasswordJobResult) Restarted() bool      { return r.restarted }
func (r OwnPasswordJobResult) OutcomeUnknown() bool { return r.unknown }
func (r OwnPasswordJobResult) CleanupPending() bool { return r.cleanup }
func (r OwnPasswordJobResult) FailureCode() string  { return r.failure }
func (OwnPasswordJobResult) String() string         { return "OpenWisesOwnPasswordJobResult(redacted)" }
func (r OwnPasswordJobResult) GoString() string     { return r.String() }
func (OwnPasswordJobResult) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesOwnPasswordJobResult"}`), nil
}
func ownPasswordJobFailure(e error) string {
	if e == nil {
		return ""
	}
	for _, x := range []struct {
		err  error
		code string
	}{{ErrPasswordReauthentication, "reauthentication"}, {ErrOwnPasswordConfirmation, "confirmation"}, {ErrPasswordLength, "length"}, {ErrPasswordComposition, "composition"}, {ErrPasswordInput, "input"}, {ErrPasswordPersistence, "partial"}, {ErrPasswordRestartPending, "restart_pending"}, {ErrPasswordOutcomeUnknown, "unknown"}} {
		if errors.Is(e, x.err) {
			return x.code
		}
	}
	return "unavailable"
}
func ownPasswordJobStaticError(e error) error {
	if e == nil {
		return nil
	}
	for _, x := range []error{ErrPasswordReauthentication, ErrOwnPasswordConfirmation, ErrPasswordLength, ErrPasswordComposition, ErrPasswordInput, ErrPasswordPersistence, ErrPasswordRestartPending, ErrPasswordOutcomeUnknown, ErrDisabled} {
		if errors.Is(e, x) {
			return x
		}
	}
	return ErrConfiguration
}
func RunOwnPasswordJob(ctx context.Context, path string, id int64, name, password string, authorize OwnPasswordJobAuthorizer) (OwnPasswordJobResult, error) {
	return runOwnPasswordJob(ctx, path, id, name, password, authorize, passwordResetJobDefaults())
}

// Uses the accepted root/SUDO_UID/DB ownership and real private Home/Systemd
// dependencies. New package-private fixtures record OS effects, never auth flags.
func runOwnPasswordJob(ctx context.Context, path string, id int64, name, password string, authorize OwnPasswordJobAuthorizer, d passwordResetJobDependencies) (out OwnPasswordJobResult, err error) {
	out.userID = id
	defer func() {
		err = ownPasswordJobStaticError(err)
		out.failure = ownPasswordJobFailure(err)
		if errors.Is(err, ErrPasswordOutcomeUnknown) {
			out.unknown = true
		}
	}()
	if authorize == nil {
		return out, ErrPasswordReauthentication
	}
	if ctx == nil || ctx.Err() != nil || d.euid == nil || d.euid() != 0 || d.owner == nil || d.lookup == nil || d.runner == nil {
		return out, ErrConfiguration
	}
	owner, e := d.owner()
	if e != nil || owner <= 0 {
		return out, ErrConfiguration
	}
	if id <= 0 {
		return out, ErrIdentity
	}
	if _, e = SystemUsername(name); e != nil {
		return out, e
	}
	cfg, e := readOwnPasswordJobConfiguration(path, owner)
	if e != nil {
		return out, e
	}
	if !cfg.Enabled {
		return out, ErrDisabled
	}
	db, info, e := openProvisionJobDB(ctx, filepath.Dir(path), owner)
	if e != nil {
		return out, e
	}
	defer func() {
		if db.Close() != nil {
			out.cleanup = true
			out.unknown = true
			err = ErrPasswordOutcomeUnknown
		}
	}()
	if passwordResetJobNoTemp(ctx, db) != nil {
		return out, ErrConfiguration
	}
	root := d.root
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
	plock, e := provisionLock(filepath.Join(root, fmt.Sprintf("provision-%d-%d", st.Dev, st.Ino)), id)
	if e != nil {
		return out, e
	}
	defer plock.Close()
	defer syscall.Flock(int(plock.Fd()), syscall.LOCK_UN)
	now := time.Now
	if d.now != nil {
		now = d.now
	}
	service := &Service{Repo: SQLRepository{DB: db}, Enabled: true, Now: now}
	view := &AdminPasswordResetter{Service: service, DB: db}
	before, e := view.current(ctx, db, id)
	if e != nil || before.user.Username != name {
		return out, ErrIdentity
	}
	out.port = before.port
	authctx := OwnPasswordJobAuthContext{db, cfg.ConfigDirectory, owner, func() int64 { return now().Unix() }}
	var home ManagedHome
	var authErr, readbackErr error
	var setter *OwnPasswordSetter
	confirm := func(c context.Context) bool {
		fresh, e := view.current(c, db, id)
		if e != nil || fresh.user != before.user || fresh.key != before.key || fresh.plan != before.plan || fresh.port != before.port || fresh.hash == before.hash || fresh.temporary != 0 || len(fresh.ciphertext) != 0 || bcrypt.CompareHashAndPassword([]byte(fresh.hash), []byte(password)) != nil {
			return false
		}
		var kind string
		if db.QueryRowContext(c, `SELECT typeof(secret_enc) FROM main.ide_access WHERE user_id=?`, id).Scan(&kind) != nil || kind != "null" {
			return false
		}
		if provisionJobPhysical(c, db, filepath.Dir(path), owner, info) != nil || passwordResetJobNoTemp(c, db) != nil {
			return false
		}
		sys, _ := SystemUsername(name)
		again, e := d.lookup(sys)
		if e != nil || again != home {
			return false
		}
		return ownPasswordYAMLMatches(home, cfg.Bind, before.port, password)
	}
	setter = &OwnPasswordSetter{Service: service, DB: db, Bind: cfg.Bind, Authorize: func(c context.Context, uid int64, current string) error {
		if uid != id || current != name {
			return ErrPasswordReauthentication
		}
		authErr = authorize(c, authctx, uid, current)
		if authErr != nil {
			return authErr
		}
		out.attempted = true
		return nil
	}, Home: func(sys string) (ManagedHome, error) {
		h, e := d.lookup(sys)
		if e != nil || h.UID <= 0 || ownPasswordPreflight(h) != nil {
			return ManagedHome{}, ErrConfiguration
		}
		home = h
		return h, nil
	}, Restart: func(c context.Context, sys string) error {
		if !confirm(c) {
			readbackErr = ErrPasswordOutcomeUnknown
			return readbackErr
		}
		out.stored = true
		if e := authorize(c, authctx, id, name); e != nil {
			readbackErr = ErrPasswordOutcomeUnknown
			return readbackErr
		}
		e := NewSystemd(d.runner).RestartAfterPasswordChange(c, sys)
		if e == nil {
			out.restarted = true
		}
		return e
	}}
	e = setter.SetOwnPassword(ctx, id, password)
	if authErr != nil {
		return out, authErr
	}
	if readbackErr != nil {
		return out, readbackErr
	}
	if e != nil {
		return out, e
	}
	if !out.stored || !out.restarted || !confirm(ctx) {
		out.unknown = true
		return out, ErrPasswordOutcomeUnknown
	}
	return out, nil
}

// OwnPasswordSetter accepts quotes, backslashes and Unicode. The accepted
// reader checks a literal quoted line; adapt only JSON's quote/backslash escape
// for this already-validated no-control password, retaining raw Unicode.
func ownPasswordYAMLMatches(home ManagedHome, bind string, port int, password string) bool {
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(password)
	raw, e := readAdminResetConfig(home, escaped)
	defer clear(raw)
	if e != nil {
		return false
	}
	expected := runtimes.CodeServerConfigText(bind, port) + "\n"
	return bytes.Equal(raw, []byte(expected))
}
