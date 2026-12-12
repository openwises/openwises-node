//go:build linux

package ide

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/nodeidentity"
)

const PasswordResetJobProtocol = "openwises-ide-password-reset-job-v1"
const passwordResetConfigPrefix = ".openwises-ide-password-reset-job-"

// PasswordResetJobConfiguration is server-owned deployment DATA, not admin
// authorization. There is no credential, command, actor or approval flag.
type PasswordResetJobConfiguration struct {
	Protocol        string `json:"protocol"`
	Enabled         bool   `json:"enabled"`
	ConfigDirectory string `json:"config_directory"`
	Bind            string `json:"bind"`
}

func (PasswordResetJobConfiguration) String() string {
	return "OpenWisesPasswordResetJobConfiguration(redacted)"
}
func (v PasswordResetJobConfiguration) GoString() string { return v.String() }
func (PasswordResetJobConfiguration) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesPasswordResetJobConfiguration"}`), nil
}

// Explicit private manifest serialization is the only encoder of real fields.
func resetJobConfigBytes(c PasswordResetJobConfiguration) ([]byte, error) {
	type wire PasswordResetJobConfiguration
	return json.Marshal(wire(c))
}
func decodePasswordResetJob(raw []byte) (PasswordResetJobConfiguration, error) {
	var c PasswordResetJobConfiguration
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
	if d.Decode(&c) != nil || c.Protocol != PasswordResetJobProtocol || !provisionJobPath(c.ConfigDirectory) {
		return PasswordResetJobConfiguration{}, ErrProvisionJob
	}
	addr, e := netip.ParseAddr(c.Bind)
	if e != nil || addr.Zone() != "" {
		return PasswordResetJobConfiguration{}, ErrProvisionJob
	}
	return c, nil
}
func WritePasswordResetJobConfiguration(dir string, c PasswordResetJobConfiguration) (string, error) {
	if os.Geteuid() <= 0 {
		return "", ErrProvisionJobPermission
	}
	return writePasswordResetJobConfiguration(dir, c, os.Geteuid())
}
func writePasswordResetJobConfiguration(dir string, c PasswordResetJobConfiguration, owner int) (string, error) {
	if _, _, e := jobDataDirectory(dir, owner); e != nil {
		return "", ErrProvisionJob
	}
	c.Protocol = PasswordResetJobProtocol
	raw, e := resetJobConfigBytes(c)
	if e != nil {
		return "", ErrProvisionJob
	}
	if _, e = decodePasswordResetJob(raw); e != nil {
		return "", e
	}
	sum := sha256.Sum256(raw)
	path := filepath.Join(dir, passwordResetConfigPrefix+hex.EncodeToString(sum[:])+".json")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if os.IsExist(e) {
		old, e := readPasswordResetJobConfiguration(path, owner)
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
	if _, e = readPasswordResetJobConfiguration(path, owner); e != nil {
		return "", e
	}
	return path, nil
}
func readPasswordResetJobConfiguration(path string, owner int) (PasswordResetJobConfiguration, error) {
	var c PasswordResetJobConfiguration
	if !provisionJobPath(path) {
		return c, ErrProvisionJob
	}
	if _, _, e := jobDataDirectory(filepath.Dir(path), owner); e != nil {
		return c, ErrProvisionJob
	}
	n := filepath.Base(path)
	if !strings.HasPrefix(n, passwordResetConfigPrefix) || !strings.HasSuffix(n, ".json") {
		return c, ErrProvisionJob
	}
	digest := strings.TrimSuffix(strings.TrimPrefix(n, passwordResetConfigPrefix), ".json")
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
	return decodePasswordResetJob(raw)
}

// AuthContext exposes fixed current-admin verification only, never raw SQL.
// It is created by the worker after checking the real private DB lifecycle.
type PasswordResetJobAuthContext struct {
	db        *sql.DB
	directory string
	owner     int
	now       func() int64
}

func (c PasswordResetJobAuthContext) ConfigDirectory() string { return c.directory }
func (c PasswordResetJobAuthContext) OwnerUID() int           { return c.owner }
func (c PasswordResetJobAuthContext) NowUnix() int64 {
	if c.now == nil {
		return time.Now().Unix()
	}
	return c.now()
}
func (PasswordResetJobAuthContext) String() string {
	return "OpenWisesPasswordResetJobAuthContext(redacted)"
}
func (c PasswordResetJobAuthContext) GoString() string { return c.String() }
func (PasswordResetJobAuthContext) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesPasswordResetJobAuthContext"}`), nil
}
func (c PasswordResetJobAuthContext) RequireCurrentAdmin(ctx context.Context, id int64, name string, revision int64) error {
	if c.db == nil || id <= 0 || name == "" || revision < 0 {
		return ErrAdminResetAuthorization
	}
	var actualID, actualName, status, change any
	if c.db.QueryRowContext(ctx, `SELECT id,username,status,must_change FROM main.admins WHERE id=?`, id).Scan(&actualID, &actualName, &status, &change) != nil {
		return ErrAdminResetAuthorization
	}
	aid, iok := actualID.(int64)
	an, nok := actualName.(string)
	state, sok := status.(string)
	must, mok := change.(int64)
	if !iok || aid != id || !nok || an != name || !sok || state != "active" || !mok || must != 0 {
		return ErrAdminResetAuthorization
	}
	var kind string
	e := c.db.QueryRowContext(ctx, `SELECT type FROM main.sqlite_schema WHERE name='admin_recovery_accounts'`).Scan(&kind)
	if e == sql.ErrNoRows {
		if revision == 0 {
			return nil
		}
		return ErrAdminResetAuthorization
	}
	if e != nil || kind != "table" {
		return ErrAdminResetAuthorization
	}
	var current any
	e = c.db.QueryRowContext(ctx, `SELECT revision FROM main.admin_recovery_accounts WHERE admin_id=?`, id).Scan(&current)
	if e == sql.ErrNoRows {
		if revision == 0 {
			return nil
		}
		return ErrAdminResetAuthorization
	}
	have, ok := current.(int64)
	if e != nil || !ok || have != revision {
		return ErrAdminResetAuthorization
	}
	return nil
}

// The callback MUST verify the genuine existing signed session/CSRF/request.
// The actor is only an audit name. Nil refuses before configuration/key/home I/O.
type PasswordResetJobAuthorizer func(context.Context, PasswordResetJobAuthContext, int64, string, string) error

type PasswordResetJobResult struct {
	result  AdminPasswordResetResult
	cleanup bool
}

func (r PasswordResetJobResult) Result() AdminPasswordResetResult { return r.result }
func (r PasswordResetJobResult) CleanupPending() bool             { return r.cleanup }
func (PasswordResetJobResult) String() string                     { return "OpenWisesPasswordResetJobResult(redacted)" }
func (r PasswordResetJobResult) GoString() string                 { return r.String() }
func (PasswordResetJobResult) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesPasswordResetJobResult"}`), nil
}

type passwordResetJobDependencies struct {
	root   string
	euid   func() int
	owner  func() (int, error)
	now    func() time.Time
	lookup func(string) (ManagedHome, error)
	runner Runner
}

func passwordResetJobDefaults() passwordResetJobDependencies {
	d := defaultProvisionJobDependencies()
	return passwordResetJobDependencies{d.root, d.euid, d.owner, d.now, d.lookup, d.runner}
}
func RunPasswordResetJob(ctx context.Context, path string, id int64, username, actor string, authorize PasswordResetJobAuthorizer) (PasswordResetJobResult, error) {
	return runPasswordResetJob(ctx, path, id, username, actor, authorize, passwordResetJobDefaults())
}
func runPasswordResetJob(ctx context.Context, path string, id int64, username, actor string, authorize PasswordResetJobAuthorizer, d passwordResetJobDependencies) (out PasswordResetJobResult, err error) {
	out.result.userID = id
	if authorize == nil {
		return out, ErrAdminResetAuthorization
	}
	if ctx == nil || ctx.Err() != nil || d.euid == nil || d.euid() != 0 || d.owner == nil || d.lookup == nil || d.runner == nil {
		return out, ErrProvisionJobPermission
	}
	owner, e := d.owner()
	if e != nil || owner <= 0 {
		return out, ErrProvisionJobPermission
	}
	if id <= 0 || len(actor) > 180 || strings.TrimSpace(actor) == "" || !utf8.ValidString(actor) || strings.IndexFunc(actor, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return out, ErrConfiguration
	}
	if _, e = SystemUsername(username); e != nil {
		return out, e
	}
	cfg, e := readPasswordResetJobConfiguration(path, owner)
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
			if err == nil {
				err = ErrAdminResetUnknown
			}
		}
		if err != nil {
			out.result.password = ""
		}
	}()
	if e = passwordResetJobNoTemp(ctx, db); e != nil {
		return out, e
	}
	now := time.Now
	if d.now != nil {
		now = d.now
	}
	service := &Service{Repo: SQLRepository{DB: db}, Enabled: true, Now: now}
	authctx := PasswordResetJobAuthContext{db, cfg.ConfigDirectory, owner, func() int64 { return now().Unix() }}
	resetter := &AdminPasswordResetter{Service: service, DB: db, DataDirectory: filepath.Dir(path), ConfigDirectory: cfg.ConfigDirectory, OwnerUID: owner, Bind: cfg.Bind, Home: d.lookup, Restart: NewSystemd(d.runner).RestartAfterPasswordChange, lockRoot: d.root}
	resetter.AdminAuthorize = func(c context.Context, uid int64, name, who string) error {
		// A current named admin is necessary but explicitly insufficient. The real
		// signed session + intent verifier below must also succeed under the lock.
		var adminID int64
		var status string
		var mustChange int64
		if db.QueryRowContext(c, `SELECT id,status,must_change FROM main.admins WHERE username=?`, who).Scan(&adminID, &status, &mustChange) != nil || status != "active" || mustChange != 0 {
			return ErrAdminResetAuthorization
		}
		if e = passwordResetJobNoTemp(c, db); e != nil {
			return e
		}
		return authorize(c, authctx, uid, name, who)
	}
	out.result, err = resetter.AdminReset(ctx, id, username, actor)
	if err == nil && (provisionJobPhysical(ctx, db, filepath.Dir(path), owner, info) != nil || passwordResetJobNoTemp(ctx, db) != nil) {
		out.result.unknown = true
		return out, ErrAdminResetUnknown
	}
	return out, err
}
func passwordResetJobNoTemp(ctx context.Context, db *sql.DB) error {
	if codexJobNoTemp(ctx, db) != nil {
		return ErrConfiguration
	}
	var n int
	if db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_temp_schema WHERE name IN ('admins','admin_recovery_accounts')`).Scan(&n) != nil || n != 0 {
		return ErrConfiguration
	}
	return nil
}
