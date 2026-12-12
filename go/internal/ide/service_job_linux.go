//go:build linux

package ide

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/gatewaybaseurl"
	"openwises/platform/internal/nodeidentity"
)

const ServiceJobProtocol = "openwises-ide-service-job-v1"
const serviceJobConfigPrefix = ".openwises-ide-service-job-"

// ServiceJobConfiguration is server-owned deployment DATA, not admin
// authorization. There is no credential, command, actor or approval flag.
type ServiceJobConfiguration struct {
	Protocol         string `json:"protocol"`
	Enabled          bool   `json:"enabled"`
	ConfigDirectory  string `json:"config_directory"`
	IDEEnabled       bool   `json:"ide_enabled"`
	GatewayPublicURL string `json:"gateway_public_url"`
	// WorkspaceGatewayURL is optional (absent from older manifests, which
	// keep their bytes and digest): the in-machine proxy address written
	// into workspace profiles.
	WorkspaceGatewayURL string `json:"workspace_gateway_url,omitempty"`
	// Optional Codex authority bridge (all five or none): the pinned native
	// gateway CLI used for the strict usage read, the pinned scoped launcher
	// and the portal origin. Without them Codex start setup is skipped.
	CodexGatewayPath    string `json:"codex_gateway_path,omitempty"`
	CodexGatewaySHA256  string `json:"codex_gateway_sha256,omitempty"`
	CodexLauncherPath   string `json:"codex_launcher_path,omitempty"`
	CodexLauncherSHA256 string `json:"codex_launcher_sha256,omitempty"`
	PortalOrigin        string `json:"portal_origin,omitempty"`
}

func (ServiceJobConfiguration) String() string {
	return "OpenWisesServiceJobConfiguration(redacted)"
}
func (v ServiceJobConfiguration) GoString() string { return v.String() }
func (ServiceJobConfiguration) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesServiceJobConfiguration"}`), nil
}

// Explicit private manifest serialization is the only encoder of real fields.
func serviceJobConfigBytes(c ServiceJobConfiguration) ([]byte, error) {
	type wire ServiceJobConfiguration
	return json.Marshal(wire(c))
}
func decodeServiceJob(raw []byte) (ServiceJobConfiguration, error) {
	var c ServiceJobConfiguration
	v, e := identity.ParseStrictJSON(raw)
	m, ok := v.(map[string]any)
	if e != nil || !ok || len(m) < 5 || len(m) > 11 || len(raw) > 8192 {
		return c, ErrProvisionJob
	}
	for _, v := range m {
		if v == nil {
			return c, ErrProvisionJob
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || c.Protocol != ServiceJobProtocol || !provisionJobPath(c.ConfigDirectory) {
		return ServiceJobConfiguration{}, ErrProvisionJob
	}
	// Optional sections: workspace_gateway_url (1 key) and the Codex bridge
	// (5 keys, all or none). Nothing else may change the v1 shape.
	_, ws := m["workspace_gateway_url"]
	codexKeys := 0
	for _, k := range []string{"codex_gateway_path", "codex_gateway_sha256", "codex_launcher_path", "codex_launcher_sha256", "portal_origin"} {
		if _, ok := m[k]; ok {
			codexKeys++
		}
	}
	want := 5 + codexKeys
	if ws {
		want++
	}
	if (codexKeys != 0 && codexKeys != 5) || len(m) != want {
		return ServiceJobConfiguration{}, ErrProvisionJob
	}
	if ws {
		if _, e := gatewaybaseurl.NormalizeWorkspace(c.WorkspaceGatewayURL); e != nil {
			return c, ErrConfiguration
		}
	}
	if c.GatewayPublicURL != "" {
		u, e := url.Parse(c.GatewayPublicURL)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.IndexFunc(c.GatewayPublicURL, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return c, ErrConfiguration
		}
	}
	if codexKeys == 5 {
		u, e := url.Parse(c.PortalOrigin)
		if c.GatewayPublicURL == "" || !provisionJobPath(c.CodexGatewayPath) || !provisionJobPath(c.CodexLauncherPath) || !extensionDigest(c.CodexGatewaySHA256) || !extensionDigest(c.CodexLauncherSHA256) ||
			e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || strings.IndexFunc(c.PortalOrigin, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return ServiceJobConfiguration{}, ErrProvisionJob
		}
	}
	return c, nil
}
func WriteServiceJobConfiguration(dir string, c ServiceJobConfiguration) (string, error) {
	if os.Geteuid() <= 0 {
		return "", ErrProvisionJobPermission
	}
	return writeServiceJobConfiguration(dir, c, os.Geteuid())
}
func writeServiceJobConfiguration(dir string, c ServiceJobConfiguration, owner int) (string, error) {
	if _, _, e := jobDataDirectory(dir, owner); e != nil {
		return "", ErrProvisionJob
	}
	c.Protocol = ServiceJobProtocol
	raw, e := serviceJobConfigBytes(c)
	if e != nil {
		return "", ErrProvisionJob
	}
	if _, e = decodeServiceJob(raw); e != nil {
		return "", e
	}
	sum := sha256.Sum256(raw)
	path := filepath.Join(dir, serviceJobConfigPrefix+hex.EncodeToString(sum[:])+".json")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if os.IsExist(e) {
		old, e := readServiceJobConfiguration(path, owner)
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
	if _, e = readServiceJobConfiguration(path, owner); e != nil {
		return "", e
	}
	return path, nil
}
func readServiceJobConfiguration(path string, owner int) (ServiceJobConfiguration, error) {
	var c ServiceJobConfiguration
	if !provisionJobPath(path) {
		return c, ErrProvisionJob
	}
	if _, _, e := jobDataDirectory(filepath.Dir(path), owner); e != nil {
		return c, ErrProvisionJob
	}
	n := filepath.Base(path)
	if !strings.HasPrefix(n, serviceJobConfigPrefix) || !strings.HasSuffix(n, ".json") {
		return c, ErrProvisionJob
	}
	digest := strings.TrimSuffix(strings.TrimPrefix(n, serviceJobConfigPrefix), ".json")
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
	return decodeServiceJob(raw)
}

// Start/stop are the only public intents. Enable/disable remain the accepted
// internal effects of those existing workflows, never standalone capabilities.
var ErrServiceJobUnknown = errors.New("OpenWises IDE service state is unconfirmed; inspect before retry")
var ErrServiceJobDependency = errors.New("OpenWises IDE start requires its actual current runtime configuration authority")

type ServiceJobAuthorizer func(context.Context, PasswordResetJobAuthContext, int64, string, string, string) error

type ServiceJobResult struct {
	userID                      int64
	action, state, failure      string
	codex                       string
	attempted, unknown, cleanup bool
}

func (r ServiceJobResult) UserID() int64         { return r.userID }
func (r ServiceJobResult) Action() string        { return r.action }
func (r ServiceJobResult) ObservedState() string { return r.state }
func (r ServiceJobResult) Attempted() bool       { return r.attempted }
func (r ServiceJobResult) OutcomeUnknown() bool  { return r.unknown }
func (r ServiceJobResult) CleanupPending() bool  { return r.cleanup }
func (r ServiceJobResult) FailureCode() string   { return r.failure }

// CodexOutcome is the Codex bridge result of a start ("" for claude/stop).
func (r ServiceJobResult) CodexOutcome() string { return r.codex }
func (ServiceJobResult) String() string         { return "OpenWisesIDEServiceJobResult(redacted)" }
func (r ServiceJobResult) GoString() string     { return r.String() }
func (ServiceJobResult) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesIDEServiceJobResult"}`), nil
}
func serviceJobAction(a string) bool { return a == "start" || a == "stop" }
func serviceJobState(s string) bool {
	switch s {
	case "active", "inactive", "failed", "activating", "deactivating", "reloading", "unknown":
		return true
	}
	return false
}
func serviceJobDesired(a string) string {
	if a == "start" {
		return "active"
	}
	return "inactive"
}
func serviceJobErrorCode(e error) string {
	if e == nil {
		return ""
	}
	if errors.Is(e, ErrServiceJobUnknown) {
		return "unknown"
	}
	if errors.Is(e, ErrAdminResetAuthorization) {
		return "authorization"
	}
	if errors.Is(e, ErrDisabled) {
		return "disabled"
	}
	if errors.Is(e, ErrServiceJobDependency) {
		return "dependency"
	}
	return "unavailable"
}
func serviceJobStaticError(e error) error {
	if e == nil {
		return nil
	}
	for _, x := range []error{ErrServiceJobUnknown, ErrAdminResetAuthorization, ErrDisabled, ErrServiceJobDependency} {
		if errors.Is(e, x) {
			return x
		}
	}
	return ErrConfiguration
}

type serviceJobBinding struct {
	user       User
	expiry     sql.NullInt64
	plan       sql.NullInt64
	key, group string
	port       int
	temporary  bool
}

func serviceJobCurrent(ctx context.Context, db *sql.DB, id int64) (serviceJobBinding, error) {
	var b serviceJobBinding
	var key sql.NullString
	e := db.QueryRowContext(ctx, `SELECT u.id,u.username,u.status,u.expires_at,COALESCE(u.ssh_access,0)!=0,COALESCE(p.ssh_access,0)!=0,k.key_id,u.ugroup,u.plan_id,i.port,i.temp FROM main.users u LEFT JOIN main.plans p ON p.id=u.plan_id LEFT JOIN main.gateway_keys k ON k.user_id=u.id JOIN main.ide_access i ON i.user_id=u.id WHERE u.id=?`, id).Scan(&b.user.ID, &b.user.Username, &b.user.Status, &b.expiry, &b.user.UserSSH, &b.user.PlanSSH, &key, &b.group, &b.plan, &b.port, &b.temporary)
	if e != nil || b.user.ID != id || !validAccess(Access{Port: b.port}) {
		return b, ErrNotProvisioned
	}
	if _, e = SystemUsername(b.user.Username); e != nil {
		return b, e
	}
	b.user.ExpiresAt = b.expiry.Int64
	b.key = key.String
	b.user.GatewayKey = key.Valid && strings.TrimSpace(key.String) != ""
	return b, nil
}

// serviceJobGroup lists the account groups start can configure.
func serviceJobGroup(g string) bool { return g == "claude" || g == "all" || g == "codex" }

// The Claude writer is mandatory for claude/all. Codex (all/codex) goes
// through the Codex authority bridge (service_codex_linux.go), which is
// optional for start and never fails it. Stop needs neither.
func serviceJobConfigurer(db *sql.DB, s *Service, c ServiceJobConfiguration, path string, owner int, group string, lookup func(string) (ManagedHome, error)) (Configurer, *codexStartBridge, error) {
	if !serviceJobGroup(group) || c.GatewayPublicURL == "" {
		return nil, nil, ErrServiceJobDependency
	}
	var claude Configurer
	if group != "codex" {
		crypto, e := readProvisionJobCrypto(c.ConfigDirectory, owner)
		if e != nil {
			return nil, nil, ErrConfiguration
		}
		claude = &ClaudeConfigurer{DB: db, Enabled: s.Enabled, Now: s.Now, GatewayPublicURL: c.GatewayPublicURL, WorkspaceGatewayURL: c.WorkspaceGatewayURL, Decrypt: crypto.decrypt, Home: lookup}
	}
	var bridge *codexStartBridge
	if group != "claude" {
		bridge = newCodexStartBridge(db, c, path, owner, s.Now, lookup)
	}
	if bridge == nil {
		return &GroupConfigurer{DB: db, Claude: claude}, nil, nil
	}
	return &GroupConfigurer{DB: db, Claude: claude, Codex: bridge}, bridge, nil
}
func RunServiceJob(ctx context.Context, path string, id int64, name, actor, action string, authorize ServiceJobAuthorizer) (ServiceJobResult, error) {
	return runServiceJob(ctx, path, id, name, actor, action, authorize, passwordResetJobDefaults())
}
func runServiceJob(ctx context.Context, path string, id int64, name, actor, action string, authorize ServiceJobAuthorizer, d passwordResetJobDependencies) (out ServiceJobResult, err error) {
	out.userID = id
	out.action = action
	out.state = "unknown"
	defer func() {
		err = serviceJobStaticError(err)
		out.failure = serviceJobErrorCode(err)
		if errors.Is(err, ErrServiceJobUnknown) {
			out.unknown = true
		}
	}()
	if authorize == nil {
		return out, ErrAdminResetAuthorization
	}
	if ctx == nil || ctx.Err() != nil || d.euid == nil || d.euid() != 0 || d.owner == nil || d.lookup == nil || d.runner == nil {
		return out, ErrConfiguration
	}
	owner, e := d.owner()
	if e != nil || owner <= 0 || id <= 0 || !serviceJobAction(action) || actor == "" || len(actor) > 180 || !utf8.ValidString(actor) || strings.IndexFunc(actor, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return out, ErrConfiguration
	}
	if _, e = SystemUsername(name); e != nil {
		return out, e
	}
	cfg, e := readServiceJobConfiguration(path, owner)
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
			err = ErrServiceJobUnknown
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
	pLock, e := provisionLock(filepath.Join(root, fmt.Sprintf("provision-%d-%d", st.Dev, st.Ino)), id)
	if e != nil {
		return out, e
	}
	defer pLock.Close()
	defer syscall.Flock(int(pLock.Fd()), syscall.LOCK_UN)
	now := time.Now
	if d.now != nil {
		now = d.now
	}
	s := &Service{Repo: SQLRepository{DB: db}, Enabled: cfg.IDEEnabled, Now: now, Host: NewSystemd(d.runner)}
	before, e := serviceJobCurrent(ctx, db, id)
	if e != nil || before.user.Username != name {
		return out, ErrIdentity
	}
	authCtx := PasswordResetJobAuthContext{db, cfg.ConfigDirectory, owner, func() int64 { return now().Unix() }}
	if e = authorize(ctx, authCtx, id, name, actor, action); e != nil {
		return out, ErrAdminResetAuthorization
	}
	// Read only existing OS identity metadata; no customer credentials/files are
	// inspected for stop. Its eligibility does not depend on active/expiry/SSH/key.
	if action == "start" {
		if e = s.eligible(before.user); e != nil {
			return out, e
		}
		if !serviceJobGroup(before.group) || cfg.GatewayPublicURL == "" {
			return out, ErrServiceJobDependency
		}
	}
	sys, _ := SystemUsername(name)
	var bridge *codexStartBridge
	home, e := d.lookup(sys)
	if e != nil || home.UID <= 0 || home.GID < 0 || !provisionJobPath(home.Path) {
		return out, ErrIdentity
	}
	if action == "start" {
		if e = s.eligible(before.user); e != nil {
			return out, e
		}
		s.Configurer, bridge, e = serviceJobConfigurer(db, s, cfg, path, owner, before.group, d.lookup)
		if e != nil {
			return out, e
		}
	}
	if provisionJobPhysical(ctx, db, filepath.Dir(path), owner, info) != nil {
		return out, ErrConfiguration
	}
	fresh, e := serviceJobCurrent(ctx, db, id)
	if e != nil || fresh != before {
		return out, ErrIdentity
	}
	if e = authorize(ctx, authCtx, id, name, actor, action); e != nil {
		return out, ErrAdminResetAuthorization
	}
	out.attempted = true
	if action == "start" {
		// terminal claude/codex for Desktop and SSH (best effort)
		_ = EnsureCLIShims(home)
		_ = EnsureAgentGuides(home)
		_ = EnsureRemoteSSHSettings(home) // VS Code Remote-SSH Codex launcher
		e = s.StartExplicit(ctx, id)
	} else {
		e = s.StopExplicit(ctx, id)
	}
	operationErr := e
	if bridge != nil {
		out.codex = bridge.Outcome()
	}
	state, probeErr := s.Host.Service(ctx, "is-active", sys)
	if probeErr == nil && serviceJobState(state) {
		out.state = state
	}
	fresh, e = serviceJobCurrent(ctx, db, id)
	again, homeErr := d.lookup(sys)
	if e != nil || fresh != before || homeErr != nil || again != home || provisionJobPhysical(ctx, db, filepath.Dir(path), owner, info) != nil || passwordResetJobNoTemp(ctx, db) != nil {
		return out, ErrServiceJobUnknown
	}
	if e = authorize(ctx, authCtx, id, name, actor, action); e != nil {
		return out, ErrServiceJobUnknown
	}
	if operationErr != nil || probeErr != nil || out.state != serviceJobDesired(action) {
		return out, ErrServiceJobUnknown
	}
	return out, nil
}
