// connector.go ports connector_delivery.py and connector_service.py
// (UserConnectorService) plus public_origin_service.py
// (UserWebOriginService): the systemd user-unit machinery that installs
// and starts the instance connector tunnel and the web-origin drop-in.
package connectivity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/nodeidentity"
)

// ConnectorPublic is the {instance_id, hostname, tunnel_id} triple the
// connector service and the origin service both reconcile on.
type ConnectorPublic struct {
	InstanceID string
	Hostname   string
	TunnelID   string
}

// ConnectorBundle is the dict ConnectorDelivery.apply accepts, as a
// struct. Missing or non-string fields surface as "" and fail the same
// downstream checks Python's None values fail.
type ConnectorBundle struct {
	InstanceID string
	Hostname   string
	TunnelID   string
	Token      string
	DPoPJKT    string

	// fetch is the #30 F5 local opaque Fetch context (contract §8.1),
	// set only by FetchConnectorRotating. It is never serialized, sent,
	// persisted or read from a response; nil means a generic bundle.
	fetch *fetchContext
}

// fetchContext binds an F5 bundle to the in-lock record snapshot of its
// Fetch: rot.id, key thumbprint, instance, ORIGINAL access expiry (ms)
// and SHA-256 of the access string (an in-process equality value only).
type fetchContext struct {
	rotID           string
	jkt             string
	instanceID      string
	accessExpiresAt int64
	accessDigest    [sha256.Size]byte
}

func newFetchContext(rotID, jkt, instanceID string, accessExpiresAt int64, access string) *fetchContext {
	return &fetchContext{rotID: rotID, jkt: jkt, instanceID: instanceID,
		accessExpiresAt: accessExpiresAt, accessDigest: sha256.Sum256([]byte(access))}
}

// ErrConnectorSuperseded: an F5 rotating-context bundle met a ready
// record at Apply (the rotation was adopted after its Fetch). It is
// discarded with no write and no EnsureStarted; OnAdopted -> A1 re-fetches.
var ErrConnectorSuperseded = fmt.Errorf("%w: rotating connector bundle superseded", ErrCredentials)

// rotatingApplyCheck is the F5 Apply gate (§8.1) on the in-lock record:
// port 4 plus exact equality of every fetch-context field.
func (d *ConnectorDelivery) rotatingApplyCheck(rec *Record, bundle *ConnectorBundle) error {
	refuse := fmt.Errorf("%w: rotating connector context mismatch", ErrCredentials)
	fc := bundle.fetch
	nowMs := int64(d.Credentials.Clock() * 1000)
	jkt, err := RotatingDeliveryValid(rec, d.Credentials.Binding, nowMs)
	if err != nil {
		return err
	}
	rot, present, err := RotationOf(rec)
	if err != nil || !present || rot.ID != fc.rotID {
		return refuse
	}
	if jkt != fc.jkt || bundle.DPoPJKT != fc.jkt || d.Credentials.Binding.InstanceID != fc.instanceID {
		return refuse
	}
	expiresAt, ok := rec.Int("access_expires_at")
	if !ok || expiresAt != fc.accessExpiresAt {
		return refuse
	}
	access, _ := rec.Str("access")
	if sha256.Sum256([]byte(access)) != fc.accessDigest {
		return refuse
	}
	return nil
}

// BundleFromRecord reads a bundle from an ordered record.
func BundleFromRecord(rec *Record) *ConnectorBundle {
	b := &ConnectorBundle{}
	b.InstanceID, _ = rec.Str("instance_id")
	b.Hostname, _ = rec.Str("hostname")
	b.TunnelID, _ = rec.Str("tunnel_id")
	b.Token, _ = rec.Str("token")
	b.DPoPJKT, _ = rec.Str("dpop_jkt")
	return b
}

// ConnectorManager is the ensure_started seam (UserConnectorService in
// production, a fake in tests). Directory returns "" when unset.
type ConnectorManager interface {
	EnsureStarted(binary, tokenFile string, public ConnectorPublic, digest string) (string, error)
	Directory() string
}

// ConnectorDelivery ports connector_delivery.ConnectorDelivery.
// Go has no event loop, so Apply runs synchronously: the Python
// apply_async (to_thread) exists only to keep a 40MB hash + fsync off
// the asyncio heartbeat loop, which has no Go equivalent.
type ConnectorDelivery struct {
	Credentials  *AgentCredentials
	Manager      ConnectorManager
	Binary       string
	SHA256       string
	Enabled      bool
	PublicOrigin *WebOriginService
}

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RE2 rejects repeat counts above 1000, so the 8192 upper bound is
// enforced by an explicit length check at the use site, not the regex.
var bundleTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_+/=-]{16,}$`)
var tunnelIDPattern = regexp.MustCompile(`^[a-f0-9-]{36}$`)

// ApplyError marks a local connector delivery failure by stage
// ("web_origin", "token", "service") so telemetry records where the
// delivery stopped instead of a generic CredentialError. It still
// matches ErrCredentials through Unwrap.
type ApplyError struct {
	Stage string
	Err   error
}

func (e *ApplyError) Error() string {
	return "connector apply (" + e.Stage + "): " + e.Err.Error()
}

func (e *ApplyError) Unwrap() error { return e.Err }

// ErrorCategory is the telemetry category (see errorCategoryName).
func (e *ApplyError) ErrorCategory() string { return "connector_apply_" + e.Stage }

// ConnectorRestarter is the optional manager surface ApplyRestart uses:
// EnsureStarted without the unchanged-and-running skip.
type ConnectorRestarter interface {
	EnsureRestarted(binary, tokenFile string, public ConnectorPublic, digest string) (string, error)
}

// Apply ports ConnectorDelivery.apply. The manager reconciles on EVERY
// apply, even when the token file was already delivered (A5).
//
// A web-origin failure blocks a first install or a public-context
// change (the web must know its public origin before the tunnel serves
// it), but never a token rotation for the connector unit already
// installed for the same instance/hostname/tunnel: the new token is
// written and the unit restarted, then the web-origin error is
// returned. (2026-11-11 the pilot node: a web-origin drop-dir refusal kept the
// rotated-out tunnel secret running until a hand-written token.)
func (d *ConnectorDelivery) Apply(bundle *ConnectorBundle) (string, error) {
	return d.apply(bundle, false)
}

// ApplyRestart is Apply for an unhealthy connector: it also restarts a
// unit whose token is unchanged and that systemd reports as running.
func (d *ConnectorDelivery) ApplyRestart(bundle *ConnectorBundle) (string, error) {
	return d.apply(bundle, true)
}

func (d *ConnectorDelivery) apply(bundle *ConnectorBundle, force bool) (string, error) {
	if !d.Enabled {
		return "", fmt.Errorf("%w: connector delivery disabled", ErrCredentials)
	}
	if d.Manager == nil || d.Credentials == nil {
		return "", fmt.Errorf("%w: connector delivery requires credentials and manager", ErrCredentials)
	}
	if !sha256Pattern.MatchString(d.SHA256) {
		return "", fmt.Errorf("%w: connector sha256 required", ErrCredentials)
	}
	if bundle.InstanceID != d.Credentials.Binding.InstanceID ||
		!bundleTokenPattern.MatchString(bundle.Token) || len(bundle.Token) > 8192 {
		return "", fmt.Errorf("%w: connector bundle shape required", ErrCredentials)
	}
	if err := checkBinaryFile(d.Binary, d.SHA256); err != nil {
		return "", err
	}
	public := ConnectorPublic{InstanceID: bundle.InstanceID,
		Hostname: bundle.Hostname, TunnelID: bundle.TunnelID}
	var tokenTarget string
	var digest string
	var originErr error
	unchanged := false
	superseded := false
	err := d.Credentials.Locked(func() error {
		rec, err := d.Credentials.Read()
		if err != nil {
			return err
		}
		phase, _ := rec.Str("phase")
		if bundle.fetch != nil {
			if phase == "ready" {
				superseded = true
				return nil
			}
			if err := d.rotatingApplyCheck(rec, bundle); err != nil {
				return err
			}
		} else if phase != "ready" {
			return fmt.Errorf("%w: ready credentials required", ErrCredentials)
		}
		jwk, err := PublicJWK(rec)
		if err != nil {
			return err
		}
		thumb, err := identity.PublicThumbprint(jwk)
		if err != nil {
			return err
		}
		if bundle.DPoPJKT != thumb {
			return fmt.Errorf("%w: connector dpop_jkt mismatch", ErrCredentials)
		}
		tokenTarget = d.Credentials.Path + ".connector-token"
		digestBytes := sha256.Sum256([]byte(bundle.Token))
		digest = hex.EncodeToString(digestBytes[:])
		unchanged = deliveredMatches(tokenTarget, digest)
		if d.PublicOrigin != nil {
			if _, err := d.PublicOrigin.EnsureConfigured(public); err != nil {
				originErr = &ApplyError{Stage: "web_origin", Err: err}
				if unchanged || !d.installedFor(public) {
					return originErr
				}
			}
		}
		if !unchanged {
			if err := writeTokenFile(tokenTarget, []byte(bundle.Token)); err != nil {
				return &ApplyError{Stage: "token", Err: err}
			}
		}
		return nil
	})
	if err != nil {
		if originErr != nil && errors.Is(err, originErr) && unchanged && force && d.installedFor(public) {
			// An unhealthy connector with an unchanged token still gets
			// its restart; the web-origin error is reported after it.
			err = nil
		} else {
			return "", err
		}
	}
	if superseded {
		return "", ErrConnectorSuperseded
	}
	var state string
	if restarter, ok := d.Manager.(ConnectorRestarter); ok && force {
		state, err = restarter.EnsureRestarted(d.Binary, tokenTarget, public, digest)
	} else {
		state, err = d.Manager.EnsureStarted(d.Binary, tokenTarget, public, digest)
	}
	if err != nil {
		return "", &ApplyError{Stage: "service", Err: err}
	}
	if originErr != nil {
		return state, originErr
	}
	return state, nil
}

// installedFor reports whether this agent's connector manifest already
// records a unit for exactly this public context (instance, hostname,
// tunnel). Any doubt returns false.
func (d *ConnectorDelivery) installedFor(public ConnectorPublic) bool {
	if d.Manager == nil {
		return false
	}
	dir := d.Manager.Directory()
	if dir == "" {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(dir, connectorUnitFor(dir, public.InstanceID)+".json"))
	if err != nil {
		return false
	}
	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return false
	}
	ctx, ok := manifest["context"].(map[string]any)
	if !ok || ctx["instance_id"] != public.InstanceID || ctx["tunnel_id"] != public.TunnelID {
		return false
	}
	if ctx["hostname"] == public.Hostname {
		return true
	}
	oldHost, _ := ctx["hostname"].(string)
	zone := ""
	if i := strings.Index(public.Hostname, "."); i >= 0 {
		zone = public.Hostname[i+1:]
	}
	return HostnameMove(oldHost, public.Hostname, zone)
}

// LocalReady ports ConnectorDelivery.local_ready: token file present, a
// manager directory set, and the unit manifest parsed with phase
// 'running'. Any doubt returns false.
func (d *ConnectorDelivery) LocalReady() bool {
	if d.Credentials == nil || d.Manager == nil {
		return false
	}
	target := d.Credentials.Path + ".connector-token"
	if st, err := os.Stat(target); err != nil || st.IsDir() {
		return false
	}
	dir := d.Manager.Directory()
	if dir == "" {
		return false
	}
	unit := connectorUnitFor(dir, d.Credentials.Binding.InstanceID)
	raw, err := os.ReadFile(filepath.Join(dir, unit+".json"))
	if err != nil {
		return false
	}
	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return false
	}
	phase, _ := manifest["phase"].(string)
	return phase == "running"
}

func deliveredMatches(target, digest string) bool {
	f, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == digest
}

func writeTokenFile(target string, token []byte) error {
	tmp := target + ".tmp-" + tokenHex(12)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if _, err := f.Write(token); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if err := os.Rename(tmp, target); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	return FsyncDir(filepath.Dir(target))
}

// checkBinaryFile ports apply's binary gates: regular file, uid 0 or
// self, mode & 0o022 == 0, size <= 100MB, sha256 matches. (No nlink or
// path-pattern check here, unlike _file.)
func checkBinaryFile(path, wantSHA string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("%w: connector binary must be a regular file", ErrCredentials)
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (s.Uid != 0 && s.Uid != uint32(os.Getuid())) {
		return fmt.Errorf("%w: connector binary owner required", ErrCredentials)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: connector binary permissions required", ErrCredentials)
	}
	if st.Size() > 100*1024*1024 {
		return fmt.Errorf("%w: connector binary too large", ErrCredentials)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if hex.EncodeToString(h.Sum(nil)) != wantSHA {
		return fmt.Errorf("%w: connector binary sha256 mismatch", ErrCredentials)
	}
	return nil
}

func tokenHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return strings.Repeat("0", 2*n)
	}
	return hex.EncodeToString(buf)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// CommandRunner is the subprocess seam for systemctl. Args include the
// binary and --user flag; env is the exact environment; timeout is the
// remaining deadline. Returns the exit code; a non-zero code is only an
// error when the caller passes check=true (see serviceCore.command).
type CommandRunner interface {
	Run(args []string, env map[string]string, timeout time.Duration) (int, error)
}

// ExecCommandRunner is the production runner (Python's default
// subprocess.run): stdio to /dev/null, the exact env, context timeout.
// A nil Runner in serviceCore means this runner.
type ExecCommandRunner struct{}

// Run executes args with env and timeout, returning the exit code.
func (ExecCommandRunner) Run(args []string, env map[string]string, timeout time.Duration) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer devNull.Close()
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.Env = make([]string, 0, len(env))
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	err = cmd.Run()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), nil
		}
		return 0, err
	}
	return cmd.ProcessState.ExitCode(), nil
}

const connectorServiceTimeout = 3 * time.Second

// connectorRestartTimeout bounds the restart of a running connector
// (1.0.21): systemd waits up to the unit's stop timeout (cloudflared
// drains for up to 30 s) before it starts the new process, so the shared
// 3 s window reported connector_apply_service although the restart then
// completed.
const connectorRestartTimeout = 60 * time.Second

// serviceCore is the shared UserConnectorService machinery both the
// connector service and the web-origin service build on.
type serviceCore struct {
	dir     string
	Version string
	Runner  CommandRunner
	Enabled bool
}

var versionPattern = regexp.MustCompile(`^(20\d{2})\.(\d{1,2})\.(\d{1,3})$`)
var servicePathPattern = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)

func (s *serviceCore) validate() error {
	if !s.Enabled {
		return fmt.Errorf("%w: connector service disabled", ErrCredentials)
	}
	m := versionPattern.FindStringSubmatch(s.Version)
	if m == nil {
		return fmt.Errorf("%w: connector service version required", ErrCredentials)
	}
	year, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	if year < 2025 || (year == 2025 && (minor < 4 || (minor == 4 && patch < 0))) {
		return fmt.Errorf("%w: connector service version too old", ErrCredentials)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	want := filepath.Join(home, ".config", "systemd", "user")
	if s.dir != want || !filepath.IsAbs(s.dir) {
		return fmt.Errorf("%w: connector service directory must be the user systemd directory", ErrCredentials)
	}
	resolved, err := filepath.EvalSymlinks(s.dir)
	if err != nil || resolved != s.dir {
		return fmt.Errorf("%w: connector service directory must resolve to itself", ErrCredentials)
	}
	st, err := os.Stat(s.dir)
	if err != nil || !st.IsDir() {
		return fmt.Errorf("%w: connector service directory required", ErrCredentials)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != uint32(os.Getuid()) {
		return fmt.Errorf("%w: connector service directory owner required", ErrCredentials)
	}
	if st.Mode().Perm() != 0o700 {
		return fmt.Errorf("%w: connector service directory must be 0700", ErrCredentials)
	}
	return nil
}

// serviceFile ports UserConnectorService._file: absolute path matching
// /[A-Za-z0-9_./-]+, resolving to itself, regular, uid 0 or self,
// mode mask (0o077 private, 0o022 public), nlink 1. Private reads return
// up to 131073 bytes; public reads return nil.
func (s *serviceCore) serviceFile(path string, private bool) ([]byte, error) {
	if !filepath.IsAbs(path) || !servicePathPattern.MatchString(path) {
		return nil, fmt.Errorf("%w: service file path required", ErrCredentials)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, fmt.Errorf("%w: service file must resolve to itself", ErrCredentials)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: service file must be regular", ErrCredentials)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (sys.Uid != 0 && sys.Uid != uint32(os.Getuid())) {
		return nil, fmt.Errorf("%w: service file owner required", ErrCredentials)
	}
	mask := os.FileMode(0o022)
	if private {
		mask = 0o077
	}
	if st.Mode().Perm()&mask != 0 {
		return nil, fmt.Errorf("%w: service file permissions required", ErrCredentials)
	}
	if sys.Nlink != 1 {
		return nil, fmt.Errorf("%w: service file must have one link", ErrCredentials)
	}
	if !private {
		return nil, nil
	}
	return io.ReadAll(io.LimitReader(f, 131073))
}

// writeServiceFile ports UserConnectorService._write: an existing target
// passes the private _file gates first; the temp is O_EXCL 0600, then
// fsync, replace, fsync the directory.
func (s *serviceCore) writeServiceFile(path string, content []byte) error {
	if _, err := os.Lstat(path); err == nil {
		if _, err := s.serviceFile(path, true); err != nil {
			return err
		}
	}
	tmp := path + ".tmp-" + tokenHex(8)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	return FsyncDir(filepath.Dir(path))
}

// serviceCommand ports UserConnectorService._command: systemctl is
// re-validated on every call; the runner gets the exact env and the
// remaining deadline; check failures and runner errors are CredentialError.
func (s *serviceCore) serviceCommand(args []string, deadline time.Time, check bool) (int, error) {
	if _, err := s.serviceFile("/usr/bin/systemctl", false); err != nil {
		return 0, err
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return 0, fmt.Errorf("%w: connector service deadline passed", ErrCredentials)
	}
	runner := s.Runner
	if runner == nil {
		runner = ExecCommandRunner{}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	env := map[string]string{
		"PATH":            "/usr/bin:/bin",
		"HOME":            home,
		"XDG_RUNTIME_DIR": "/run/user/" + strconv.Itoa(os.Getuid()),
	}
	full := append([]string{"/usr/bin/systemctl", "--user"}, args...)
	rc, err := runner.Run(full, env, remaining)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if check && rc != 0 {
		return 0, fmt.Errorf("%w: systemctl command failed", ErrCredentials)
	}
	return rc, nil
}

func validatePublic(public ConnectorPublic) error {
	if len(public.InstanceID) < 1 || len(public.InstanceID) > 200 {
		return fmt.Errorf("%w: instance_id length required", ErrCredentials)
	}
	zone := ""
	if idx := strings.Index(public.Hostname, "."); idx >= 0 {
		zone = public.Hostname[idx+1:]
	}
	if !ValidHostname(public.Hostname, zone) {
		return fmt.Errorf("%w: connector hostname required", ErrCredentials)
	}
	if !tunnelIDPattern.MatchString(public.TunnelID) {
		return fmt.Errorf("%w: tunnel_id required", ErrCredentials)
	}
	return nil
}

// ConnectorService ports UserConnectorService (timeout_seconds = 3 is
// the class constant; the deadline is one shared 3s window per call).
type ConnectorService struct {
	serviceCore
}

// NewConnectorService builds a connector service (version, runner and
// enabled are keyword-only in Python; Go callers pass them explicitly).
func NewConnectorService(dir, version string, runner CommandRunner, enabled bool) *ConnectorService {
	return &ConnectorService{serviceCore{dir: dir, Version: version, Runner: runner, Enabled: enabled}}
}

func (s *ConnectorService) Directory() string { return s.dir }

// EnsureStarted ports UserConnectorService.ensure_started, including
// the A1 skip: an owned unit already running with the same digest is
// returned without any restart.
func (s *ConnectorService) EnsureStarted(binary, tokenFile string, public ConnectorPublic, digest string) (string, error) {
	return s.ensureStarted(binary, tokenFile, public, digest, false)
}

// EnsureRestarted is EnsureStarted without the A1 skip: an owned unit
// is restarted even when it runs the same digest (health-driven
// reconnect of an unhealthy connector).
func (s *ConnectorService) EnsureRestarted(binary, tokenFile string, public ConnectorPublic, digest string) (string, error) {
	return s.ensureStarted(binary, tokenFile, public, digest, true)
}

// ensureStarted is ensureStartedUnit plus the phase A move of a connector
// applied under the pre-rename unit name (legacy_migrate.go).
func (s *ConnectorService) ensureStarted(binary, tokenFile string, public ConnectorPublic, digest string, force bool) (string, error) {
	legacy, adopted := "", false
	if s.validate() == nil && validatePublic(public) == nil {
		if legacy = legacyConnectorFor(s.dir, public.InstanceID); legacy != "" {
			if connectorUnitFor(s.dir, public.InstanceID) == legacy {
				adopted = s.adoptLegacyConnector(legacy, public.InstanceID, binary, tokenFile)
				if !adopted {
					legacy = ""
				}
			}
		}
	}
	state, err := s.ensureStartedUnit(binary, tokenFile, public, digest, force)
	switch {
	case err != nil && adopted:
		s.dropConnectorAdoption(public.InstanceID)
	case err == nil && legacy != "" && connectorUnitFor(s.dir, public.InstanceID) != legacy:
		s.retireLegacyConnector(legacy)
	}
	return state, err
}

func (s *ConnectorService) ensureStartedUnit(binary, tokenFile string, public ConnectorPublic, digest string, force bool) (string, error) {
	if err := s.validate(); err != nil {
		return "", err
	}
	if err := validatePublic(public); err != nil {
		return "", err
	}
	if !sha256Pattern.MatchString(digest) {
		return "", fmt.Errorf("%w: connector digest required", ErrCredentials)
	}
	if _, err := s.serviceFile(binary, false); err != nil {
		return "", err
	}
	token, err := s.serviceFile(tokenFile, true)
	if err != nil {
		return "", err
	}
	if len(token) > 8192 || sha256Hex(token) != digest {
		return "", fmt.Errorf("%w: connector token digest mismatch", ErrCredentials)
	}
	unit := connectorUnitFor(s.dir, public.InstanceID)
	unitPath := filepath.Join(s.dir, unit)
	manifestPath := filepath.Join(s.dir, unit+".json")
	context := orderedContext(public, binary, tokenFile, s.Version)
	var old map[string]any
	manifestExists := false
	moved := false
	if _, err := os.Lstat(manifestPath); err == nil {
		manifestExists = true
		raw, err := os.ReadFile(manifestPath)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrCredentials, err)
		}
		if err := json.Unmarshal(raw, &old); err != nil {
			return "", fmt.Errorf("%w: %w", ErrCredentials, err)
		}
		oldCtx, ok := old["context"].(map[string]any)
		want := contextMap(public, binary, tokenFile, s.Version)
		if ok && !deepEqualJSON(oldCtx, want) && movedContext(oldCtx, want) {
			moved = true
		} else if !ok || !deepEqualJSON(oldCtx, want) {
			return "", fmt.Errorf("%w: connector context mismatch", ErrCredentials)
		}
	} else if _, err := os.Lstat(unitPath); err == nil {
		return "", fmt.Errorf("%w: unowned connector unit", ErrCredentials)
	}
	unitContent := connectorUnitContent(binary, tokenFile)
	if manifestExists {
		if raw, err := os.ReadFile(unitPath); err == nil {
			if string(raw) != unitContent && string(raw) != legacyConnectorUnitContent(binary, tokenFile) {
				return "", fmt.Errorf("%w: connector unit content mismatch", ErrCredentials)
			}
		}
	}
	deadline := time.Now().Add(connectorServiceTimeout)
	if manifestExists && !force {
		oldDigest, _ := old["digest"].(string)
		oldPhase, _ := old["phase"].(string)
		if _, err := os.Stat(unitPath); err == nil && oldDigest == digest && oldPhase == "running" {
			rc, err := s.serviceCommand([]string{"is-active", "--quiet", unit}, deadline, false)
			if err != nil {
				return "", err
			}
			if rc == 0 {
				if moved {
					// Hostname move: the unit and token are unchanged (the
					// tunnel serves both names); only the manifest moves.
					if err := s.writeServiceFile(manifestPath, connectorManifest(context, digest, "running", sha256Hex([]byte(unitContent)))); err != nil {
						return "", err
					}
				}
				return "running", nil
			}
		}
	}
	if err := s.writeServiceFile(manifestPath, connectorManifest(context, digest, "pending", sha256Hex([]byte(unitContent)))); err != nil {
		return "", err
	}
	if err := s.writeServiceFile(unitPath, []byte(unitContent)); err != nil {
		return "", err
	}
	if _, err := s.serviceCommand([]string{"daemon-reload"}, deadline, true); err != nil {
		return "", err
	}
	if _, err := s.serviceCommand([]string{"enable", unit}, deadline, true); err != nil {
		return "", err
	}
	restartDeadline := time.Now().Add(connectorRestartTimeout)
	if _, err := s.serviceCommand([]string{"restart", unit}, restartDeadline, true); err != nil {
		return "", err
	}
	if _, err := s.serviceCommand([]string{"is-active", "--quiet", unit}, restartDeadline, true); err != nil {
		return "", err
	}
	if err := s.writeServiceFile(manifestPath, connectorManifest(context, digest, "running", sha256Hex([]byte(unitContent)))); err != nil {
		return "", err
	}
	return "running", nil
}

// Stop ports UserConnectorService.stop.
func (s *ConnectorService) Stop(public ConnectorPublic) (string, error) {
	if err := s.validate(); err != nil {
		return "", err
	}
	if public.InstanceID == "" {
		return "", fmt.Errorf("%w: instance_id required", ErrCredentials)
	}
	unit := connectorUnitFor(s.dir, public.InstanceID)
	unitPath := filepath.Join(s.dir, unit)
	manifestPath := filepath.Join(s.dir, unit+".json")
	if _, err := os.Lstat(manifestPath); err != nil {
		if _, statErr := os.Lstat(unitPath); statErr == nil {
			return "", fmt.Errorf("%w: unowned connector unit", ErrCredentials)
		}
		return "absent", nil
	}
	raw, err := s.serviceFile(manifestPath, true)
	if err != nil {
		return "", err
	}
	var old map[string]any
	if err := json.Unmarshal(raw, &old); err != nil {
		return "", fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	oldCtx, ok := old["context"].(map[string]any)
	if !ok || oldCtx["instance_id"] != public.InstanceID ||
		oldCtx["hostname"] != public.Hostname || oldCtx["tunnel_id"] != public.TunnelID {
		return "", fmt.Errorf("%w: connector context mismatch", ErrCredentials)
	}
	unitBytes, err := os.ReadFile(unitPath)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	unitSHA, _ := old["unit_sha256"].(string)
	if sha256Hex(unitBytes) != unitSHA {
		return "", fmt.Errorf("%w: connector unit sha256 mismatch", ErrCredentials)
	}
	deadline := time.Now().Add(connectorServiceTimeout)
	if _, err := s.serviceCommand([]string{"stop", unit}, deadline, true); err != nil {
		return "", err
	}
	if _, err := s.serviceCommand([]string{"disable", unit}, deadline, true); err != nil {
		return "", err
	}
	rc, err := s.serviceCommand([]string{"is-active", "--quiet", unit}, deadline, false)
	if err != nil {
		return "", err
	}
	if rc == 0 {
		return "", fmt.Errorf("%w: connector unit still active", ErrCredentials)
	}
	old["phase"] = "stopped"
	rewritten, err := json.Marshal(old)
	if err != nil {
		return "", err
	}
	if err := s.writeServiceFile(manifestPath, rewritten); err != nil {
		return "", err
	}
	return "stopped", nil
}

// Unit and file names. New installs use the openwises- prefix. A host
// that still has the pre-rename manifests keeps using those
// names until the host rename (scripts since removed) renames them;
// the legacy names are read for one release only.
const (
	connectorUnitPrefix           = "openwises-connector-"
	legacyConnectorUnitPrefix     = legacybrand.ConnectorUnitPrefix
	webOriginDropIn               = "91-openwises-public-origin.conf"
	legacyWebOriginDropIn         = legacybrand.WebOriginDropIn
	webOriginManifestPrefix       = "openwises-web-origin-"
	legacyWebOriginManifestPrefix = legacybrand.WebOriginManifestPrefix
)

// preferNew returns newPath unless only legacyPath exists.
func preferNew(newPath, legacyPath string) string {
	if _, err := os.Lstat(newPath); err != nil {
		if _, err := os.Lstat(legacyPath); err == nil {
			return legacyPath
		}
	}
	return newPath
}

// connectorUnitFor is the connector unit for instanceID in dir: the
// openwises- name, or the pre-rename name while only its manifest
// exists.
func connectorUnitFor(dir, instanceID string) string {
	h := sha256Hex([]byte(instanceID))
	unit := connectorUnitPrefix + h + ".service"
	if dir == "" {
		return unit
	}
	legacy := legacyConnectorUnitPrefix + h + ".service"
	return strings.TrimSuffix(filepath.Base(preferNew(filepath.Join(dir, unit+".json"), filepath.Join(dir, legacy+".json"))), ".json")
}

// legacyConnectorUnitContent is the unit text written before the rename;
// an owned unit with this text is accepted (and rewritten on the next
// change) instead of failing as a content mismatch.
func legacyConnectorUnitContent(binary, tokenFile string) string {
	return strings.Replace(connectorUnitContent(binary, tokenFile), "Description=OpenWises instance connector", "Description="+legacybrand.ConnectorDescription, 1)
}

func connectorUnitContent(binary, tokenFile string) string {
	return "[Unit]\nDescription=OpenWises instance connector\nAfter=network-online.target\n[Service]\nType=exec\nExecStart=" + binary + " tunnel --no-autoupdate run --token-file " + tokenFile + "\nRestart=on-failure\nRestartSec=5\nNoNewPrivileges=yes\nUMask=0077\n[Install]\nWantedBy=default.target\n"
}

func contextMap(public ConnectorPublic, binary, tokenFile, version string) map[string]any {
	return map[string]any{
		"instance_id": public.InstanceID, "hostname": public.Hostname,
		"tunnel_id": public.TunnelID, "binary": binary,
		"token_file": tokenFile, "version": version,
	}
}

// movedContext reports whether old equals want except that old records the
// pre-rename hostname want's ows hostname moved from (HostnameMove).
func movedContext(old, want map[string]any) bool {
	oldHost, _ := old["hostname"].(string)
	newHost, _ := want["hostname"].(string)
	zone := ""
	if i := strings.Index(newHost, "."); i >= 0 {
		zone = newHost[i+1:]
	}
	if !HostnameMove(oldHost, newHost, zone) {
		return false
	}
	alt := map[string]any{}
	for k, v := range want {
		alt[k] = v
	}
	alt["hostname"] = oldHost
	return deepEqualJSON(old, alt)
}

// orderedContext writes the manifest context in Python's insertion
// order (public fields, then binary, token_file, version).
func orderedContext(public ConnectorPublic, binary, tokenFile, version string) string {
	var sb strings.Builder
	sb.WriteString("{")
	sb.WriteString(pyJSONString("instance_id") + ":" + pyJSONString(public.InstanceID) + ",")
	sb.WriteString(pyJSONString("hostname") + ":" + pyJSONString(public.Hostname) + ",")
	sb.WriteString(pyJSONString("tunnel_id") + ":" + pyJSONString(public.TunnelID) + ",")
	sb.WriteString(pyJSONString("binary") + ":" + pyJSONString(binary) + ",")
	sb.WriteString(pyJSONString("token_file") + ":" + pyJSONString(tokenFile) + ",")
	sb.WriteString(pyJSONString("version") + ":" + pyJSONString(version))
	sb.WriteString("}")
	return sb.String()
}

func connectorManifest(contextJSON, digest, phase, unitSHA string) []byte {
	return []byte(`{"context":` + contextJSON +
		`,"digest":` + pyJSONString(digest) +
		`,"phase":` + pyJSONString(phase) +
		`,"unit_sha256":` + pyJSONString(unitSHA) + "}")
}

func deepEqualJSON(a, b map[string]any) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		bv, ok := b[k]
		if !ok || fmt.Sprint(v) != fmt.Sprint(bv) {
			return false
		}
	}
	return true
}

// WebOriginService ports UserWebOriginService.
type WebOriginService struct {
	serviceCore
	Unit       string
	UnitSHA256 string
}

// NewWebOriginService builds a web-origin service.
func NewWebOriginService(dir, version, unit, unitSHA string, runner CommandRunner, enabled bool) *WebOriginService {
	return &WebOriginService{
		serviceCore: serviceCore{dir: dir, Version: version, Runner: runner, Enabled: enabled},
		Unit:        unit, UnitSHA256: unitSHA,
	}
}

var webUnitPattern = regexp.MustCompile(`^(openwises|` + legacybrand.Word + `)-[a-z0-9-]{1,80}\.service$`)

// EnsureConfigured ports UserWebOriginService.ensure_configured, plus the
// phase A move of a drop-in applied under the pre-rename names
// (legacy_migrate.go).
func (s *WebOriginService) EnsureConfigured(public ConnectorPublic) (string, error) {
	oldManifest := ""
	if s.validate() == nil && webUnitPattern.MatchString(s.Unit) && validatePublic(public) == nil {
		oldManifest = s.adoptLegacyWebOrigin()
	}
	state, err := s.ensureConfigured(public)
	if oldManifest != "" {
		if err != nil {
			s.dropWebOriginAdoption()
		} else {
			_ = os.Remove(oldManifest)
		}
	}
	return state, err
}

func (s *WebOriginService) ensureConfigured(public ConnectorPublic) (string, error) {
	if err := s.validate(); err != nil {
		return "", err
	}
	if !webUnitPattern.MatchString(s.Unit) || strings.HasPrefix(s.Unit, connectorUnitPrefix) || strings.HasPrefix(s.Unit, legacyConnectorUnitPrefix) {
		return "", fmt.Errorf("%w: web origin unit required", ErrCredentials)
	}
	if !sha256Pattern.MatchString(s.UnitSHA256) {
		return "", fmt.Errorf("%w: web origin unit sha256 required", ErrCredentials)
	}
	if err := validatePublic(public); err != nil {
		return "", err
	}
	unitPath := filepath.Join(s.dir, s.Unit)
	unitBytes, err := s.serviceFile(unitPath, true)
	if err != nil {
		return "", err
	}
	if sha256Hex(unitBytes) != s.UnitSHA256 {
		return "", fmt.Errorf("%w: web origin unit sha256 mismatch", ErrCredentials)
	}
	dropDir := filepath.Join(s.dir, s.Unit+".d")
	if st, err := os.Lstat(dropDir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: web origin drop dir must not be a symlink", ErrCredentials)
		}
		if !st.IsDir() {
			return "", fmt.Errorf("%w: web origin drop dir must be a directory", ErrCredentials)
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || sys.Uid != uint32(os.Getuid()) {
			return "", fmt.Errorf("%w: web origin drop dir owner required", ErrCredentials)
		}
		if st.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("%w: web origin drop dir permissions required", ErrCredentials)
		}
	} else {
		if err := os.Mkdir(dropDir, 0o700); err != nil {
			return "", fmt.Errorf("%w: %w", ErrCredentials, err)
		}
	}
	target := preferNew(filepath.Join(dropDir, webOriginDropIn), filepath.Join(dropDir, legacyWebOriginDropIn))
	content := "[Service]\nEnvironment=\"PLATFORM_BASE_URL=https://" + public.Hostname + "\"\n"
	secondLine := "Environment=\"PLATFORM_BASE_URL=https://" + public.Hostname + "\""
	entries, err := os.ReadDir(dropDir)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".conf") || name == filepath.Base(target) {
			continue
		}
		raw, err := s.serviceFile(filepath.Join(dropDir, name), true)
		if err != nil {
			return "", err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "PLATFORM_BASE_URL") && strings.TrimSpace(line) != secondLine {
				return "", fmt.Errorf("%w: foreign platform base url override", ErrCredentials)
			}
		}
	}
	manifestPath := preferNew(filepath.Join(s.dir, webOriginManifestPrefix+sha256Hex([]byte(s.Unit))+".json"), filepath.Join(s.dir, legacyWebOriginManifestPrefix+sha256Hex([]byte(s.Unit))+".json"))
	contextJSON := `{"instance_id":` + pyJSONString(public.InstanceID) +
		`,"hostname":` + pyJSONString(public.Hostname) +
		`,"tunnel_id":` + pyJSONString(public.TunnelID) +
		`,"unit":` + pyJSONString(s.Unit) +
		`,"unit_sha256":` + pyJSONString(s.UnitSHA256) + `}`
	var old map[string]any
	manifestExists := false
	movedFrom := "" // the pre-rename hostname when this call moves the node
	if _, err := os.Lstat(manifestPath); err == nil {
		manifestExists = true
		raw, err := os.ReadFile(manifestPath)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrCredentials, err)
		}
		if err := json.Unmarshal(raw, &old); err != nil {
			return "", fmt.Errorf("%w: %w", ErrCredentials, err)
		}
		oldCtx, ok := old["context"].(map[string]any)
		want := map[string]any{
			"instance_id": public.InstanceID, "hostname": public.Hostname,
			"tunnel_id": public.TunnelID, "unit": s.Unit, "unit_sha256": s.UnitSHA256,
		}
		if ok && !deepEqualJSON(oldCtx, want) && movedContext(oldCtx, want) {
			movedFrom, _ = oldCtx["hostname"].(string)
		} else if !ok || !deepEqualJSON(oldCtx, want) {
			return "", fmt.Errorf("%w: web origin context mismatch", ErrCredentials)
		}
	} else if _, err := os.Lstat(target); err == nil {
		return "", fmt.Errorf("%w: unowned web origin target", ErrCredentials)
	}
	oldContent := "[Service]\nEnvironment=\"PLATFORM_BASE_URL=https://" + movedFrom + "\"\n"
	if raw, err := os.ReadFile(target); err == nil && string(raw) != content && (movedFrom == "" || string(raw) != oldContent) {
		return "", fmt.Errorf("%w: web origin target content mismatch", ErrCredentials)
	}
	deadline := time.Now().Add(connectorServiceTimeout)
	if movedFrom != "" {
		// before the pending manifest: a retry still sees the move
		if err := s.moveIDESSO(movedFrom, public.Hostname, deadline); err != nil {
			return "", err
		}
	}
	if manifestExists && movedFrom == "" {
		oldPhase, _ := old["phase"].(string)
		if oldPhase == "applied" {
			if _, err := os.Stat(target); err == nil {
				rc, err := s.serviceCommand([]string{"is-active", "--quiet", s.Unit}, deadline, false)
				if err != nil {
					return "", err
				}
				if rc == 0 {
					return "configured", nil
				}
			}
		}
	}
	if err := s.writeServiceFile(manifestPath, []byte(`{"context":`+contextJSON+`,"phase":"pending"}`)); err != nil {
		return "", err
	}
	if err := s.writeServiceFile(target, []byte(content)); err != nil {
		return "", err
	}
	if _, err := s.serviceCommand([]string{"daemon-reload"}, deadline, true); err != nil {
		return "", err
	}
	if _, err := s.serviceCommand([]string{"restart", s.Unit}, deadline, true); err != nil {
		return "", err
	}
	if _, err := s.serviceCommand([]string{"is-active", "--quiet", s.Unit}, deadline, true); err != nil {
		return "", err
	}
	if err := s.writeServiceFile(manifestPath, []byte(`{"context":`+contextJSON+`,"phase":"applied"}`)); err != nil {
		return "", err
	}
	return "configured", nil
}
