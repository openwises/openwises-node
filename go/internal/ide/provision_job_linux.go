//go:build linux

package ide

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/gatewaybaseurl"
	"openwises/platform/internal/ideextensions"
	"openwises/platform/internal/nodeidentity"
)

const provisionJobProtocol = "openwises-ide-provision-job-v1"
const provisionJobConfigPrefix = ".openwises-ide-provision-job-"
const provisionJobRoot = "/run/openwises-ide-provision-jobs"

var ErrProvisionJob = errors.New("OpenWises IDE provisioning job unavailable; inspect deployment")
var ErrProvisionJobPermission = errors.New("OpenWises IDE provisioning job requires existing authorized root/sudo context")
var ErrProvisionJobNativeAuthority = errors.New("OpenWises Codex provisioning requires current model, Responses and strict quota authority")

// ProvisionJobConfiguration is immutable service-owned manifest DATA. It
// grants no HTTP/account/OS permission. ConfigDirectory supplies only the
// existing fixed master.key; neither secret values nor renderer paths are args.
type ProvisionJobConfiguration struct {
	Protocol         string `json:"protocol"`
	Enabled          bool   `json:"enabled"`
	ConfigDirectory  string `json:"config_directory"`
	GatewayPublicURL string `json:"gateway_public_url"`
	PortalOrigin     string `json:"portal_origin"`
	Bind             string `json:"bind"`
	BasePort         int    `json:"base_port"`
	SeedPath         string `json:"seed_path"`
	SeedSHA256       string `json:"seed_sha256"`
	WorkerPath       string `json:"worker_path"`
	WorkerSHA256     string `json:"worker_sha256"`
	CodeServerSHA256 string `json:"code_server_sha256"`
	StartupSHA256    string `json:"startup_sha256"`
	// WorkspaceGatewayURL is optional (absent from older manifests, which
	// keep their bytes and digest): the in-machine proxy address written
	// into workspace profiles.
	WorkspaceGatewayURL string `json:"workspace_gateway_url,omitempty"`
	// Codex at provision (owner 2026-11-14): the service job's Codex bridge
	// pins, all four or none. With them, provisioning configures Codex for
	// the codex/all groups (no admin IDE start needed for a new seat).
	CodexGatewayPath    string `json:"codex_gateway_path,omitempty"`
	CodexGatewaySHA256  string `json:"codex_gateway_sha256,omitempty"`
	CodexLauncherPath   string `json:"codex_launcher_path,omitempty"`
	CodexLauncherSHA256 string `json:"codex_launcher_sha256,omitempty"`
}

// codexWired reports the four Codex bridge pins.
func (c ProvisionJobConfiguration) codexWired() bool {
	return c.CodexGatewayPath != "" && c.CodexLauncherPath != ""
}

func (ProvisionJobConfiguration) String() string     { return "OpenWisesIDEJobConfiguration(redacted)" }
func (v ProvisionJobConfiguration) GoString() string { return v.String() }

func provisionJobPath(s string) bool {
	return filepath.IsAbs(s) && filepath.Clean(s) == s && s != "/" && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 }) < 0
}
func decodeProvisionJob(raw []byte) (ProvisionJobConfiguration, error) {
	var c ProvisionJobConfiguration
	if len(raw) > 16384 {
		return c, ErrProvisionJob
	}
	v, e := identity.ParseStrictJSON(raw)
	m, ok := v.(map[string]any)
	_, wsPresent := m["workspace_gateway_url"]
	codexKeys := 0
	for _, k := range []string{"codex_gateway_path", "codex_gateway_sha256", "codex_launcher_path", "codex_launcher_sha256"} {
		if _, ok := m[k]; ok {
			codexKeys++
		}
	}
	want := 13
	if wsPresent {
		want++
	}
	if codexKeys != 0 && codexKeys != 4 {
		return c, ErrProvisionJob
	}
	want += codexKeys
	if e != nil || !ok || len(m) != want {
		return c, ErrProvisionJob
	}
	for _, v := range m {
		if v == nil {
			return c, ErrProvisionJob
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || c.Protocol != provisionJobProtocol || !provisionJobPath(c.ConfigDirectory) || !provisionJobPath(c.SeedPath) || !provisionJobPath(c.WorkerPath) || !extensionDigest(c.SeedSHA256) || !extensionDigest(c.WorkerSHA256) || !extensionDigest(c.CodeServerSHA256) || (c.StartupSHA256 != "" && !extensionDigest(c.StartupSHA256)) || c.BasePort < 1 || c.BasePort >= 65535 {
		return ProvisionJobConfiguration{}, ErrProvisionJob
	}
	if codexKeys == 4 && (!provisionJobPath(c.CodexGatewayPath) || !provisionJobPath(c.CodexLauncherPath) || !extensionDigest(c.CodexGatewaySHA256) || !extensionDigest(c.CodexLauncherSHA256)) {
		return ProvisionJobConfiguration{}, ErrProvisionJob
	}
	a, e := netip.ParseAddr(c.Bind)
	if e != nil || a.Zone() != "" {
		return ProvisionJobConfiguration{}, ErrProvisionJob
	}
	if _, e := gatewaybaseurl.NormalizeWorkspace(c.WorkspaceGatewayURL); wsPresent && e != nil {
		return ProvisionJobConfiguration{}, ErrProvisionJob
	}
	for _, s := range []string{c.GatewayPublicURL, c.PortalOrigin} {
		u, e := url.Parse(s)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return ProvisionJobConfiguration{}, ErrProvisionJob
		}
	}
	return c, nil
}

// Writing a manifest is not executing a job. Enabled defaults false. Root
// cannot masquerade as the nonroot service owner through this public writer.
func WriteProvisionJobConfiguration(dir string, c ProvisionJobConfiguration) (string, error) {
	if os.Geteuid() <= 0 {
		return "", ErrProvisionJobPermission
	}
	return writeProvisionJobConfiguration(dir, c, os.Geteuid())
}
func writeProvisionJobConfiguration(dir string, c ProvisionJobConfiguration, owner int) (string, error) {
	if _, _, e := jobDataDirectory(dir, owner); e != nil {
		return "", ErrProvisionJob
	}
	c.Protocol = provisionJobProtocol
	raw, e := json.Marshal(c)
	if e != nil {
		return "", ErrProvisionJob
	}
	if _, e = decodeProvisionJob(raw); e != nil {
		return "", e
	}
	sum := sha256.Sum256(raw)
	path := filepath.Join(dir, provisionJobConfigPrefix+hex.EncodeToString(sum[:])+".json")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if os.IsExist(e) {
		old, e := readProvisionJobConfiguration(path, owner)
		if e != nil || old != c {
			return "", ErrProvisionJob
		}
		return path, nil
	}
	if e != nil {
		return "", ErrProvisionJob
	}
	n, we := f.Write(raw)
	se := f.Sync()
	ce := f.Close()
	if n != len(raw) || we != nil || se != nil || ce != nil {
		return "", ErrProvisionJob
	}
	if _, e = readProvisionJobConfiguration(path, owner); e != nil {
		return "", e
	}
	return path, nil
}
func readProvisionJobConfiguration(path string, owner int) (ProvisionJobConfiguration, error) {
	var c ProvisionJobConfiguration
	if !provisionJobPath(path) {
		return c, ErrProvisionJob
	}
	if _, _, e := jobDataDirectory(filepath.Dir(path), owner); e != nil {
		return c, ErrProvisionJob
	}
	n := filepath.Base(path)
	if !strings.HasPrefix(n, provisionJobConfigPrefix) || !strings.HasSuffix(n, ".json") {
		return c, ErrProvisionJob
	}
	digest := strings.TrimSuffix(strings.TrimPrefix(n, provisionJobConfigPrefix), ".json")
	if !extensionDigest(digest) {
		return c, ErrProvisionJob
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return c, ErrProvisionJob
	}
	defer f.Close()
	before, e := f.Stat()
	if e != nil || !jobPrivate(before, owner, false) || before.Size() > 16384 {
		return c, ErrProvisionJob
	}
	raw, e := io.ReadAll(io.LimitReader(f, 16385))
	sum := sha256.Sum256(raw)
	if e != nil || len(raw) > 16384 || hex.EncodeToString(sum[:]) != digest {
		return c, ErrProvisionJob
	}
	after, e := os.Lstat(path)
	if e != nil || !os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return c, ErrProvisionJob
	}
	return decodeProvisionJob(raw)
}

// Exact instance crypto.py/store.go AES-GCM format, not the central portal's
// Fernet cipher: existing master.key32, nonce12 prefix, AAD "gateway-key".
type provisionJobCrypto struct{ aead cipher.AEAD }

func readProvisionJobCrypto(dir string, owner int) (*provisionJobCrypto, error) {
	if !provisionJobPath(dir) {
		return nil, ErrProvisionJob
	}
	real, e := filepath.EvalSymlinks(dir)
	if e != nil || real != dir {
		return nil, ErrProvisionJob
	}
	d, e := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, ErrProvisionJob
	}
	defer d.Close()
	info, e := d.Stat()
	if e != nil || !jobPrivate(info, owner, true) {
		return nil, ErrProvisionJob
	}
	fd, e := syscall.Openat(int(d.Fd()), "master.key", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrProvisionJob
	}
	f := os.NewFile(uintptr(fd), "existing-instance-master-key")
	defer f.Close()
	before, e := f.Stat()
	if e != nil || !jobPrivate(before, owner, false) || before.Size() != 32 {
		return nil, ErrProvisionJob
	}
	key := make([]byte, 33)
	n, e := io.ReadFull(f, key)
	if e != io.ErrUnexpectedEOF || n != 32 {
		return nil, ErrProvisionJob
	}
	defer clear(key)
	after, e := f.Stat()
	if e != nil || !os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return nil, ErrProvisionJob
	}
	block, e := aes.NewCipher(key[:32])
	if e != nil {
		return nil, ErrProvisionJob
	}
	a, e := cipher.NewGCM(block)
	if e != nil {
		return nil, ErrProvisionJob
	}
	return &provisionJobCrypto{a}, nil
}
func (c *provisionJobCrypto) encrypt(s string) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, ErrProvisionJob
	}
	n := make([]byte, c.aead.NonceSize())
	if _, e := rand.Read(n); e != nil {
		return nil, ErrProvisionJob
	}
	return c.aead.Seal(n, n, []byte(s), []byte("gateway-key")), nil
}
func (c *provisionJobCrypto) decrypt(s string) (string, error) {
	if c == nil || c.aead == nil || len(s) < c.aead.NonceSize()+c.aead.Overhead() {
		return "", ErrProvisionJob
	}
	raw := []byte(s)
	n := c.aead.NonceSize()
	plain, e := c.aead.Open(nil, raw[:n], raw[n:], []byte("gateway-key"))
	if e != nil || !utf8.Valid(plain) {
		return "", ErrProvisionJob
	}
	return string(plain), nil
}

func openProvisionJobDB(ctx context.Context, dir string, owner int) (*sql.DB, os.FileInfo, error) {
	path, info, e := jobDataDirectory(dir, owner)
	if e != nil {
		return nil, nil, ErrProvisionJob
	}
	if e = provisionJobSidecars(dir, owner); e != nil {
		return nil, nil, e
	}
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("mode", "rw")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return nil, nil, ErrProvisionJob
	}
	db.SetMaxOpenConns(1)
	if e = db.PingContext(ctx); e != nil {
		db.Close()
		return nil, nil, ErrProvisionJob
	}
	if e = provisionJobPhysical(ctx, db, dir, owner, info); e != nil {
		db.Close()
		return nil, nil, e
	}
	return db, info, nil
}
func provisionJobPhysical(ctx context.Context, db *sql.DB, dir string, owner int, before os.FileInfo) error {
	path, after, e := jobDataDirectory(dir, owner)
	if e != nil || !os.SameFile(before, after) {
		return ErrProvisionJob
	}
	if e = provisionJobSidecars(dir, owner); e != nil {
		return e
	}
	rows, e := db.QueryContext(ctx, "PRAGMA database_list")
	if e != nil {
		return ErrProvisionJob
	}
	found := false
	valid := true
	for rows.Next() {
		var seq int
		var name, file string
		if rows.Scan(&seq, &name, &file) != nil {
			valid = false
			break
		}
		if name == "main" {
			found = file == path
		} else if name != "temp" {
			valid = false
		}
	}
	re := rows.Err()
	ce := rows.Close()
	if !valid || !found || re != nil || ce != nil {
		return ErrProvisionJob
	}
	var fk int
	if db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk) != nil || fk != 1 {
		return ErrProvisionJob
	}
	return nil
}

// The live nonroot instance owns its existing WAL/SHM lifecycle. This root job
// may only join that already-open WAL DB; it never switches journal mode or
// creates/repairs root-owned sidecars in the service directory. Rebuild/reopen
// the actual service before retrying an absent/unsupported storage lifecycle.
func provisionJobSidecars(dir string, owner int) error {
	f, e := os.OpenFile(filepath.Join(dir, "platform.db"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return ErrProvisionJob
	}
	var header [100]byte
	_, e = io.ReadFull(f, header[:])
	ce := f.Close()
	if e != nil || ce != nil || string(header[:16]) != "SQLite format 3\x00" || header[18] != 2 || header[19] != 2 {
		return ErrProvisionJob
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		info, e := os.Lstat(filepath.Join(dir, "platform.db"+suffix))
		if e != nil || !jobPrivate(info, owner, false) {
			return ErrProvisionJob
		}
	}
	return nil
}

// Explicit getters are for a private authenticated caller. Default formatting
// cannot disclose the one-time password; the command emits it only on success.
type ProvisionJobResult struct {
	userID                      int64
	attempted, unknown, cleanup bool
	provisioned                 Provisioned
}

func (v ProvisionJobResult) UserID() int64            { return v.userID }
func (v ProvisionJobResult) Attempted() bool          { return v.attempted }
func (v ProvisionJobResult) OutcomeUnknown() bool     { return v.unknown }
func (v ProvisionJobResult) CleanupPending() bool     { return v.cleanup }
func (v ProvisionJobResult) Provisioned() Provisioned { return v.provisioned }
func (ProvisionJobResult) String() string             { return "OpenWisesProvisionJobResult(redacted)" }
func (v ProvisionJobResult) GoString() string         { return v.String() }
func (ProvisionJobResult) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesProvisionJobResult"}`), nil
}

type provisionJobDependencies struct {
	root      string
	euid      func() int
	owner     func() (int, error)
	now       func() time.Time
	lookup    func(string) (ManagedHome, error)
	runner    Runner
	provision func(context.Context, *Provisioner, int64, string) (Provisioned, error)
}

func defaultProvisionJobDependencies() provisionJobDependencies {
	return provisionJobDependencies{root: provisionJobRoot, euid: os.Geteuid, owner: func() (int, error) {
		n, e := strconv.Atoi(os.Getenv("SUDO_UID"))
		if e != nil || n <= 0 {
			return 0, ErrProvisionJobPermission
		}
		return n, nil
	}, now: time.Now, lookup: LookupManagedHome, runner: ExecRunner{}, provision: func(ctx context.Context, p *Provisioner, id int64, actor string) (Provisioned, error) {
		return p.Provision(ctx, id, actor)
	}}
}
func RunProvisionJob(ctx context.Context, path string, id int64, actor string) (ProvisionJobResult, error) {
	return runProvisionJob(ctx, path, id, actor, defaultProvisionJobDependencies())
}

func runProvisionJob(ctx context.Context, path string, id int64, actor string, deps provisionJobDependencies) (out ProvisionJobResult, err error) {
	if deps.euid == nil || deps.euid() != 0 || deps.owner == nil || deps.lookup == nil || deps.provision == nil || id <= 0 {
		return out, ErrProvisionJobPermission
	}
	owner, e := deps.owner()
	if e != nil || owner <= 0 {
		return out, ErrProvisionJobPermission
	}
	if actor == "" || len(actor) > 180 || !utf8.ValidString(actor) || strings.IndexFunc(actor, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return out, ErrProvisionJob
	}
	cfg, e := readProvisionJobConfiguration(path, owner)
	if e != nil {
		return out, e
	}
	if !cfg.Enabled {
		return out, ErrDisabled
	}
	dir := filepath.Dir(path)
	db, info, e := openProvisionJobDB(ctx, dir, owner)
	if e != nil {
		return out, e
	}
	defer func() {
		// The web process only sees provision_job_incomplete: keep the
		// reason (error text only, no credentials) in the node audit.
		if err != nil {
			reason := err.Error()
			if len(reason) > 400 {
				reason = reason[:400]
			}
			_, _ = db.ExecContext(context.Background(), `INSERT INTO main.audit_log(actor,action,target,detail,created_at) VALUES(?,?,?,?,?)`,
				"system", "ide.provision_job_failed", strconv.FormatInt(id, 10), reason, deps.now().Unix())
		}
		if db.Close() != nil {
			out.cleanup = true
			if err == nil {
				err = ErrProvisionJob
			}
		}
		if err != nil {
			out.provisioned.password = ""
		}
	}()
	service := &Service{Repo: SQLRepository{DB: db}, Enabled: true, Now: deps.now}
	var name, group string
	var hasIDE bool
	if e = db.QueryRowContext(ctx, `SELECT u.username,u.ugroup,EXISTS(SELECT 1 FROM main.ide_access i WHERE i.user_id=u.id) FROM main.users u WHERE u.id=?`, id).Scan(&name, &group, &hasIDE); e != nil {
		return out, ErrProvisionJob
	}
	if !hasIDE {
		if _, e = (&ExtensionBootstrap{worker: &ExtensionWorker{service: service, db: db}}).current(ctx, id, name); e != nil {
			return out, fmt.Errorf("extension bootstrap: %w", e)
		}
	}
	lock, e := extensionJobLock(deps.root, info, id)
	if e != nil {
		return out, e
	}
	defer lock.Close()
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	var freshName, freshGroup string
	var freshIDE bool
	if e = db.QueryRowContext(ctx, `SELECT u.username,u.ugroup,EXISTS(SELECT 1 FROM main.ide_access i WHERE i.user_id=u.id) FROM main.users u WHERE u.id=?`, id).Scan(&freshName, &freshGroup, &freshIDE); e != nil || freshName != name || freshGroup != group || freshIDE != hasIDE {
		return out, ErrProvisionJob
	}
	st := info.Sys().(*syscall.Stat_t)
	p := &Provisioner{Service: service, DB: db, BasePort: cfg.BasePort, Bind: cfg.Bind, LockDir: filepath.Join(deps.root, fmt.Sprintf("provision-%d-%d", st.Dev, st.Ino)), Home: deps.lookup}
	out.userID = id
	if hasIDE {
		if e = provisionJobPhysical(ctx, db, dir, owner, info); e != nil {
			return out, e
		}
		out.provisioned, e = deps.provision(ctx, p, id, actor)
		return out, e
	}
	// Provisioning writes Claude for claude/all, as the Python provision_ide
	// (configure_gateway). Codex is never configured at provision: the first
	// explicit start runs the Codex authority bridge (service job).
	if !serviceJobGroup(group) {
		return out, ErrConfiguration
	}
	key, e := readProvisionJobCrypto(cfg.ConfigDirectory, owner)
	if e != nil {
		return out, e
	}
	seedFile, e := protectedExtensionProgram(cfg.SeedPath, cfg.SeedSHA256, "openwises/platform/cmd/ide-provision-worker")
	if e != nil {
		return out, ErrProvisionJob
	}
	defer seedFile.Close()
	seed, e := LoadProvisionSeedWorker(seedFile, cfg.SeedSHA256)
	if e != nil {
		return out, e
	}
	defer seed.Close()
	seed.lookup = deps.lookup
	workerFile, e := protectedExtensionProgram(cfg.WorkerPath, cfg.WorkerSHA256, "openwises/platform/cmd/ide-extensions-worker")
	if e != nil {
		return out, ErrProvisionJob
	}
	defer workerFile.Close()
	jobDir, e := jobStageDirectory(deps.root, provisionJobRoot)
	if e != nil {
		return out, ErrProvisionJob
	}
	cache, scratch := filepath.Join(jobDir, "cache"), filepath.Join(jobDir, "scratch")
	var target, startupTarget string
	var stage *ideextensions.StagedVSIX
	defer func() {
		failed := false
		if stage != nil && stage.Remove() != nil {
			failed = true
		}
		for _, p := range []string{target, startupTarget, cache, scratch, jobDir} {
			if p != "" {
				if e := os.Remove(p); e != nil && !os.IsNotExist(e) {
					failed = true
				}
			}
		}
		if failed {
			out.cleanup = true
			if err == nil {
				err = ErrProvisionJob
			}
		}
	}()
	if os.Mkdir(cache, 0700) != nil || os.Mkdir(scratch, 0700) != nil {
		return out, ErrProvisionJob
	}
	sourceCache := filepath.Join(dir, "ide-extension-cache")
	if target, e = copyExtensionRootCache(filepath.Join(sourceCache, ideextensions.ApprovedCodexVSIXName), cache, owner, ideextensions.ApprovedVSIXSHA256); e == nil {
		stage, _ = ideextensions.StageApprovedCodexVSIXByMove(cache, scratch)
	}
	var startup *os.File
	if cfg.StartupSHA256 != "" {
		if startupTarget, e = copyExtensionRootCache(filepath.Join(sourceCache, extensionStartupCacheName), cache, owner, cfg.StartupSHA256); e == nil {
			startup, _ = os.OpenFile(startupTarget, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
			if startup != nil {
				defer startup.Close()
			}
		}
	}
	bootstrap, e := NewExtensionBootstrap(service, db, &ExtensionWorkerOptions{Enabled: true, WorkerFile: workerFile, WorkerSHA256: cfg.WorkerSHA256, CodeServerSHA256: cfg.CodeServerSHA256, CodexStage: stage, StartupFile: startup, StartupSHA256: cfg.StartupSHA256})
	if e != nil {
		return out, e
	}
	defer func() {
		if bootstrap.Close() != nil {
			out.cleanup = true
			if err == nil {
				err = ErrProvisionJob
			}
		}
	}()
	bootstrap.worker.lookup = deps.lookup
	claude := &ClaudeConfigurer{DB: db, Enabled: true, Now: deps.now, GatewayPublicURL: cfg.GatewayPublicURL, WorkspaceGatewayURL: cfg.WorkspaceGatewayURL, Decrypt: key.decrypt, Home: deps.lookup}
	var codex Configurer = codexAtStart{}
	if cfg.codexWired() {
		// The same bridge as the service job: never fails provisioning, the
		// outcome is audited as ide.codex.configure.
		codex = newCodexStartBridge(db, ServiceJobConfiguration{ConfigDirectory: cfg.ConfigDirectory, GatewayPublicURL: cfg.GatewayPublicURL,
			WorkspaceGatewayURL: cfg.WorkspaceGatewayURL, PortalOrigin: cfg.PortalOrigin,
			CodexGatewayPath: cfg.CodexGatewayPath, CodexGatewaySHA256: cfg.CodexGatewaySHA256,
			CodexLauncherPath: cfg.CodexLauncherPath, CodexLauncherSHA256: cfg.CodexLauncherSHA256},
			filepath.Join(dir, "platform.db"), owner, deps.now, deps.lookup)
	}
	service.Configurer = &BootstrapConfigurer{Bootstrap: bootstrap, Next: provisionGroupConfigurer(db, group, claude, codex)}
	p.Encrypt = key.encrypt
	p.Host = NewSystemd(deps.runner)
	p.Seed = seed
	// Defaults were already attempted synchronously before the real row. No
	// asynchronous queue or second sudo invocation is manufactured here.
	if e = provisionJobPhysical(ctx, db, dir, owner, info); e != nil {
		return out, e
	}
	out.attempted = true
	out.provisioned, e = deps.provision(ctx, p, id, actor)
	if e != nil {
		out.unknown = errors.Is(e, ErrProvisionUnknown)
		return out, e
	}
	if e = provisionJobPhysical(ctx, db, dir, owner, info); e != nil {
		out.unknown = true
		return out, ErrProvisionUnknown
	}
	return out, nil
}

// codexAtStart is the Codex half of provisioning when the provision
// configuration carries no Codex pins: nothing (the service job's bridge
// configures Codex at the next admin IDE start).
type codexAtStart struct{}

func (codexAtStart) ConfigureExisting(context.Context, int64, string) error { return nil }

func provisionGroupConfigurer(db *sql.DB, group string, claude, codex Configurer) Configurer {
	switch group {
	case "claude":
		return &GroupConfigurer{DB: db, Claude: claude}
	case "all":
		return &GroupConfigurer{DB: db, Claude: claude, Codex: codex}
	case "codex":
		return &GroupConfigurer{DB: db, Codex: codex}
	}
	return &GroupConfigurer{DB: db}
}
