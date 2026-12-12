//go:build linux

package ide

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	_ "modernc.org/sqlite"
	"openwises/platform/internal/gatewaybaseurl"
	"openwises/platform/internal/ideextensions"
)

const extensionJobProtocol = "openwises-ide-extensions-job-v1"
const extensionJobRootDirectory = "/run/openwises-ide-extension-jobs"

// ideJobStageRoot holds the per-run stage directories (VSIX copies, hundreds
// of MB) on disk: /run is a small RAM tmpfs and a full /run blocks systemd.
// Locks stay under /run. Root-owned 0700, every run removes its own stage.
// Not under /var/lib/openwises: on the standard layout that is the service
// account home (not root-owned), and the parent check refused every run.
const ideJobStageRoot = "/var/lib/openwises-ide-stage/runs"

// jobStageDirectory returns a fresh private stage directory. The default
// roots stage under ideJobStageRoot; a test root keeps its own directory.
func jobStageDirectory(root, defaultRoot string) (string, error) {
	if root != defaultRoot {
		return os.MkdirTemp(root, "stage-")
	}
	parent := filepath.Dir(ideJobStageRoot)
	if e := os.Mkdir(parent, 0755); e != nil && !os.IsExist(e) {
		return "", e
	}
	if e := os.Mkdir(ideJobStageRoot, 0700); e != nil && !os.IsExist(e) {
		return "", e
	}
	for _, d := range []string{parent, ideJobStageRoot} {
		real, e := filepath.EvalSymlinks(d)
		info, le := os.Lstat(d)
		st, ok := info.Sys().(*syscall.Stat_t)
		if e != nil || le != nil || real != d || !ok || st.Uid != 0 || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return "", ErrExtensionJob
		}
	}
	info, e := os.Lstat(ideJobStageRoot)
	if e != nil || !jobPrivate(info, 0, true) {
		return "", ErrExtensionJob
	}
	return os.MkdirTemp(ideJobStageRoot, "stage-")
}

const extensionJobConfigPrefix = ".openwises-ide-extensions-job-"
const extensionStartupCacheName = "claude-startup-1.7.1.vsix"

var ErrExtensionJob = errors.New("OpenWises IDE extension job unavailable; inspect server deployment")
var ErrExtensionJobPermission = errors.New("OpenWises IDE extension job requires existing authorized root/sudo context")
var ErrExtensionJobBusy = errors.New("OpenWises IDE extension job already active")

// ExtensionJobConfiguration is deployment-owned non-secret manifest data.
// Root job reads the existing platform.db beside this private immutable file.
// Enabled is only a feature gate, not caller authorization or approval.
type ExtensionJobConfiguration struct {
	Protocol         string `json:"protocol"`
	Enabled          bool   `json:"enabled"`
	WorkerPath       string `json:"worker_path"`
	WorkerSHA256     string `json:"worker_sha256"`
	CodeServerSHA256 string `json:"code_server_sha256"`
	StartupSHA256    string `json:"startup_sha256"`
	// Optional: the pinned Claude Code VSIX (ide-extension-cache/<ClaudeCodeCacheName>).
	ClaudeCodeSHA256 string `json:"claude_code_sha256,omitempty"`
	// Optional (both or neither): lets --claude-config write the account's
	// Claude settings as root (portal "configure Claude"). Not authorization.
	ConfigDirectory  string `json:"config_directory,omitempty"`
	GatewayPublicURL string `json:"gateway_public_url,omitempty"`
	// Optional with the two above: the in-machine proxy address written
	// into the Claude profile instead of the public URL.
	WorkspaceGatewayURL string `json:"workspace_gateway_url,omitempty"`
}

func (ExtensionJobConfiguration) String() string {
	return "OpenWisesExtensionJobConfiguration(manifest)"
}
func (c ExtensionJobConfiguration) GoString() string { return c.String() }
func jobPrivate(info os.FileInfo, uid int, dir bool) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != uid || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if dir {
		return info.IsDir() && info.Mode().Perm() == 0700
	}
	return info.Mode().IsRegular() && info.Mode().Perm() == 0600 && st.Nlink == 1
}
func jobDataDirectory(dir string, owner int) (string, os.FileInfo, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", nil, ErrExtensionJob
	}
	actual, e := filepath.EvalSymlinks(dir)
	if e != nil || actual != dir {
		return "", nil, ErrExtensionJob
	}
	info, e := os.Lstat(dir)
	if e != nil || !jobPrivate(info, owner, true) {
		return "", nil, ErrExtensionJob
	}
	path := filepath.Join(dir, "platform.db")
	info, e = os.Lstat(path)
	if e != nil || !jobPrivate(info, owner, false) {
		return "", nil, ErrExtensionJob
	}
	return path, info, nil
}
func decodeExtensionJob(raw []byte) (ExtensionJobConfiguration, error) {
	var c ExtensionJobConfiguration
	if len(raw) > 16384 {
		return c, ErrExtensionJob
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return c, ErrExtensionJob
	}
	seen := map[string]bool{}
	for d.More() {
		t, e = d.Token()
		k, ok := t.(string)
		if e != nil || !ok || seen[k] {
			return c, ErrExtensionJob
		}
		seen[k] = true
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return c, ErrExtensionJob
		}
		var target any
		switch k {
		case "protocol":
			target = &c.Protocol
		case "enabled":
			target = &c.Enabled
		case "worker_path":
			target = &c.WorkerPath
		case "worker_sha256":
			target = &c.WorkerSHA256
		case "code_server_sha256":
			target = &c.CodeServerSHA256
		case "startup_sha256":
			target = &c.StartupSHA256
		case "claude_code_sha256":
			target = &c.ClaudeCodeSHA256
		case "config_directory":
			target = &c.ConfigDirectory
		case "gateway_public_url":
			target = &c.GatewayPublicURL
		case "workspace_gateway_url":
			target = &c.WorkspaceGatewayURL
		default:
			return c, ErrExtensionJob
		}
		if json.Unmarshal(v, target) != nil {
			return c, ErrExtensionJob
		}
	}
	if t, e = d.Token(); e != nil || t != json.Delim('}') {
		return c, ErrExtensionJob
	}
	var extra any
	if seen["config_directory"] != seen["gateway_public_url"] || (seen["config_directory"] && !extensionClaudeTarget(c)) || (seen["workspace_gateway_url"] && !seen["config_directory"]) {
		return c, ErrExtensionJob
	}
	if seen["workspace_gateway_url"] {
		if _, e := gatewaybaseurl.NormalizeWorkspace(c.WorkspaceGatewayURL); e != nil {
			return c, ErrExtensionJob
		}
	}
	if d.Decode(&extra) != io.EOF || !extensionConfigFieldCount(len(seen), seen["claude_code_sha256"]) || (seen["claude_code_sha256"] && !extensionDigest(c.ClaudeCodeSHA256)) || c.Protocol != extensionJobProtocol || !extensionDigest(c.WorkerSHA256) || !extensionDigest(c.CodeServerSHA256) || (c.StartupSHA256 != "" && !extensionDigest(c.StartupSHA256)) {
		return c, ErrExtensionJob
	}
	return c, nil
}

// extensionConfigFieldCount: 6 base fields, +2 Claude settings target,
// +1 workspace gateway; the optional Claude Code pin adds one to any of them.
func extensionConfigFieldCount(n int, claudePin bool) bool {
	if claudePin {
		n--
	}
	return n == 6 || n == 8 || n == 9
}

func extensionClaudeTarget(c ExtensionJobConfiguration) bool {
	if !provisionJobPath(c.ConfigDirectory) {
		return false
	}
	u, e := url.Parse(c.GatewayPublicURL)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && strings.IndexFunc(c.GatewayPublicURL, func(r rune) bool { return r < 32 || r == 127 }) < 0
}
func readExtensionJobConfiguration(path string, owner int) (ExtensionJobConfiguration, os.FileInfo, error) {
	var zero ExtensionJobConfiguration
	if owner <= 0 || filepath.Base(path) == "." {
		return zero, nil, ErrExtensionJob
	}
	if _, _, e := jobDataDirectory(filepath.Dir(path), owner); e != nil {
		return zero, nil, e
	}
	name := filepath.Base(path)
	if !strings.HasPrefix(name, extensionJobConfigPrefix) || !strings.HasSuffix(name, ".json") {
		return zero, nil, ErrExtensionJob
	}
	expected := strings.TrimSuffix(strings.TrimPrefix(name, extensionJobConfigPrefix), ".json")
	if !extensionDigest(expected) {
		return zero, nil, ErrExtensionJob
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return zero, nil, ErrExtensionJob
	}
	defer f.Close()
	before, e := f.Stat()
	if e != nil || !jobPrivate(before, owner, false) || before.Size() > 16384 {
		return zero, nil, ErrExtensionJob
	}
	raw, e := io.ReadAll(io.LimitReader(f, 16385))
	if e != nil || len(raw) > 16384 {
		return zero, nil, ErrExtensionJob
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != expected {
		return zero, nil, ErrExtensionJob
	}
	after, e := os.Lstat(path)
	if e != nil || !os.SameFile(before, after) || after.Size() != before.Size() || after.ModTime() != before.ModTime() {
		return zero, nil, ErrExtensionJob
	}
	c, e := decodeExtensionJob(raw)
	return c, before, e
}

// WriteExtensionJobConfiguration creates only immutable service-owned0600
// metadata. The genuine nonroot server UID owns its existing700 data dir/DB.
// No job/bus/root action is performed, and default Enabled remains false.
func WriteExtensionJobConfiguration(dir string, c ExtensionJobConfiguration) (string, error) {
	uid := os.Geteuid()
	if uid <= 0 {
		return "", ErrExtensionJobPermission
	}
	return writeExtensionJobConfiguration(dir, c, uid)
}
func writeExtensionJobConfiguration(dir string, c ExtensionJobConfiguration, owner int) (string, error) {
	if _, _, e := jobDataDirectory(dir, owner); e != nil {
		return "", e
	}
	c.Protocol = extensionJobProtocol
	raw, e := json.Marshal(c)
	if e != nil {
		return "", ErrExtensionJob
	}
	if _, e = decodeExtensionJob(raw); e != nil {
		return "", e
	}
	sum := sha256.Sum256(raw)
	path := filepath.Join(dir, extensionJobConfigPrefix+hex.EncodeToString(sum[:])+".json")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if os.IsExist(e) {
		old, openErr := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if openErr != nil {
			return "", ErrExtensionJob
		}
		defer old.Close()
		info, statErr := old.Stat()
		if statErr != nil || !jobPrivate(info, owner, false) || info.Size() > 16384 {
			return "", ErrExtensionJob
		}
		existing, readErr := io.ReadAll(io.LimitReader(old, 16385))
		if readErr != nil || !bytes.Equal(existing, raw) {
			return "", ErrExtensionJob
		}
		return path, nil
	}
	if e != nil {
		return "", ErrExtensionJob
	}
	n, writeErr := f.Write(raw)
	syncErr := f.Sync()
	closeErr := f.Close()
	if n != len(raw) || writeErr != nil || syncErr != nil || closeErr != nil {
		return "", ErrExtensionJob
	}
	info, e := os.Lstat(path)
	if e != nil || !jobPrivate(info, owner, false) {
		return "", ErrExtensionJob
	}
	return path, nil
}

// Async execution must use a protected pathname, not a vanished scheduler FD.
func protectedExtensionProgram(path, digest, mainPath string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !strings.HasSuffix(filepath.Base(path), "-"+digest) {
		return nil, ErrExtensionJob
	}
	parts := strings.Split(strings.TrimPrefix(filepath.Dir(path), "/"), "/")
	current := "/"
	for _, p := range parts {
		current = filepath.Join(current, p)
		info, e := os.Lstat(current)
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, ErrExtensionJob
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0001 == 0 || (info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
			return nil, ErrExtensionJob
		}
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrExtensionJob
	}
	loaded, st, e := extensionFile(f, digest, 64<<20)
	f.Close()
	if e != nil {
		return nil, ErrExtensionJob
	}
	info, e := buildinfo.Read(loaded)
	if e != nil || info.Path != mainPath || st.Uid != 0 || st.Mode&0001 == 0 {
		loaded.Close()
		return nil, ErrExtensionJob
	}
	return loaded, nil
}
func openExtensionJobDB(ctx context.Context, dir string, owner int) (*sql.DB, os.FileInfo, error) {
	path, before, e := jobDataDirectory(dir, owner)
	if e != nil {
		return nil, nil, e
	}
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("mode", "ro")
	q.Add("_pragma", "query_only(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return nil, nil, ErrExtensionJob
	}
	db.SetMaxOpenConns(1)
	if e = db.PingContext(ctx); e != nil {
		db.Close()
		return nil, nil, ErrExtensionJob
	}
	var queryOnly int
	if e = db.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly); e != nil || queryOnly != 1 {
		db.Close()
		return nil, nil, ErrExtensionJob
	}
	_, after, e := jobDataDirectory(dir, owner)
	if e != nil || !os.SameFile(before, after) {
		db.Close()
		return nil, nil, ErrExtensionJob
	}
	return db, before, nil
}
func extensionJobLock(root string, dbInfo os.FileInfo, id int64) (*os.File, error) {
	st, ok := dbInfo.Sys().(*syscall.Stat_t)
	if !ok || id <= 0 {
		return nil, ErrExtensionJob
	}
	if e := os.Mkdir(root, 0700); e != nil && !os.IsExist(e) {
		return nil, ErrExtensionJob
	}
	real, e := filepath.EvalSymlinks(root)
	if e != nil || real != root {
		return nil, ErrExtensionJob
	}
	info, e := os.Lstat(root)
	if e != nil || !jobPrivate(info, 0, true) {
		return nil, ErrExtensionJob
	}
	path := filepath.Join(root, fmt.Sprintf("%d-%d-%d.lock", st.Dev, st.Ino, id))
	fd, e := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return nil, ErrExtensionJob
	}
	f := os.NewFile(uintptr(fd), "root-extension-job-lock")
	info, e = f.Stat()
	if e != nil || !jobPrivate(info, 0, false) {
		f.Close()
		return nil, ErrExtensionJob
	}
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		if e == syscall.EWOULDBLOCK || e == syscall.EAGAIN {
			return nil, ErrExtensionJobBusy
		}
		return nil, ErrExtensionJob
	}
	return f, nil
}

// Copy only the fixed public approved cache item into an ACTUAL root-owned
// private cache. The accepted StageApproved helper independently rehashes it.
func copyExtensionRootCache(source, rootCache string, owner int, digest string) (string, error) {
	base := filepath.Base(source)
	limit := int64(ideextensions.MaxVSIXBytes)
	if base == extensionStartupCacheName {
		limit = 8 << 20
	} else if base != ideextensions.ApprovedCodexVSIXName {
		return "", ErrExtensionJob
	}
	if !extensionDigest(digest) {
		return "", ErrExtensionJob
	}
	parent, e := os.OpenFile(filepath.Dir(source), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return "", ErrExtensionJob
	}
	defer parent.Close()
	dir, e := parent.Stat()
	if e != nil || !jobPrivate(dir, owner, true) {
		return "", ErrExtensionJob
	}
	fd, e := syscall.Openat(int(parent.Fd()), filepath.Base(source), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return "", ErrExtensionJob
	}
	f := os.NewFile(uintptr(fd), "approved-public-cache-source")
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !opened.Mode().IsRegular() {
		return "", ErrExtensionJob
	}
	st, ok := opened.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != owner || st.Nlink != 1 || st.Mode&0022 != 0 || st.Size <= 0 || st.Size > limit {
		return "", ErrExtensionJob
	}
	rootInfo, e := os.Lstat(rootCache)
	if e != nil || !jobPrivate(rootInfo, 0, true) {
		return "", ErrExtensionJob
	}
	target := filepath.Join(rootCache, base)
	out, e := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0400)
	if e != nil {
		return "", ErrExtensionJob
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(f, limit+1))
	syncErr := out.Sync()
	closeErr := out.Close()
	after, e := f.Stat()
	if copyErr != nil || syncErr != nil || closeErr != nil || e != nil || n != opened.Size() || n > limit || !os.SameFile(opened, after) || after.Size() != opened.Size() || after.ModTime() != opened.ModTime() || hex.EncodeToString(h.Sum(nil)) != digest {
		return target, ErrExtensionJob
	}
	return target, nil
}

type ExtensionJobResult struct {
	UserID                                                     int64
	Attempted, OutcomeUnknown                                  bool
	CodexStageAvailable, StartupStageAvailable, CleanupPending bool
	Installation                                               ExtensionWorkerResult
}
type extensionJobDependencies struct {
	rootDir string
	euid    func() int
	owner   func() (int, error)
	install func(context.Context, *ExtensionWorker, int64) (ExtensionWorkerResult, error)
}

func defaultExtensionJobDependencies() extensionJobDependencies {
	return extensionJobDependencies{rootDir: extensionJobRootDirectory, euid: os.Geteuid, owner: func() (int, error) {
		v, e := strconv.Atoi(os.Getenv("SUDO_UID"))
		if e != nil || v <= 0 {
			return 0, ErrExtensionJobPermission
		}
		return v, nil
	}, install: func(c context.Context, w *ExtensionWorker, id int64) (ExtensionWorkerResult, error) {
		return w.Install(c, id)
	}}
}
func RunExtensionJob(ctx context.Context, configPath string, id int64) (ExtensionJobResult, error) {
	return runExtensionJob(ctx, configPath, id, defaultExtensionJobDependencies())
}
func runExtensionJob(ctx context.Context, configPath string, id int64, deps extensionJobDependencies) (result ExtensionJobResult, err error) {
	result.UserID = id
	if deps.euid == nil || deps.euid() != 0 || deps.owner == nil || deps.install == nil || id <= 0 {
		return result, ErrExtensionJobPermission
	}
	owner, e := deps.owner()
	if e != nil || owner <= 0 {
		return result, ErrExtensionJobPermission
	}
	cfg, _, e := readExtensionJobConfiguration(configPath, owner)
	if e != nil {
		return result, e
	}
	if !cfg.Enabled {
		return result, ErrDisabled
	}
	db, before, e := openExtensionJobDB(ctx, filepath.Dir(configPath), owner)
	if e != nil {
		return result, e
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			result.CleanupPending = true
			if err == nil {
				err = ErrExtensionJob
			}
		}
	}()
	service := &Service{Repo: SQLRepository{DB: db}, Enabled: true}
	qualifier := &ExtensionWorker{service: service, db: db}
	user, key, e := qualifier.current(ctx, id)
	if e != nil {
		return result, e
	}
	lock, e := extensionJobLock(deps.rootDir, before, id)
	if e != nil {
		return result, e
	}
	defer lock.Close()
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	dir := filepath.Dir(configPath)
	_, after, e := jobDataDirectory(dir, owner)
	if e != nil || !os.SameFile(before, after) {
		return result, ErrExtensionJob
	}
	workerFile, e := protectedExtensionProgram(cfg.WorkerPath, cfg.WorkerSHA256, "openwises/platform/cmd/ide-extensions-worker")
	if e != nil {
		return result, e
	}
	defer workerFile.Close()
	jobDir, e := jobStageDirectory(deps.rootDir, extensionJobRootDirectory)
	if e != nil {
		return result, ErrExtensionJob
	}
	cache := filepath.Join(jobDir, "cache")
	scratch := filepath.Join(jobDir, "scratch")
	var target, startupTarget, claudeTarget string
	var stage *ideextensions.StagedVSIX
	defer func() {
		failed := false
		if stage != nil && stage.Remove() != nil {
			failed = true
		}
		for _, p := range []string{target, startupTarget, claudeTarget} {
			if p != "" {
				if e := os.Remove(p); e != nil && !os.IsNotExist(e) {
					failed = true
				}
			}
		}
		for _, p := range []string{cache, scratch, jobDir} {
			if e := os.Remove(p); e != nil && !os.IsNotExist(e) {
				failed = true
			}
		}
		if failed {
			result.CleanupPending = true
			if err == nil {
				err = ErrExtensionJob
			}
		}
	}()
	if os.Mkdir(cache, 0700) != nil || os.Mkdir(scratch, 0700) != nil {
		return result, ErrExtensionJob
	}
	sourceCache := filepath.Join(dir, "ide-extension-cache")
	cacheInfo, cacheErr := os.Lstat(sourceCache)
	cacheSafe := cacheErr == nil && jobPrivate(cacheInfo, owner, true)
	if cacheSafe {
		target, e = copyExtensionRootCache(filepath.Join(sourceCache, ideextensions.ApprovedCodexVSIXName), cache, owner, ideextensions.ApprovedVSIXSHA256)
		if e == nil {
			stage, e = ideextensions.StageApprovedCodexVSIXByMove(cache, scratch)
			if e == nil {
				result.CodexStageAvailable = true
			}
		}
	}
	var startup *os.File
	if cacheSafe && cfg.StartupSHA256 != "" {
		startupTarget, e = copyExtensionRootCache(filepath.Join(sourceCache, extensionStartupCacheName), cache, owner, cfg.StartupSHA256)
		if e == nil {
			startup, _ = os.OpenFile(startupTarget, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
			if startup != nil {
				defer startup.Close()
			}
		}
	}
	var claude *os.File
	if cacheSafe && cfg.ClaudeCodeSHA256 != "" {
		claudeTarget, e = copyExtensionRootCache(filepath.Join(sourceCache, ideextensions.ClaudeCodeCacheName), cache, owner, cfg.ClaudeCodeSHA256)
		if e == nil {
			claude, _ = os.OpenFile(claudeTarget, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
			if claude != nil {
				defer claude.Close()
			}
		}
	}
	configured, e := NewExtensionWorker(service, db, &ExtensionWorkerOptions{Enabled: true, WorkerFile: workerFile, WorkerSHA256: cfg.WorkerSHA256, CodeServerSHA256: cfg.CodeServerSHA256, CodexStage: stage, StartupFile: startup, StartupSHA256: cfg.StartupSHA256, ClaudeCodeFile: claude, ClaudeCodeSHA256: cfg.ClaudeCodeSHA256})
	if e != nil {
		return result, e
	}
	defer func() {
		if closeErr := configured.Close(); closeErr != nil {
			result.CleanupPending = true
			if err == nil {
				err = ErrExtensionJob
			}
		}
	}()
	result.StartupStageAvailable = configured.startup != nil
	fresh, freshKey, e := qualifier.current(ctx, id)
	if e != nil || fresh != user || freshKey != key {
		return result, ErrExtensionJob
	}
	result.Attempted = true
	result.Installation, e = deps.install(ctx, configured, id)
	if e != nil {
		result.OutcomeUnknown = result.Installation.OutcomeUnknown
		return result, ErrExtensionJob
	}
	_, after, e = jobDataDirectory(dir, owner)
	if e != nil || !os.SameFile(before, after) {
		result.OutcomeUnknown = true
		return result, ErrExtensionJob
	}
	fresh, freshKey, e = qualifier.current(ctx, id)
	if e != nil || fresh != user || freshKey != key {
		result.OutcomeUnknown = true
		return result, ErrExtensionJob
	}
	return result, nil
}
