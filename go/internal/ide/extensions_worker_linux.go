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
	"golang.org/x/sys/unix"
	"io"
	"openwises/platform/internal/ideextensions"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

var ErrExtensionsWorker = errors.New("OpenWises IDE extension worker unavailable or result unconfirmed")
var ErrExtensionsBusy = errors.New("OpenWises IDE extension worker already active")

type ExtensionWorkerOptions struct {
	Enabled                        bool
	WorkerFile                     *os.File
	WorkerSHA256, CodeServerSHA256 string
	CodexStage                     *ideextensions.StagedVSIX
	StartupFile                    *os.File
	StartupSHA256                  string
	ClaudeCodeFile                 *os.File
	ClaudeCodeSHA256               string
}

func (ExtensionWorkerOptions) String() string     { return "OpenWisesExtensionWorkerOptions(redacted)" }
func (v ExtensionWorkerOptions) GoString() string { return v.String() }
func (ExtensionWorkerOptions) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesExtensionWorkerOptions"}`), nil
}

type ExtensionWorker struct {
	mu                     sync.Mutex
	service                *Service
	db                     *sql.DB
	enabled, closed        bool
	worker, codex, startup *os.File
	claude                 *os.File
	claudeHash             string
	workerStat             syscall.Stat_t
	codeHash, startupHash  string
	lookup                 func(string) (ManagedHome, error)
	run                    func(context.Context, *os.File, *os.File, *os.File, ManagedHome, extensionRequest) (ideextensions.InstallResult, error)
	cancel                 context.CancelFunc
	done                   chan struct{}
	closeErr               error
	closeDone              chan struct{}
}
type ExtensionWorkerResult struct {
	Attempted, OutcomeUnknown bool
	Installation              ideextensions.InstallResult
}
type extensionRequest struct {
	Protocol   string `json:"protocol"`
	UserID     int64  `json:"user_id"`
	Username   string `json:"username"`
	CodeSHA    string `json:"code_sha256"`
	StartupSHA string `json:"startup_sha256"`
	ClaudeSHA  string `json:"claude_code_sha256,omitempty"`
	// claude is the pinned Claude Code VSIX handed to the worker as fd 6.
	claude *os.File
}

func extensionDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && strings.ToLower(s) == s
}
func extensionFile(file *os.File, digest string, max int64) (*os.File, syscall.Stat_t, error) {
	var st syscall.Stat_t
	if file == nil || !extensionDigest(digest) || syscall.Fstat(int(file.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || st.Mode&0022 != 0 || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) || st.Size <= 0 || st.Size > max {
		return nil, st, ErrExtensionsWorker
	}
	flags, flagErr := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if flagErr != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		return nil, st, ErrExtensionsWorker
	}
	h := sha256.New()
	if _, e := io.Copy(h, io.NewSectionReader(file, 0, max+1)); e != nil || hex.EncodeToString(h.Sum(nil)) != digest {
		return nil, st, ErrExtensionsWorker
	}
	var after syscall.Stat_t
	if syscall.Fstat(int(file.Fd()), &after) != nil || after.Dev != st.Dev || after.Ino != st.Ino || after.Size != st.Size || after.Mtim != st.Mtim || after.Ctim != st.Ctim {
		return nil, st, ErrExtensionsWorker
	}
	fd, e := syscall.Dup(int(file.Fd()))
	if e != nil {
		return nil, st, ErrExtensionsWorker
	}
	syscall.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), "owned-extension-worker-artifact"), st, nil
}
func NewExtensionWorker(service *Service, db *sql.DB, options *ExtensionWorkerOptions) (*ExtensionWorker, error) {
	w := &ExtensionWorker{service: service, db: db, lookup: LookupManagedHome, run: runExtensionWorker}
	if options == nil || !options.Enabled {
		return w, nil
	}
	if service == nil || db == nil || !(&OwnPasswordSetter{Service: service, DB: db}).sameRepository() || !extensionDigest(options.CodeServerSHA256) {
		return nil, ErrExtensionsWorker
	}
	f, st, e := extensionFile(options.WorkerFile, options.WorkerSHA256, 64<<20)
	if e != nil {
		return nil, e
	}
	info, e := buildinfo.Read(f)
	if e != nil || info.Path != "openwises/platform/cmd/ide-extensions-worker" || st.Mode&0001 == 0 {
		f.Close()
		return nil, ErrExtensionsWorker
	}
	w.worker = f
	w.workerStat = st
	w.enabled = true
	w.codeHash = options.CodeServerSHA256
	w.startupHash = options.StartupSHA256
	if options.CodexStage != nil {
		if c, e := os.Open(options.CodexStage.Path()); e == nil {
			w.codex, _, _ = extensionFile(c, ideextensions.ApprovedVSIXSHA256, ideextensions.MaxVSIXBytes)
			c.Close()
		}
	}
	if options.StartupFile != nil {
		w.startup, _, _ = extensionFile(options.StartupFile, options.StartupSHA256, 8<<20)
	}
	if options.ClaudeCodeFile != nil {
		if f, _, e := extensionFile(options.ClaudeCodeFile, options.ClaudeCodeSHA256, ideextensions.MaxVSIXBytes); e == nil {
			w.claude, w.claudeHash = f, options.ClaudeCodeSHA256
		}
	}
	return w, nil
}
func (w *ExtensionWorker) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	if w.closed {
		done := w.closeDone
		w.mu.Unlock()
		if done != nil {
			select {
			case <-done:
			case <-time.After(4 * time.Second):
				return ErrExtensionsWorker
			}
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.closeErr
	}
	w.closed = true
	w.closeDone = make(chan struct{})
	if w.cancel != nil {
		w.cancel()
	}
	done := w.done
	w.mu.Unlock()
	failed := false
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			failed = true
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, f := range []*os.File{w.worker, w.codex, w.startup, w.claude} {
		if f != nil && f.Close() != nil {
			failed = true
		}
	}
	if failed {
		w.closeErr = ErrExtensionsWorker
	}
	close(w.closeDone)
	return w.closeErr
}
func (w *ExtensionWorker) current(ctx context.Context, id int64) (User, string, error) {
	if w.service == nil || w.db == nil || id <= 0 || !(&OwnPasswordSetter{Service: w.service, DB: w.db}).sameRepository() {
		return User{}, "", ErrExtensionsWorker
	}
	var u User
	var expiry, port sql.NullInt64
	var key sql.NullString
	e := w.db.QueryRowContext(ctx, `SELECT u.id,u.username,u.status,u.expires_at,COALESCE(u.ssh_access,0)!=0,COALESCE(p.ssh_access,0)!=0,k.key_id,i.port FROM main.users u LEFT JOIN main.plans p ON p.id=u.plan_id LEFT JOIN main.gateway_keys k ON k.user_id=u.id LEFT JOIN main.ide_access i ON i.user_id=u.id WHERE u.id=?`, id).Scan(&u.ID, &u.Username, &u.Status, &expiry, &u.UserSSH, &u.PlanSSH, &key, &port)
	if e != nil || u.ID != id || !port.Valid || port.Int64 <= 0 || port.Int64 > 65535 || !key.Valid || strings.TrimSpace(key.String) == "" {
		return User{}, "", ErrExtensionsWorker
	}
	if _, e = SystemUsername(u.Username); e != nil {
		return User{}, "", ErrExtensionsWorker
	}
	u.ExpiresAt = expiry.Int64
	u.GatewayKey = true
	if e = w.service.eligible(u); e != nil {
		return User{}, "", e
	}
	return u, key.String, nil
}
func extensionDup(f *os.File) (*os.File, error) {
	if f == nil {
		return nil, nil
	}
	fd, e := syscall.Dup(int(f.Fd()))
	if e != nil {
		return nil, e
	}
	syscall.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), "borrowed-worker-artifact"), nil
}
func (w *ExtensionWorker) Install(ctx context.Context, id int64) (ExtensionWorkerResult, error) {
	var out ExtensionWorkerResult
	if w == nil {
		return out, ErrExtensionsWorker
	}
	preCtx, preCancel := context.WithTimeout(ctx, 3*time.Second)
	defer preCancel()
	w.mu.Lock()
	if !w.enabled || w.closed {
		w.mu.Unlock()
		return out, ErrDisabled
	}
	if w.done != nil {
		w.mu.Unlock()
		return out, ErrExtensionsBusy
	}
	u, key, e := w.current(preCtx, id)
	if e != nil {
		w.mu.Unlock()
		return out, e
	}
	sys, _ := SystemUsername(u.Username)
	home, e := w.lookup(sys)
	if e != nil || home.UID <= 0 || home.GID < 0 || uint64(home.UID) > uint64(^uint32(0)) || uint64(home.GID) > uint64(^uint32(0)) || (os.Geteuid() != 0 && (os.Geteuid() != home.UID || os.Getegid() != home.GID)) {
		w.mu.Unlock()
		return out, ErrExtensionsWorker
	}
	if ownPasswordPreflight(home) != nil {
		w.mu.Unlock()
		return out, ErrExtensionsWorker
	}
	var stat syscall.Stat_t
	if syscall.Fstat(int(w.worker.Fd()), &stat) != nil || stat.Dev != w.workerStat.Dev || stat.Ino != w.workerStat.Ino || stat.Size != w.workerStat.Size || stat.Mtim != w.workerStat.Mtim || stat.Ctim != w.workerStat.Ctim {
		w.mu.Unlock()
		return out, ErrExtensionsWorker
	}
	worker, e := extensionDup(w.worker)
	if e != nil {
		w.mu.Unlock()
		return out, ErrExtensionsWorker
	}
	codex, e := extensionDup(w.codex)
	if e != nil {
		worker.Close()
		w.mu.Unlock()
		return out, ErrExtensionsWorker
	}
	startup, e := extensionDup(w.startup)
	if e != nil {
		worker.Close()
		if codex != nil {
			codex.Close()
		}
		w.mu.Unlock()
		return out, ErrExtensionsWorker
	}
	claude, e := extensionDup(w.claude)
	if e != nil {
		claude = nil
	}
	if claude != nil {
		defer claude.Close()
	}
	defer worker.Close()
	if codex != nil {
		defer codex.Close()
	}
	if startup != nil {
		defer startup.Close()
	}
	runCtx, cancel := context.WithTimeout(ctx, 900*time.Second)
	done := make(chan struct{})
	w.cancel = cancel
	w.done = done
	run := w.run
	w.mu.Unlock()
	defer func() {
		cancel()
		w.mu.Lock()
		w.cancel = nil
		w.done = nil
		close(done)
		w.mu.Unlock()
	}()
	fresh, freshKey, e := w.current(runCtx, id)
	actual, lookupErr := w.lookup(sys)
	if e != nil || fresh != u || freshKey != key || lookupErr != nil || actual != home {
		return out, ErrExtensionsWorker
	}
	out.Attempted = true
	claudeHash := ""
	if claude != nil {
		claudeHash = w.claudeHash
	}
	result, e := run(runCtx, worker, codex, startup, home, extensionRequest{"openwises-ide-extensions-v1", id, u.Username, w.codeHash, w.startupHash, claudeHash, claude})
	out.Installation = result
	if e != nil {
		out.OutcomeUnknown = true
		return out, ErrExtensionsWorker
	}
	fresh, freshKey, e = w.current(runCtx, id)
	actual, lookupErr = w.lookup(sys)
	if e != nil || fresh != u || freshKey != key || lookupErr != nil || actual != home {
		out.OutcomeUnknown = true
		return out, ErrExtensionsWorker
	}
	if !result.Complete {
		return out, ideextensions.ErrInstallPartial
	}
	return out, nil
}
func runExtensionWorker(ctx context.Context, worker, codex, startup *os.File, home ManagedHome, request extensionRequest) (ideextensions.InstallResult, error) {
	var result ideextensions.InstallResult
	null, e := os.Open("/dev/null")
	if e != nil {
		return result, ErrExtensionsWorker
	}
	defer null.Close()
	if codex == nil {
		codex = null
	}
	if startup == nil {
		startup = null
	}
	claude := request.claude
	if claude == nil {
		claude = null
	}
	input, e := json.Marshal(request)
	if e != nil {
		return result, ErrExtensionsWorker
	}
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "install-defaults")
	cmd.Dir = home.Path
	cmd.Env = []string{"HOME=" + home.Path, "PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.ExtraFiles = []*os.File{worker, codex, startup, claude}
	cmd.Stdin = bytes.NewReader(input)
	var output bytes.Buffer
	cmd.Stdout = &limitedExtensionOutput{buffer: &output, max: 8192}
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if os.Geteuid() == 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(home.UID), Gid: uint32(home.GID), Groups: []uint32{uint32(home.GID)}}
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = time.Second
	if e = cmd.Start(); e != nil {
		return result, ErrExtensionsWorker
	}
	defer syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	runErr := cmd.Wait()
	var reply struct {
		Protocol string                      `json:"protocol"`
		Error    string                      `json:"error"`
		Result   ideextensions.InstallResult `json:"result"`
	}
	decoder := json.NewDecoder(&output)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reply) != nil || reply.Protocol != "openwises-ide-extensions-v1" || reply.Result.Protocol != reply.Protocol {
		return result, ErrExtensionsWorker
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return result, ErrExtensionsWorker
	}
	if runErr != nil {
		var exit *exec.ExitError
		if !errors.As(runErr, &exit) || exit.ExitCode() != 1 || reply.Error != "installation_incomplete" {
			return result, ErrExtensionsWorker
		}
	} else if reply.Error != "" {
		return result, ErrExtensionsWorker
	}
	return reply.Result, nil
}

type limitedExtensionOutput struct {
	buffer *bytes.Buffer
	max    int
}

func (w *limitedExtensionOutput) Write(p []byte) (int, error) {
	if len(p) > w.max-w.buffer.Len() {
		return 0, ErrExtensionsWorker
	}
	return w.buffer.Write(p)
}
