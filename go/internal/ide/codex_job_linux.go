//go:build linux

package ide

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"debug/elf"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/codexownership"
	"openwises/platform/internal/codexprocess"
	"openwises/platform/internal/gateway"
)

// CodexJobOptions is trusted server assembly, not a renderer/configuration
// wire DTO. GatewayFile is an actual protected pinned native CLI descriptor;
// no arbitrary command prefix, shell, environment or selected models are input.
// Bootstrap and Artifact must already come from their real accepted producers.
// The existing 13-field job protocol is intentionally unchanged by this API.
type CodexJobOptions struct {
	Enabled                                                        bool
	DataDirectory, ConfigDirectory, GatewayPublicURL, PortalOrigin string
	GatewayFile                                                    *os.File
	GatewaySHA256                                                  string
	Artifact                                                       codexprocess.LauncherArtifact
	Bootstrap                                                      *ExtensionBootstrap
	// WorkspaceGatewayURL: in-machine proxy address for workspace profiles.
	WorkspaceGatewayURL string
}

func (CodexJobOptions) String() string     { return "OpenWisesCodexJobOptions(redacted)" }
func (v CodexJobOptions) GoString() string { return v.String() }
func (CodexJobOptions) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesCodexJobOptions"}`), nil
}

type codexJobExecution struct {
	uid, gid uint32
	home     string
}
type codexJobDependencies struct {
	euid     func() int
	owner    func() (codexJobExecution, error)
	executor func(*os.File, codexJobExecution) gateway.Executor
}

func codexJobDefaults() codexJobDependencies {
	return codexJobDependencies{os.Geteuid, func() (codexJobExecution, error) {
		id, e := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
		if e != nil || id == 0 {
			return codexJobExecution{}, ErrProvisionJobPermission
		}
		u, e := user.LookupId(strconv.FormatUint(id, 10))
		if e != nil {
			return codexJobExecution{}, ErrProvisionJobPermission
		}
		gid, e := strconv.ParseUint(u.Gid, 10, 32)
		if e != nil || !provisionJobPath(u.HomeDir) {
			return codexJobExecution{}, ErrProvisionJobPermission
		}
		real, e := filepath.EvalSymlinks(u.HomeDir)
		info, se := os.Lstat(u.HomeDir)
		if e != nil || se != nil || real != u.HomeDir || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return codexJobExecution{}, ErrProvisionJobPermission
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || uint64(st.Uid) != id {
			return codexJobExecution{}, ErrProvisionJobPermission
		}
		return codexJobExecution{uint32(id), uint32(gid), u.HomeDir}, nil
	}, func(f *os.File, x codexJobExecution) gateway.Executor {
		return &codexJobGatewayExecutor{file: f, identity: x}
	}}
}

type codexJobState struct {
	mu       sync.Mutex
	closed   bool
	closeErr error
}

// CodexJobComposition is a real Configurer, but construction/availability is
// not installed/native readiness. ConfigureExisting invokes the accepted full
// bootstrap/native transaction; only its actual success can report success.
// Caller owns DB/service/bootstrap; Close closes only this owned gateway FD.
type CodexJobComposition struct {
	enabled   bool
	id        int64
	name      string
	db        *os.File // main inode pin; no SQL or raw connection capability is exposed
	authority *CodexModelAuthority
	service   *Service
	next      *BootstrapConfigurer
	gateway   *os.File
	state     *codexJobState
}

func (CodexJobComposition) String() string     { return "OpenWisesCodexJobComposition(redacted)" }
func (v CodexJobComposition) GoString() string { return v.String() }
func (CodexJobComposition) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesCodexJobComposition"}`), nil
}

// NewCodexJobComposition is the missing privileged Codex/all assembly. It does
// not modify Service.Configurer or run extensions/native setup at construction.
// Missing binary/pin/launcher/bootstrap refuses, before own-key decryption or
// any managed writes. Default OFF performs no I/O or privilege inspection.
func NewCodexJobComposition(ctx context.Context, s *Service, id int64, o *CodexJobOptions) (*CodexJobComposition, error) {
	return newCodexJobComposition(ctx, s, id, o, codexJobDefaults())
}
func newCodexJobComposition(ctx context.Context, s *Service, id int64, o *CodexJobOptions, d codexJobDependencies) (out *CodexJobComposition, err error) {
	out = &CodexJobComposition{state: &codexJobState{}}
	if o == nil || !o.Enabled {
		return out, nil
	}
	if ctx == nil || ctx.Err() != nil || d.euid == nil || d.euid() != 0 || d.owner == nil || d.executor == nil {
		return nil, ErrProvisionJobPermission
	}
	owner, e := d.owner()
	if e != nil || owner.uid == 0 {
		return nil, ErrProvisionJobPermission
	}
	b := o.Bootstrap
	if s == nil || !s.Enabled || b == nil || b.worker == nil || b.worker.service != s || b.worker.db == nil || !(&OwnPasswordSetter{Service: s, DB: b.worker.db}).sameRepository() || o.Artifact.Size() == 0 || id <= 0 {
		return nil, ErrProvisionJobNativeAuthority
	}
	db := b.worker.db
	if db.Stats().MaxOpenConnections != 1 || codexJobNoTemp(ctx, db) != nil {
		return nil, ErrProvisionJob
	}
	b.worker.mu.Lock()
	ready := b.worker.enabled && !b.worker.closed && b.worker.worker != nil
	b.worker.mu.Unlock()
	if !ready {
		return nil, ErrProvisionJobNativeAuthority
	}
	// Fixed MAIN selector and before-row contract. Merely holding a UID or
	// ExtensionWorker pointer never substitutes current eligibility or binding.
	var name, group string
	if db.QueryRowContext(ctx, `SELECT username,ugroup FROM main.users WHERE id=?`, id).Scan(&name, &group) != nil || (group != "codex" && group != "all") {
		return nil, ErrProvisionJobNativeAuthority
	}
	if _, e = b.current(ctx, id, name); e != nil {
		return nil, e
	}
	path, info, e := jobDataDirectory(o.DataDirectory, int(owner.uid))
	if e != nil || provisionJobPhysical(ctx, db, o.DataDirectory, int(owner.uid), info) != nil {
		return nil, ErrProvisionJob
	}
	main, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrProvisionJob
	}
	defer func() {
		if err != nil {
			main.Close()
		}
	}()
	opened, e := main.Stat()
	if e != nil || !os.SameFile(info, opened) {
		return nil, ErrProvisionJob
	}
	gatewayFile, e := codexJobGatewayFile(o.GatewayFile, o.GatewaySHA256)
	if e != nil {
		return nil, e
	}
	defer func() {
		if err != nil {
			gatewayFile.Close()
		}
	}()
	client := gateway.NewClient([]string{"owned-openwises-gateway"}, 30*time.Second)
	client.Exec = d.executor(gatewayFile, owner)
	authority, e := NewCodexModelAuthority(db, client, &CodexModelAuthorityOptions{Enabled: true, DataDirectory: o.DataDirectory, ConfigDirectory: o.ConfigDirectory, GatewayPublicURL: o.GatewayPublicURL, OwnerUID: int(owner.uid), Now: s.Now})
	if e != nil {
		return nil, e
	}
	// Real current encrypted server prefs + ModelAllowed + strict actual usage.
	if _, e = authority.Models(ctx, id); e != nil {
		return nil, e
	}
	crypto, codec, e := codexJobCrypto(o.ConfigDirectory, int(owner.uid))
	if e != nil {
		return nil, e
	}
	factory, e := codexprocess.New(db, &codexprocess.Options{Enabled: true, Now: s.Now})
	if e != nil {
		return nil, ErrProvisionJobNativeAuthority
	}
	codex := &CodexConfigurer{DB: db, Enabled: true, Now: s.Now, GatewayPublicURL: o.GatewayPublicURL, PortalOrigin: o.PortalOrigin, Decrypt: crypto.decrypt, Models: authority.Models, Codec: codec, Factory: factory, Artifact: o.Artifact, WorkspaceGatewayURL: o.WorkspaceGatewayURL}
	claude := &ClaudeConfigurer{DB: db, Enabled: true, Now: s.Now, GatewayPublicURL: o.GatewayPublicURL, WorkspaceGatewayURL: o.WorkspaceGatewayURL, Decrypt: crypto.decrypt}
	if provisionJobPhysical(ctx, db, o.DataDirectory, int(owner.uid), info) != nil {
		return nil, ErrProvisionJob
	}
	if _, e = b.current(ctx, id, name); e != nil {
		return nil, e
	}
	out.service = s
	out.enabled = true
	out.id = id
	out.name = name
	out.db = main
	out.gateway = gatewayFile
	out.authority = authority
	out.next = &BootstrapConfigurer{Bootstrap: b, Next: &GroupConfigurer{DB: db, Claude: claude, Codex: codex}}
	return out, nil
}

func (c *CodexJobComposition) ConfigureExisting(ctx context.Context, id int64, name string) error {
	if c == nil || !c.enabled || c.service == nil || !c.service.Enabled {
		return ErrDisabled
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if c.state.closed || ctx == nil || ctx.Err() != nil || id != c.id || name != c.name {
		return ErrProvisionJobNativeAuthority
	}
	if codexJobNoTemp(ctx, c.authority.db) != nil {
		return ErrProvisionJob
	}
	before, e := c.db.Stat()
	if e != nil {
		return ErrProvisionJob
	}
	_, now, e := jobDataDirectory(c.authority.opts.DataDirectory, c.authority.opts.OwnerUID)
	if e != nil || !os.SameFile(before, now) {
		return ErrProvisionJob
	}
	if _, e = c.authority.Models(ctx, id); e != nil {
		return e
	}
	if !c.service.Enabled || codexJobNoTemp(ctx, c.authority.db) != nil {
		return ErrProvisionJob
	}
	if e = c.next.ConfigureExisting(ctx, id, name); e != nil {
		return e
	}
	_, now, e = jobDataDirectory(c.authority.opts.DataDirectory, c.authority.opts.OwnerUID)
	if e != nil || !os.SameFile(before, now) || c.authority.physical(ctx) != nil || codexJobNoTemp(ctx, c.authority.db) != nil {
		return ErrProvisionJob
	}
	return nil
}
func (c *CodexJobComposition) Close() error {
	if c == nil || c.state == nil {
		return nil
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if c.state.closed {
		return c.state.closeErr
	}
	c.state.closed = true
	for _, f := range []*os.File{c.gateway, c.db} {
		if f != nil && f.Close() != nil {
			c.state.closeErr = ErrProvisionJob
		}
	}
	return c.state.closeErr
}

var _ Configurer = (*CodexJobComposition)(nil)

func codexJobGatewayFile(file *os.File, digest string) (*os.File, error) {
	f, st, e := extensionFile(file, digest, 512*1024*1024)
	if e != nil {
		return nil, ErrProvisionJobNativeAuthority
	}
	if st.Uid != 0 || st.Mode&0111 == 0 || st.Mode&06000 != 0 {
		f.Close()
		return nil, ErrProvisionJobNativeAuthority
	}
	image, e := elf.NewFile(f)
	if e != nil || (image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN) {
		f.Close()
		return nil, ErrProvisionJobNativeAuthority
	}
	// Do not close elf.File: it would close the descriptor owned by this object.
	return f, nil
}

// Uses the same fixed existing key as instance crypto; no generation, lookup
// fallback, or caller proof flag. Both AEAD and codec are derived while the
// same single anchored read is in scope, then raw key bytes are cleared.
func codexJobCrypto(dir string, owner int) (*provisionJobCrypto, *codexownership.ServiceMarkerCodec, error) {
	if !provisionJobPath(dir) {
		return nil, nil, ErrProvisionJob
	}
	real, e := filepath.EvalSymlinks(dir)
	if e != nil || real != dir {
		return nil, nil, ErrProvisionJob
	}
	d, e := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, nil, ErrProvisionJob
	}
	defer d.Close()
	info, e := d.Stat()
	if e != nil || !jobPrivate(info, owner, true) {
		return nil, nil, ErrProvisionJob
	}
	fd, e := syscall.Openat(int(d.Fd()), "master.key", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, nil, ErrProvisionJob
	}
	f := os.NewFile(uintptr(fd), "existing-service-key")
	defer f.Close()
	before, e := f.Stat()
	if e != nil || !jobPrivate(before, owner, false) || before.Size() != 32 {
		return nil, nil, ErrProvisionJob
	}
	key, e := io.ReadAll(io.LimitReader(f, 33))
	defer clear(key)
	after, se := f.Stat()
	named, ne := os.Lstat(filepath.Join(dir, "master.key"))
	if e != nil || se != nil || ne != nil || len(key) != 32 || !os.SameFile(before, after) || !os.SameFile(after, named) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return nil, nil, ErrProvisionJob
	}
	codec, e := codexownership.NewServiceMarkerCodec(key)
	if e != nil {
		return nil, nil, ErrProvisionJob
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, nil, ErrProvisionJob
	}
	aead, e := cipher.NewGCM(block)
	if e != nil {
		return nil, nil, ErrProvisionJob
	}
	crypto := &provisionJobCrypto{aead: aead}
	return crypto, codec, nil
}

type codexJobGatewayExecutor struct {
	file     *os.File
	identity codexJobExecution
}

func (e *codexJobGatewayExecutor) Exec(argv []string, input *string, timeout time.Duration) (gateway.Result, error) {
	if e == nil || e.file == nil || os.Geteuid() != 0 || e.identity.uid == 0 || input != nil || len(argv) != 5 || argv[0] != "owned-openwises-gateway" || argv[1] != "gateway-key" || argv[2] != "limit" || argv[4] != "list" || timeout <= 0 || timeout > 30*time.Second {
		return gateway.Result{}, ErrProvisionJobNativeAuthority
	}
	key := argv[3]
	if key == "" || strings.HasPrefix(key, "-") || len(key) > 256 || strings.IndexFunc(key, func(r rune) bool { return r <= 32 || r == 127 }) >= 0 {
		return gateway.Result{}, ErrProvisionJobNativeAuthority
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "gateway-key", "limit", key, "list")
	cmd.ExtraFiles = []*os.File{e.file}
	cmd.Dir = e.identity.home
	cmd.Env = append([]string{"HOME=" + e.identity.home, "PATH=/usr/bin:/bin", "LANG=C.UTF-8"}, gateway.StoreEnv(e.identity.home)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: &syscall.Credential{Uid: e.identity.uid, Gid: e.identity.gid, Groups: []uint32{e.identity.gid}}}
	// Capture is bounded even if an approved CLI emits unexpected output.
	stdout := &codexJobOutput{}
	cmd.Stdout = stdout
	cmd.Stderr = io.Discard
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = time.Second
	if er := cmd.Start(); er != nil {
		return gateway.Result{}, ErrProvisionJobNativeAuthority
	}
	er := cmd.Wait()
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if er != nil || ctx.Err() != nil || stdout.overflow || !utf8.Valid(stdout.data) {
		return gateway.Result{}, ErrProvisionJobNativeAuthority
	}
	return gateway.Result{Stdout: string(stdout.data)}, nil
}

type codexJobOutput struct {
	data     []byte
	overflow bool
}

func (b *codexJobOutput) Write(p []byte) (int, error) {
	if len(b.data)+len(p) > 65536 {
		b.overflow = true
		return 0, errors.New("OpenWises gateway output unavailable")
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

// Accepted downstream repositories include unqualified compatibility reads.
// The root job owns one-connection DB lifecycle; reject TEMP substitutes at
// this new composition boundary rather than modifying old global helpers.
func codexJobNoTemp(ctx context.Context, db *sql.DB) error {
	if db == nil || db.Stats().MaxOpenConnections != 1 {
		return ErrProvisionJob
	}
	var n int
	if db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_temp_schema WHERE name IN ('users','plans','gateway_keys','kv_store','ide_access','audit_log')`).Scan(&n) != nil || n != 0 {
		return ErrProvisionJob
	}
	return nil
}
