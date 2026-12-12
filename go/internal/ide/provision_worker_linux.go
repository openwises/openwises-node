//go:build linux

package ide

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"debug/buildinfo"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"openwises/platform/internal/ideextensions"
)

// ProvisionSeedWorker consumes a service-owned actual build artifact, never a
// renderer executable/path or a caller readiness bit. Production run/lookup are
// fixed; tests may record this private executor without invoking OS operations.
type ProvisionSeedWorker struct {
	mu     sync.Mutex
	file   *os.File
	stat   syscall.Stat_t
	lookup func(string) (ManagedHome, error)
	run    func(context.Context, *os.File, string, ManagedHome) error
}

func LoadProvisionSeedWorker(file *os.File, expectedSHA256 string) (*ProvisionSeedWorker, error) {
	if file == nil || len(expectedSHA256) != 64 {
		return nil, ErrProvisionDependency
	}
	var before syscall.Stat_t
	if syscall.Fstat(int(file.Fd()), &before) != nil || before.Mode&syscall.S_IFMT != syscall.S_IFREG || before.Nlink != 1 || before.Mode&0022 != 0 || before.Mode&0001 == 0 || (before.Uid != 0 && int(before.Uid) != os.Geteuid()) || before.Size <= 0 || before.Size > 32*1024*1024 {
		return nil, ErrProvisionDependency
	}
	info, e := buildinfo.Read(file)
	if e != nil || info.Path != "openwises/platform/cmd/ide-provision-worker" {
		return nil, ErrProvisionDependency
	}
	if _, e = file.Seek(0, io.SeekStart); e != nil {
		return nil, ErrProvisionDependency
	}
	h := sha256.New()
	if _, e = io.Copy(h, io.LimitReader(file, 32*1024*1024+1)); e != nil || hex.EncodeToString(h.Sum(nil)) != expectedSHA256 {
		return nil, ErrProvisionDependency
	}
	var after syscall.Stat_t
	if syscall.Fstat(int(file.Fd()), &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim {
		return nil, ErrProvisionDependency
	}
	fd, e := syscall.Dup(int(file.Fd()))
	if e != nil {
		return nil, ErrProvisionDependency
	}
	syscall.CloseOnExec(fd)
	return &ProvisionSeedWorker{file: os.NewFile(uintptr(fd), "approved-ide-seed-worker"), stat: after, lookup: LookupManagedHome, run: runProvisionSeedProcess}, nil
}
func (w *ProvisionSeedWorker) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	e := w.file.Close()
	w.file = nil
	if e != nil {
		return ErrProvisionDependency
	}
	return nil
}
func (w *ProvisionSeedWorker) preflight(sys string, home ManagedHome) error {
	if w == nil || w.file == nil || w.lookup == nil || w.run == nil || home.UID <= 0 || uint64(home.UID) > uint64(^uint32(0)) || home.GID < 0 || uint64(home.GID) > uint64(^uint32(0)) || !strings.HasPrefix(sys, "u_") || !usernamePattern.MatchString(strings.TrimPrefix(sys, "u_")) {
		return ErrProvisionDependency
	}
	actual, e := w.lookup(sys)
	if e != nil || actual != home {
		return ErrIdentity
	}
	var current syscall.Stat_t
	if syscall.Fstat(int(w.file.Fd()), &current) != nil || current.Dev != w.stat.Dev || current.Ino != w.stat.Ino || current.Size != w.stat.Size || current.Mtim != w.stat.Mtim || current.Ctim != w.stat.Ctim {
		return ErrProvisionDependency
	}
	if os.Geteuid() != 0 && (os.Geteuid() != home.UID || os.Getegid() != home.GID) {
		return ErrProvisionDependency
	}
	return nil
}
func (w *ProvisionSeedWorker) Preflight(sys string, home ManagedHome) error {
	if w == nil {
		return ErrProvisionDependency
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.preflight(sys, home)
}
func (w *ProvisionSeedWorker) Seed(ctx context.Context, sys string, home ManagedHome) error {
	if w == nil {
		return ErrProvisionDependency
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if e := w.preflight(sys, home); e != nil {
		return e
	}
	if w.run(ctx, w.file, sys, home) != nil {
		return ErrProvisionDependency
	}
	return nil
}
func runProvisionSeedProcess(ctx context.Context, file *os.File, _ string, home ManagedHome) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "seed-disabled")
	cmd.Dir = home.Path
	cmd.ExtraFiles = []*os.File{file}
	cmd.Env = []string{"HOME=" + home.Path, "PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.Stdout = io.Discard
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
	if e := cmd.Start(); e != nil {
		return ErrProvisionDependency
	}
	defer syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if e := cmd.Wait(); e != nil {
		return ErrProvisionDependency
	}
	return nil
}

// RunProvisionSeedWorker is only the dedicated helper entry. It discovers no
// other user's home, takes no path/key/password flag, and runs the unchanged
// accepted SQLite seed helper as that actual managed nonroot OS user.
func RunProvisionSeedWorker(ctx context.Context) error {
	uid := os.Geteuid()
	if uid == 0 {
		return ErrProvisionDependency
	}
	entry, e := user.LookupId(strconv.Itoa(uid))
	if e != nil || !strings.HasPrefix(entry.Username, "u_") || !usernamePattern.MatchString(strings.TrimPrefix(entry.Username, "u_")) {
		return ErrIdentity
	}
	home, e := LookupManagedHome(entry.Username)
	if e != nil || home.UID != uid || home.GID != os.Getegid() || os.Getenv("HOME") != home.Path {
		return ErrIdentity
	}
	if e = ideextensions.SeedDisabledAt(ctx, home.Path); e != nil {
		return ErrProvisionDependency
	}
	return nil
}
func provisionDiscard(conn interface{ Raw(func(any) error) error }) {
	conn.Raw(func(any) error { return driver.ErrBadConn })
}
