//go:build linux

package codexprocess

import (
	"context"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Process exposes only the owned duplex stream and safe observed identity.
// Close closes both pipes immediately, then boundedly terminates/reaps the
// exclusively-created process group. A shutdown timeout is an explicit error.
type Process struct {
	stdin    io.WriteCloser
	stdout   io.ReadCloser
	identity Identity
	done     chan struct{}
	signal   func(syscall.Signal) error
	grace    time.Duration
	once     *sync.Once
	closeErr error
}

func (p *Process) Identity() Identity {
	if p == nil {
		return Identity{}
	}
	return p.identity
}
func (p *Process) Read(b []byte) (int, error) {
	if p == nil || p.stdout == nil {
		return 0, io.EOF
	}
	return p.stdout.Read(b)
}
func (p *Process) Write(b []byte) (int, error) {
	if p == nil || p.stdin == nil {
		return 0, io.ErrClosedPipe
	}
	return p.stdin.Write(b)
}
func (Process) String() string               { return "CodexOwnedProcess(redacted)" }
func (p Process) GoString() string           { return p.String() }
func (Process) MarshalJSON() ([]byte, error) { return []byte(`{"type":"CodexOwnedProcess"}`), nil }
func (p *Process) Close() error {
	if p == nil || p.once == nil {
		return nil
	}
	p.once.Do(func() {
		if p.stdin != nil {
			p.stdin.Close()
		}
		if p.stdout != nil {
			p.stdout.Close()
		}
		if p.done == nil {
			return
		}
		select {
		case <-p.done:
			return
		case <-time.After(p.grace):
		}
		p.signal(syscall.SIGTERM)
		select {
		case <-p.done:
			return
		case <-time.After(300 * time.Millisecond):
		}
		p.signal(syscall.SIGKILL)
		select {
		case <-p.done:
			return
		case <-time.After(time.Second):
			p.closeErr = ErrReap
		}
	})
	return p.closeErr
}
func startOwned(ctx context.Context, binary, workspace *os.File, identity Identity, grace time.Duration) (*Process, error) {
	if os.Geteuid() != 0 && (uint32(os.Geteuid()) != identity.uid || uint32(os.Getegid()) != identity.gid) {
		return nil, ErrIdentity
	}
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "app-server", "--strict-config", "--stdio")
	// Chdir occurs before Go remaps ExtraFiles: use the still-open inherited
	// workspace descriptor, not its eventual child slot.
	cmd.Dir = "/proc/self/fd/" + strconv.FormatUint(uint64(workspace.Fd()), 10)
	cmd.Env = []string{"HOME=" + identity.home, "CODEX_HOME=" + identity.home + "/.codex", "PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.ExtraFiles = []*os.File{binary, workspace}
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if os.Geteuid() == 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: identity.uid, Gid: identity.gid, Groups: []uint32{identity.gid}}
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = time.Second
	stdin, e := cmd.StdinPipe()
	if e != nil {
		return nil, ErrProcess
	}
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		stdin.Close()
		return nil, ErrProcess
	}
	if e = cmd.Start(); e != nil {
		stdin.Close()
		stdout.Close()
		return nil, ErrProcess
	}
	process := &Process{stdin: stdin, stdout: stdout, identity: identity, done: make(chan struct{}), grace: grace, once: &sync.Once{}, signal: func(sig syscall.Signal) error { return syscall.Kill(-cmd.Process.Pid, sig) }}
	go func() {
		cmd.Wait()
		process.signal(syscall.SIGKILL)
		stdin.Close()
		stdout.Close()
		close(process.done)
	}()
	go func() {
		select {
		case <-ctx.Done():
			process.Close()
		case <-process.done:
		}
	}()
	return process, nil
}
