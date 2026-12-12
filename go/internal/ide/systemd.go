package ide

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
)

var ErrService = errors.New("IDE service operation failed")

type Runner interface {
	Run(context.Context, string, ...string) ([]byte, error)
}
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, program string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, program, args...).Output()
}

// Systemd uses the already configured host's sudo policy. This adapter grants no
// permission; an unavailable privilege or binary is a fixed failure. NewSystemd
// does not execute anything; only explicit lifecycle methods invoke the runner.
type Systemd struct{ runner Runner }

func NewSystemd(runner Runner) *Systemd {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Systemd{runner: runner}
}
func (h *Systemd) Service(ctx context.Context, verb, sysuser string) (string, error) {
	if !strings.HasPrefix(sysuser, "u_") || !usernamePattern.MatchString(strings.TrimPrefix(sysuser, "u_")) {
		return "", ErrIdentity
	}
	switch verb {
	case "is-active", "enable", "start", "stop", "disable":
	default:
		return "", ErrService
	}
	timeout := 30 * time.Second
	if verb == "is-active" {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	program := "/usr/bin/sudo"
	args := []string{"-n", "/usr/bin/systemctl", verb, "code-server@" + sysuser + ".service"}
	if verb == "is-active" {
		program = "/usr/bin/systemctl"
		args = args[2:]
	}
	output, e := h.runner.Run(ctx, program, args...)
	if verb == "is-active" {
		state := strings.TrimSpace(string(output))
		switch state {
		case "active", "inactive", "failed", "activating", "deactivating", "reloading":
			return state, nil
		}
	}
	if e != nil {
		return "", ErrService
	}
	if verb == "is-active" {
		return "unknown", nil
	}
	return "", nil
}

// RestartAfterPasswordChange is an explicit post-save password operation. It
// stays separate from Service's whitelist so an updater/enforcer cannot obtain
// a generic restart verb. OwnPasswordSetter supplies the reauthentication and
// successful-save gates; constructing this adapter executes nothing.
func (h *Systemd) RestartAfterPasswordChange(ctx context.Context, sysuser string) error {
	if !strings.HasPrefix(sysuser, "u_") || !usernamePattern.MatchString(strings.TrimPrefix(sysuser, "u_")) {
		return ErrIdentity
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := h.runner.Run(ctx, "/usr/bin/sudo", "-n", "/usr/bin/systemctl", "restart", "code-server@"+sysuser+".service"); err != nil {
		return ErrService
	}
	return nil
}
