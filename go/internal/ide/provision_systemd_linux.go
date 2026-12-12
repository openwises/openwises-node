//go:build linux

package ide

import (
	"context"
	"strings"
	"time"
)

func timeNowUnix() int64 { return time.Now().Unix() }

// No unit/package/sudo rule is installed. An already-deployed template must
// actually report loaded, or provisioning is unavailable before private writes.
func (h *Systemd) preflightProvision(ctx context.Context, sys string) error {
	if h == nil || h.runner == nil || !strings.HasPrefix(sys, "u_") || !usernamePattern.MatchString(strings.TrimPrefix(sys, "u_")) {
		return ErrProvisionDependency
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, e := h.runner.Run(ctx, "/usr/bin/systemctl", "show", "--property=LoadState", "--value", "code-server@"+sys+".service")
	if e != nil || strings.TrimSpace(string(out)) != "loaded" {
		return ErrProvisionDependency
	}
	return nil
}

// Only the new explicit provisioning workflow calls this after its actual
// password/access row committed. Generic Service("restart") remains denied.
func (h *Systemd) activateProvision(ctx context.Context, sys string) error {
	if _, e := h.Service(ctx, "enable", sys); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, e := h.runner.Run(ctx, "/usr/bin/sudo", "-n", "/usr/bin/systemctl", "restart", "code-server@"+sys+".service"); e != nil {
		return ErrService
	}
	return nil
}
