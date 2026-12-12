//go:build linux

package instanceweb

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"strconv"

	"openwises/platform/internal/ide"
	"openwises/platform/internal/runtimes"
)

// provision.write_gateway_env through Root's Go profile writer
// (runtimes.ApplyGatewayProfile, 943a29d): it rewrites only the managed
// block of the target account's ~/.profile with ANTHROPIC_/OPENAI_ base URL
// and key exports. The writer needs to act on another account's private home,
// i.e. an existing root execution context; the web never acquires it. Without
// it the call fails closed with the existing seam's text ("system account
// provisioning is unavailable"), exactly as before this wiring.

type wireProfileHost struct {
	usrHostOps
	a      *App
	euid   func() int
	lookup func(name string) (home string, uid, gid int, err error)
	apply  func(runtimes.GatewayProfileRequest) error
}

func wireLookupAccount(name string) (string, int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return "", 0, 0, err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return "", 0, 0, fmt.Errorf("account ids")
	}
	return u.HomeDir, uid, gid, nil
}

func (h wireProfileHost) WriteGatewayEnv(ctx context.Context, username, secret string) error {
	sys, err := ide.SystemUsername(username)
	if err != nil {
		return kindErr("ProvisionError", fmt.Sprintf("bad username '%s'", username))
	}
	if h.euid() != 0 {
		return usrProvisionUnavailable()
	}
	home, uid, gid, err := h.lookup(sys)
	if err != nil {
		return kindErr("ProvisionError", "system user "+sys+" does not exist")
	}
	req := runtimes.GatewayProfileRequest{Home: home, OwnerUID: uid, OwnerGID: gid,
		BaseURL: h.a.seatGatewayBase(), OwnKey: secret}
	if err := h.apply(req); err != nil {
		return kindErr("ProvisionError", "Private shell environment update failed")
	}
	return nil
}

// WireProfileWriter installs the Go profile writer as the usr host seam's
// WriteGatewayEnv (call before WireOpsWorker so the worker's ProvisionUser
// reaches it).
func WireProfileWriter(a *App) {
	UsrSetHostOps(a, wireProfileHost{usrHostOps: a.usrHost(), a: a, euid: os.Geteuid, lookup: wireLookupAccount,
		apply: func(r runtimes.GatewayProfileRequest) error { _, err := runtimes.ApplyGatewayProfile(r); return err }})
}
