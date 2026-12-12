package instanceweb

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"sync"

	"openwises/platform/internal/ops"
)

// Dependencies of the ops-pages area (ops_*: /admin/server,
// /admin/software, /admin/update/*, /admin/settings/ide-ai and the vendor
// /admin/dist* pages). app.go is shared, so they live in a registry keyed by
// *App and are replaced with the OpsSet* functions:
//
//   - update transport (update.fetch_feed / download_and_stage): an
//     *http.Client; default: a plain client, per-call timeouts 15 s / 120 s.
//   - private update clone (git_updates._git): ops.GitRunner; default the
//     fixed /usr/bin/git with the service's own privileges.
//   - apply-update.sh (update.apply): ops.ApplyRunner. Default: none, so
//     /admin/update/apply fails closed with Python's "缺少更新脚本
//     scripts/apply-update.sh" after staging. cmd/instance wires an
//     ops.PinnedApplyScript (fixed path + sha256, re-verified before each
//     run, existing privileges only: the script's restart goes through the
//     existing PLATFORM_RESTART_CMD / sudo -n rule).
//   - GitHub REST transport (distribute._gh_api): an *http.Client.
//   - deploy key pair (distribute._gen_deploy_keypair): default
//     ops.GenerateDeployKey (in process, nothing on disk).
//   - secrets.token_hex for order ids: default crypto/rand.
//
// Mail uses App.Mail; the Codex preference URL check uses the IDE area's
// IdeGatewayBaseURL seam (IdeSetGatewayBaseURL).

type opsDeps struct {
	updateHTTP *http.Client
	git        ops.GitRunner
	apply      ops.ApplyRunner
	github     *http.Client
	keygen     func() (pub, priv string, err error)
	tokenHex   func(n int) string
}

var opsRegistry = struct {
	sync.Mutex
	m map[*App]*opsDeps
}{m: map[*App]*opsDeps{}}

func init() {
	appInits = append(appInits, func(a *App) { opsOf(a) })
}

func defaultTokenHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func opsOf(a *App) *opsDeps {
	opsRegistry.Lock()
	defer opsRegistry.Unlock()
	d := opsRegistry.m[a]
	if d == nil {
		d = &opsDeps{git: ops.ExecGit{}, keygen: ops.GenerateDeployKey, tokenHex: defaultTokenHex}
		opsRegistry.m[a] = d
	}
	return d
}

func (a *App) opsDeps() opsDeps {
	d := opsOf(a)
	opsRegistry.Lock()
	defer opsRegistry.Unlock()
	return *d
}

func opsSet(a *App, f func(d *opsDeps)) {
	d := opsOf(a)
	opsRegistry.Lock()
	defer opsRegistry.Unlock()
	f(d)
}

// OpsSetUpdateHTTP sets the update feed/package client (nil: default).
func OpsSetUpdateHTTP(a *App, c *http.Client) { opsSet(a, func(d *opsDeps) { d.updateHTTP = c }) }

// OpsSetGit sets the private update clone's git runner (nil: /usr/bin/git).
func OpsSetGit(a *App, g ops.GitRunner) {
	if g == nil {
		g = ops.ExecGit{}
	}
	opsSet(a, func(d *opsDeps) { d.git = g })
}

// OpsSetApplyRunner sets the pinned apply-update.sh runner (nil: none,
// apply fails closed).
func OpsSetApplyRunner(a *App, r ops.ApplyRunner) { opsSet(a, func(d *opsDeps) { d.apply = r }) }

// OpsSetGitHubHTTP sets the GitHub REST client (nil: default).
func OpsSetGitHubHTTP(a *App, c *http.Client) { opsSet(a, func(d *opsDeps) { d.github = c }) }

// OpsSetKeygen sets the deploy key generator (nil: ops.GenerateDeployKey).
func OpsSetKeygen(a *App, f func() (string, string, error)) {
	if f == nil {
		f = ops.GenerateDeployKey
	}
	opsSet(a, func(d *opsDeps) { d.keygen = f })
}

// OpsSetTokenHex sets secrets.token_hex (nil: crypto/rand).
func OpsSetTokenHex(a *App, f func(n int) string) {
	if f == nil {
		f = defaultTokenHex
	}
	opsSet(a, func(d *opsDeps) { d.tokenHex = f })
}

// OpsForget drops a's registry entry (call when an App is discarded).
func OpsForget(a *App) {
	opsRegistry.Lock()
	defer opsRegistry.Unlock()
	delete(opsRegistry.m, a)
}
