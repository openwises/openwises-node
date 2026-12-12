package instanceweb

import (
	"context"
	"os"
	"sync"
	"time"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/upstreamauth"
)

// Seams of the gateway admin pages (gwa_*: /admin/upstream-auth*,
// /admin/upstreams*, /admin/channels*) to the gateway slice:
//
//   - gwaGateway: the gateway.py functions these pages call, with the
//     go/internal/gateway Client semantics (errors are *gateway.Error =
//     GatewayError, *gateway.ValueError = ValueError, anything else is an
//     unexpected failure that Python would not catch either). The default is
//     a real Client whose every CLI call fails with "gateway CLI is not
//     wired" (an unreachable gateway; validation still runs first).
//   - gwaAuth: upstream_auth's NativeBridge.start plus the AuthFlows of
//     web._auth_flows. The default is the real port over a NativeBridge
//     with no gateway command: "加载认证方式" fails with the source
//     "认证需要与网关同一用户环境的原生 CLI。" and no process is started.
//   - getenv: os.environ for /admin/upstreams/import-env.
//
// GwaWire installs the production gateway Client (and a NativeBridge over
// its command); GwaClose is the web._lifespan shutdown (AuthFlows.close,
// then NativeBridge.close).

type gwaGateway interface {
	Presets(ctx context.Context) ([]gateway.Preset, error)
	ProviderModels(ctx context.Context, providerID string) []string
	AddPreset(ctx context.Context, preset, key, providerID string) error
	AddUpstream(ctx context.Context, providerID, name, url, key, models string) error
	TestUpstream(ctx context.Context, providerID string) (bool, string, error)
	RemoveUpstream(ctx context.Context, providerID string) error
	ScanImportable(ctx context.Context, includeAccounts bool) []gateway.ImportSource
	ImportAccounts(ctx context.Context, tool, path string) (string, error)
	ProvidersStatus(ctx context.Context) []gateway.ProviderRow
	ProviderHealth(ctx context.Context, providerID string) (bool, *int64, string, error)
}

// gwaAuthFlows is the AuthFlows surface the routes use.
type gwaAuthFlows interface {
	Methods() ([]upstreamauth.Method, error)
	Prepare(owner, methodID string) (string, error)
	Advance(owner, id string, answer, apiKey *string) (*upstreamauth.View, error)
	View(owner, id string) (*upstreamauth.View, error)
	Poll(owner, id string) (*upstreamauth.View, error)
	Callback(owner, id, value string) (*upstreamauth.View, error)
	Cancel(owner, id string) error
	Close() error
}

// gwaAuth is the native authentication pair (bridge start/close + flows).
type gwaAuth struct {
	start func() error
	close func()
	flows gwaAuthFlows
}

type gwaDeps struct {
	gw     gwaGateway
	auth   gwaAuth
	getenv func(string) string
}

var (
	gwaMu       sync.Mutex
	gwaRegistry = map[*App]*gwaDeps{}
)

func init() {
	appInits = append(appInits, func(a *App) { gwaOf(a) })
}

func gwaOf(a *App) *gwaDeps {
	gwaMu.Lock()
	defer gwaMu.Unlock()
	d := gwaRegistry[a]
	if d == nil {
		d = &gwaDeps{gw: gwaUnwiredGateway(), auth: gwaNativeAuth(func() []string { return nil }), getenv: os.Getenv}
		gwaRegistry[a] = d
	}
	return d
}

// GwaWire installs the production gateway Client: the upstream/channel
// pages call it, and native authentication runs `<cmd> web` from its
// command (upstream_auth.NativeBridge over settings().gateway_cmd). nil
// restores the unwired defaults. Call GwaClose on shutdown.
func GwaWire(a *App, c *gateway.Client) {
	gwaWireSeats(a, c)
	reserveWire(a, c)
	if c == nil {
		gwaSetGateway(a, nil)
		gwaSetAuth(a, gwaNativeAuth(func() []string { return nil }))
		return
	}
	gwaSetGateway(a, gwaClient{c})
	cmd := append([]string(nil), c.Cmd...)
	gwaSetAuth(a, gwaNativeAuth(func() []string { return cmd }))
}

// GwaClose mirrors the web._lifespan shutdown: cancel unfinished native
// sign-ins (AuthFlows.close), then stop the native process.
func GwaClose(a *App) {
	d := gwaOf(a)
	gwaMu.Lock()
	auth := d.auth
	gwaMu.Unlock()
	if auth.flows != nil {
		if err := auth.flows.Close(); err != nil {
			a.logf("instanceweb: upstream auth close: %v", err)
		}
	}
	if auth.close != nil {
		auth.close()
	}
}

// GwaForget drops a's registry entry (call when an App is discarded).
func GwaForget(a *App) {
	gwaWireSeats(a, nil)
	gwaMu.Lock()
	defer gwaMu.Unlock()
	delete(gwaRegistry, a)
}

func gwaSetGateway(a *App, g gwaGateway) {
	d := gwaOf(a)
	gwaMu.Lock()
	defer gwaMu.Unlock()
	if g == nil {
		g = gwaUnwiredGateway()
	}
	d.gw = g
}

func gwaSetAuth(a *App, auth gwaAuth) {
	d := gwaOf(a)
	gwaMu.Lock()
	defer gwaMu.Unlock()
	d.auth = auth
}

func gwaSetGetenv(a *App, f func(string) string) {
	d := gwaOf(a)
	gwaMu.Lock()
	defer gwaMu.Unlock()
	if f == nil {
		f = os.Getenv
	}
	d.getenv = f
}

func (a *App) gwaGW() gwaGateway {
	d := gwaOf(a)
	gwaMu.Lock()
	defer gwaMu.Unlock()
	return d.gw
}

func (a *App) gwaAuth() gwaAuth {
	d := gwaOf(a)
	gwaMu.Lock()
	defer gwaMu.Unlock()
	return d.auth
}

func (a *App) gwaGetenv(k string) string {
	d := gwaOf(a)
	gwaMu.Lock()
	f := d.getenv
	gwaMu.Unlock()
	return f(k)
}

// gwaNativeAuth is web._auth_bridge / web._auth_flows over the port.
func gwaNativeAuth(cmd func() []string) gwaAuth {
	b := upstreamauth.NewNativeBridge(cmd)
	return gwaAuth{start: b.Start, close: b.Close, flows: upstreamauth.NewAuthFlows(b)}
}

// ---------- gateway Client adapter ----------

// gwaProviderHealthTimeout is provider_health's default timeout.
const gwaProviderHealthTimeout = 30 * time.Second

type gwaClient struct{ c *gateway.Client }

func (g gwaClient) Presets(context.Context) ([]gateway.Preset, error) { return g.c.Presets() }
func (g gwaClient) ProviderModels(_ context.Context, pid string) []string {
	return g.c.ProviderModels(pid)
}
func (g gwaClient) AddPreset(_ context.Context, preset, key, pid string) error {
	_, err := g.c.AddPreset(preset, key, pid)
	return err
}
func (g gwaClient) AddUpstream(_ context.Context, pid, name, url, key, models string) error {
	_, err := g.c.AddUpstream(pid, name, url, key, models, "")
	return err
}
func (g gwaClient) TestUpstream(_ context.Context, pid string) (bool, string, error) {
	return g.c.TestUpstream(pid)
}
func (g gwaClient) RemoveUpstream(_ context.Context, pid string) error {
	_, err := g.c.RemoveUpstream(pid)
	return err
}
func (g gwaClient) ScanImportable(_ context.Context, include bool) []gateway.ImportSource {
	return g.c.ScanImportable(include)
}
func (g gwaClient) ImportAccounts(_ context.Context, tool, path string) (string, error) {
	return g.c.ImportAccounts(tool, path)
}
func (g gwaClient) ProvidersStatus(context.Context) []gateway.ProviderRow {
	return g.c.ProvidersStatus()
}
func (g gwaClient) ProviderHealth(_ context.Context, pid string) (bool, *int64, string, error) {
	return g.c.ProviderHealth(pid, gwaProviderHealthTimeout)
}

// gwaUnwiredExec fails every CLI call like an unreachable gateway.
type gwaUnwiredExec struct{}

func (gwaUnwiredExec) Exec([]string, *string, time.Duration) (gateway.Result, error) {
	return gateway.Result{}, &gateway.Error{Msg: "gateway CLI is not wired"}
}

func gwaUnwiredGateway() gwaGateway {
	return gwaClient{&gateway.Client{Cmd: []string{"gateway"}, Timeout: 20 * time.Second, Exec: gwaUnwiredExec{}}}
}
