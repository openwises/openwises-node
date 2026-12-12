package instanceweb

import (
	"context"
	"errors"
	"sync"
)

// Seams of the portal IDE, key and SSH area (ide_*) to subsystems owned
// by other slices (web IDE / runtimes / provisioning: Root). The web.py
// logic around them (ide.set_own_password, ide.configure_gateway,
// ide_codex.connection_status / prepare with ai_access, users.
// reveal_current_own_key, users.submit_own_pubkey) is ported in this
// package; only host-side effects go through these interfaces.
//
// Every default fails closed with the message Python shows when that
// component is missing:
//
//   - IdeHost.WriteCodeServerConfig: IdeError "sudo not found" (ide._sudo
//     without sudo); RestartIDE: the same; ApplyClaudeConfig: IdeError
//     "Claude runtime layout could not be safely resolved" (configure_gateway
//     when the managed home cannot be resolved); ScheduleExtensionInstall:
//     RuntimeError (the route shows "插件安装任务未启动，请联系管理员重试。");
//     InstallPubkey: ProvisionError "system account provisioning is
//     unavailable" (submit_own_pubkey then shows its install-failed message).
//   - IdeCodexRuntime (codex_runtime.prepare_gateway and
//     ide_codex.publish_snapshot): errors, so prepare ends in
//     connection_failed exactly as Python does when they raise.
//   - IdeGatewayBaseURL (codex_config.gateway_base_url, owner: Root's
//     gatewaybaseurl): nil. Without it the Codex preferences cannot be
//     validated, so the Codex state is connection_failed (the slice-1
//     unwiredCodex answer) and the /portal page keeps App.Codex as is.
//     IdeSetGatewayBaseURL wires it and switches App.Codex to this port.
//   - IdePasswordSetter: nil = the Go port of ide.set_own_password over
//     IdeHost. Root's OwnPasswordSetter can replace it as a whole.
//
// Dependencies live in a registry keyed by *App (app.go is shared).

// IdeHost is the host side of the IDE / SSH actions.
type IdeHost interface {
	// ide._write_file(sysuser, ~/.config/code-server/config.yaml,
	// _config_content(port, password)).
	WriteCodeServerConfig(ctx context.Context, sysuser string, port int64, password string) error
	// ide._systemctl("restart", sysuser, check=True).
	RestartIDE(ctx context.Context, sysuser string) error
	// configure_gateway after its DB checks: resolve the managed layout,
	// decrypt the account's own key and write the Claude settings.
	ApplyClaudeConfig(ctx context.Context, uid int64, username string) error
	// ide_extensions.schedule_install.
	ScheduleExtensionInstall(ctx context.Context, uid int64, username string) error
	// provision.install_pubkey (ProvisionError kinds via IdeProvisionError).
	InstallPubkey(ctx context.Context, username, pubkey string) error
}

// IdePasswordSetter replaces ide.set_own_password entirely (its errors
// must be IdeError kinds, see IdeErr, for the portal to show them).
type IdePasswordSetter func(ctx context.Context, uid int64, username, password string) error

// IdeGatewayBaseURL is codex_config.gateway_base_url(url) (test_context
// false); an error stands for CodexConfigError.
type IdeGatewayBaseURL func(gatewayPublicURL string) (string, error)

// IdeCodexGatewayRequest carries prepare_gateway's arguments.
type IdeCodexGatewayRequest struct {
	SysUser, GatewayPublicURL, Model string
	PermittedModels                  []string
	OwnKey                           string
	OwnerID                          int64
	PortalOrigin                     string // settings().base_url
	ProviderSupportsResponses        bool
}

// IdeCodexRuntime is the Codex runtime side of ide_codex.prepare.
type IdeCodexRuntime interface {
	// codex_runtime.prepare_gateway: the result dict's "code" (""
	// for a missing or non-string code); an error for a raise or a
	// non-dict result.
	PrepareGateway(ctx context.Context, req IdeCodexGatewayRequest) (string, error)
	// ide_codex.publish_snapshot.
	PublishSnapshot(ctx context.Context, uid int64, username string, st IdeCodexState) error
}

// IdeErr builds an ide.IdeError (translated by the portal like Python's
// _emsg); IdeProvisionError builds a provision.ProvisionError.
func IdeErr(msg string) error            { return kindErr("IdeError", msg) }
func IdeProvisionError(msg string) error { return kindErr("ProvisionError", msg) }

func ideIsKind(err error, kind string) bool {
	var ie *I18nError
	return errors.As(err, &ie) && ie.Kind == kind
}

type ideDeps struct {
	host     IdeHost
	password IdePasswordSetter
	baseURL  IdeGatewayBaseURL
	codex    IdeCodexRuntime
	locks    sync.Map // uid -> *sync.Mutex (ide._provision_lock)
}

var ideRegistry = struct {
	sync.Mutex
	m map[*App]*ideDeps
}{m: map[*App]*ideDeps{}}

func init() {
	appInits = append(appInits, func(a *App) { ideOf(a) })
}

func ideOf(a *App) *ideDeps {
	ideRegistry.Lock()
	defer ideRegistry.Unlock()
	d := ideRegistry.m[a]
	if d == nil {
		d = &ideDeps{host: ideUnwiredHost{}, codex: ideUnwiredCodexRuntime{}}
		ideRegistry.m[a] = d
	}
	return d
}

// IdeSetHost wires the host side (nil restores the fail-closed default).
func IdeSetHost(a *App, h IdeHost) {
	d := ideOf(a)
	ideRegistry.Lock()
	defer ideRegistry.Unlock()
	if h == nil {
		h = ideUnwiredHost{}
	}
	d.host = h
}

// IdeSetPasswordSetter replaces ide.set_own_password (nil: the Go port).
func IdeSetPasswordSetter(a *App, f IdePasswordSetter) {
	d := ideOf(a)
	ideRegistry.Lock()
	defer ideRegistry.Unlock()
	d.password = f
}

// IdeSetCodexRuntime wires prepare_gateway / publish_snapshot (nil
// restores the failing default).
func IdeSetCodexRuntime(a *App, r IdeCodexRuntime) {
	d := ideOf(a)
	ideRegistry.Lock()
	defer ideRegistry.Unlock()
	if r == nil {
		r = ideUnwiredCodexRuntime{}
	}
	d.codex = r
}

// IdeSetGatewayBaseURL wires gateway_base_url. A non-nil f also makes this
// port of ide_codex.connection_status the /portal page's App.Codex; nil
// restores the slice-1 unwiredCodex there.
func IdeSetGatewayBaseURL(a *App, f IdeGatewayBaseURL) {
	d := ideOf(a)
	ideRegistry.Lock()
	d.baseURL = f
	ideRegistry.Unlock()
	if f != nil {
		a.Codex = ideCodexPublic{a}
	} else {
		a.Codex = unwiredCodex{}
	}
}

// IdeForget drops a's registry entry (call when an App is discarded).
func IdeForget(a *App) {
	ideRegistry.Lock()
	defer ideRegistry.Unlock()
	delete(ideRegistry.m, a)
}

func (a *App) ideDeps() ideDeps {
	d := ideOf(a)
	ideRegistry.Lock()
	defer ideRegistry.Unlock()
	return ideDeps{host: d.host, password: d.password, baseURL: d.baseURL, codex: d.codex}
}

// ideLock mirrors ide._provision_lock(user_id) within this process.
func (a *App) ideLock(uid int64) func() {
	v, _ := ideOf(a).locks.LoadOrStore(uid, &sync.Mutex{})
	m := v.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}

// ---------- defaults ----------

type ideUnwiredHost struct{}

func (ideUnwiredHost) WriteCodeServerConfig(context.Context, string, int64, string) error {
	return IdeErr("sudo not found")
}
func (ideUnwiredHost) RestartIDE(context.Context, string) error { return IdeErr("sudo not found") }
func (ideUnwiredHost) ApplyClaudeConfig(context.Context, int64, string) error {
	return IdeErr("Claude runtime layout could not be safely resolved")
}
func (ideUnwiredHost) ScheduleExtensionInstall(context.Context, int64, string) error {
	return errors.New("Could not schedule IDE extension installation")
}
func (ideUnwiredHost) InstallPubkey(context.Context, string, string) error {
	return usrProvisionUnavailable()
}

type ideUnwiredCodexRuntime struct{}

func (ideUnwiredCodexRuntime) PrepareGateway(context.Context, IdeCodexGatewayRequest) (string, error) {
	return "", errors.New("Codex runtime is not wired")
}
func (ideUnwiredCodexRuntime) PublishSnapshot(context.Context, int64, string, IdeCodexState) error {
	return errors.New("Codex status snapshot is not wired")
}
