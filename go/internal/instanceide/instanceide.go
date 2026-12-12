//go:build linux

// Package instanceide wires Root's IDE / runtime implementation
// (internal/ide, internal/runtimes, internal/gatewaybaseurl) into the
// instance web service's portal IDE seams (instanceweb ide_deps.go).
//
// It is behind the "instanceide" build tag until Root's branch
// (go-instance-ide-20261108) is merged next to instanceweb; instanceweb
// itself never imports these packages. Build with -tags instanceide.
//
// Left on instanceweb's fail-closed defaults unless a job is wired (see
// jobs.go): ide_extensions.schedule_install, provision.install_pubkey (ops
// worker), and the Codex runtime (codex_runtime.prepare_gateway /
// ide_codex.publish_snapshot I/O).
package instanceide

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"openwises/platform/internal/gatewaybaseurl"
	"openwises/platform/internal/ide"
	"openwises/platform/internal/instanceweb"
	"openwises/platform/internal/runtimes"
)

// Config is the trusted instance assembly for the adapters.
type Config struct {
	DB               *sql.DB // the instance platform.db handle (App.Store.DB)
	IDEEnabled       bool    // PLATFORM_IDE_ENABLED
	Bind             string  // PLATFORM_IDE_BIND (default 0.0.0.0)
	GatewayPublicURL string  // PLATFORM_GATEWAY_URL
	// WorkspaceGatewayURL is PLATFORM_WORKSPACE_GATEWAY_URL: the in-machine
	// moderation proxy address workspace profiles use ("" = public URL).
	WorkspaceGatewayURL string
	// Decrypt is crypto.decrypt over a gateway_keys.secret_enc value.
	Decrypt func(blob []byte) (string, error)
	Now     func() time.Time
	// Home resolves an existing OS account; nil = ide.LookupManagedHome.
	Home func(string) (ide.ManagedHome, error)
	// Runner runs the fixed systemctl commands; nil = ide.ExecRunner.
	Runner ide.Runner
}

func (c Config) home() func(string) (ide.ManagedHome, error) {
	if c.Home != nil {
		return c.Home
	}
	return ide.LookupManagedHome
}

// Host implements instanceweb.IdeHost with Root's runtimes / systemd /
// Claude configurer.
type Host struct {
	cfg     Config
	systemd *ide.Systemd
	claude  *ide.ClaudeConfigurer
	// ext, when set (-ide-extensions-job), does the Claude write and the
	// default extension install through the root ide-extensions-job.
	ext *ide.ExtensionsScheduler
}

// NewHost builds the host adapter.
func NewHost(cfg Config) *Host {
	return &Host{cfg: cfg, systemd: ide.NewSystemd(cfg.Runner), claude: &ide.ClaudeConfigurer{
		DB: cfg.DB, GatewayPublicURL: cfg.GatewayPublicURL, WorkspaceGatewayURL: cfg.WorkspaceGatewayURL, Enabled: cfg.IDEEnabled, Now: cfg.Now,
		Decrypt: func(s string) (string, error) { return cfg.Decrypt([]byte(s)) }, Home: cfg.Home}}
}

// WriteCodeServerConfig is ide._write_file(config.yaml) via
// runtimes.ApplyCodeServerConfig (fixed managed path, private-file guards).
func (h *Host) WriteCodeServerConfig(_ context.Context, sysuser string, port int64, password string) error {
	home, err := h.cfg.home()(sysuser)
	if err != nil {
		return MapError(err)
	}
	if port < 1 || port > 65535 {
		return MapError(ide.ErrNotProvisioned)
	}
	if _, err := runtimes.ApplyCodeServerConfig(runtimes.CodeServerConfigRequest{Root: home.Path, OwnerUID: home.UID,
		OwnerGID: home.GID, Bind: h.cfg.Bind, Port: int(port), Password: password}); err != nil {
		return MapError(ide.ErrConfiguration)
	}
	return nil
}

// RestartIDE is ide._systemctl("restart", sysuser, check=True).
func (h *Host) RestartIDE(ctx context.Context, sysuser string) error {
	if err := h.systemd.RestartAfterPasswordChange(ctx, sysuser); err != nil {
		return instanceweb.IdeErr("systemctl restart code-server@" + sysuser + ".service failed")
	}
	return nil
}

// ApplyClaudeConfig is configure_gateway's file part via
// ide.ClaudeConfigurer (which repeats the account checks).
func (h *Host) ApplyClaudeConfig(ctx context.Context, uid int64, username string) error {
	if h.ext != nil {
		if err := h.ext.ConfigureClaude(ctx, uid, username); err != nil {
			if errors.Is(err, ide.ErrExtensionClaudeConfig) || errors.Is(err, ide.ErrConfiguration) {
				return instanceweb.IdeErr("Claude runtime layout could not be safely resolved")
			}
			return MapError(err)
		}
		return nil
	}
	if err := h.claude.ConfigureExisting(ctx, uid, username); err != nil {
		if errors.Is(err, ide.ErrConfiguration) {
			return instanceweb.IdeErr("Claude runtime layout could not be safely resolved")
		}
		return MapError(err)
	}
	return nil
}

// ScheduleExtensionInstall queues the root ide-extensions-job when wired;
// otherwise it fails like Python's RuntimeError.
func (h *Host) ScheduleExtensionInstall(ctx context.Context, uid int64, username string) error {
	if h.ext == nil {
		return errors.New("Could not schedule IDE extension installation")
	}
	if err := h.ext.ScheduleExtensions(ctx, uid, username); err != nil {
		return errors.New("Could not schedule IDE extension installation")
	}
	return nil
}

// StartupPin is the pinned startup VSIX sha256 ("" when the extensions
// job is not wired); instanceweb queues the job at IDE start when it changed.
func (h *Host) StartupPin() string {
	if h.ext == nil {
		return ""
	}
	return h.ext.StartupPin()
}

// InstallPubkey: provision.install_pubkey has no Go port yet.
func (h *Host) InstallPubkey(context.Context, string, string) error {
	return instanceweb.IdeProvisionError("system account provisioning is unavailable")
}

// PasswordSetter returns ide.set_own_password backed by Root's
// OwnPasswordSetter (transactional save, restart only after COMMIT). The
// portal route has already reauthenticated the account; Authorize binds
// the authoritative DB username to the session's username.
func PasswordSetter(cfg Config) instanceweb.IdePasswordSetter {
	svc := &ide.Service{Repo: ide.SQLRepository{DB: cfg.DB}, Enabled: cfg.IDEEnabled, Now: cfg.Now}
	systemd := ide.NewSystemd(cfg.Runner)
	return func(ctx context.Context, uid int64, username, password string) error {
		s := ide.OwnPasswordSetter{Service: svc, DB: cfg.DB, Bind: cfg.Bind, Home: cfg.home(),
			Authorize: func(_ context.Context, id int64, name string) error {
				if id != uid || name != username {
					return ide.ErrIdentity
				}
				return nil
			},
			Restart: systemd.RestartAfterPasswordChange}
		if err := s.SetOwnPassword(ctx, uid, password); err != nil {
			if errors.Is(err, ide.ErrPasswordReauthentication) {
				return instanceweb.IdeErr(ide.ErrIdentity.Error())
			}
			return MapError(err)
		}
		return nil
	}
}

// pythonText maps Root's sentinel errors to the ide.py message (only where
// the texts differ; the rest already carry the Python text).
var pythonText = map[error]string{
	ide.ErrDisabled: "服务器当前未开放网页 IDE",
}

// MapError turns Root's sentinel errors into instanceweb IdeError kinds
// (shown on the portal like Python's IdeError); other errors (context,
// database) are returned unchanged and become a 500 like an unexpected
// Python exception.
func MapError(err error) error {
	for _, s := range []error{ide.ErrDisabled, ide.ErrMissingUser, ide.ErrInactive, ide.ErrInvited, ide.ErrSSH,
		ide.ErrGateway, ide.ErrNotProvisioned, ide.ErrConfiguration, ide.ErrIdentity,
		ide.ErrPasswordLength, ide.ErrPasswordComposition, ide.ErrPasswordInput, ide.ErrPasswordPersistence,
		ide.ErrPasswordOutcomeUnknown, ide.ErrPasswordRestartPending} {
		if errors.Is(err, s) {
			if t, ok := pythonText[s]; ok {
				return instanceweb.IdeErr(t)
			}
			return instanceweb.IdeErr(s.Error())
		}
	}
	return err
}

// GatewayBaseURL is codex_config.gateway_base_url (test_context=False).
func GatewayBaseURL(u string) (string, error) { return gatewaybaseurl.Normalize(u, false) }

// Wire attaches the adapters to a: the host side, Root's password setter
// and gateway_base_url (which also switches App.Codex to the
// connection_status port).
func Wire(a *instanceweb.App, cfg Config) {
	instanceweb.IdeSetHost(a, NewHost(cfg))
	instanceweb.IdeSetPasswordSetter(a, PasswordSetter(cfg))
	instanceweb.IdeSetGatewayBaseURL(a, GatewayBaseURL)
}

// ConfigFor derives Config from an App's settings and store.
func ConfigFor(a *instanceweb.App) Config {
	bind := "0.0.0.0"
	if a.Settings.Env != nil {
		if v := a.Settings.Env("PLATFORM_IDE_BIND"); v != "" {
			bind = v
		}
	}
	return Config{DB: a.Store.DB, IDEEnabled: a.Settings.IDEEnabled, Bind: bind,
		GatewayPublicURL: a.Settings.GatewayPublicURL, WorkspaceGatewayURL: a.Settings.WorkspaceGatewayURL,
		Decrypt: a.Store.Decrypt, Now: a.Now}
}

var _ instanceweb.IdeHost = (*Host)(nil)
