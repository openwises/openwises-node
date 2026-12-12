//go:build linux

package instanceide

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"openwises/platform/internal/codexprocess"
	"openwises/platform/internal/gateway"
	"openwises/platform/internal/ide"
	"openwises/platform/internal/instanceweb"
)

// RC4 wiring of Root's Codex model authority (4623aca), Codex job
// composition (b78838e) and authenticated admin IDE reset job (4957cfe).
// Every feature is OFF unless its option is set; with none set, the
// instance web behaves exactly as RC3.

// RC4Options are the cmd/instance flags.
type RC4Options struct {
	// Codex model authority through the instance's own (non-root)
	// gateway.Client.
	ModelAuthority bool
	Gateway        *gateway.Client

	// Codex job composition. The privileged job never runs a gateway CLI
	// from configuration: the only native gateway binary it may use is this
	// pinned absolute path verified against its sha256, executed under the
	// non-root service identity (SUDO_UID) by Root's executor.
	CodexJob                         bool
	CodexGatewayBin, CodexGatewaySHA string
	LauncherPath, LauncherSHA        string
	ExtWorkerPath, ExtWorkerSHA      string
	ExtStartupPath, ExtStartupSHA    string
	CodeServerSHA                    string

	// Authenticated admin IDE password reset job.
	ResetJob                  bool
	ResetJobPath, ResetJobSHA string
	ResetConfigPath           string
}

func pinnedFile(path, want string) (*os.File, error) {
	if path == "" || path[0] != '/' || want == "" {
		return nil, fmt.Errorf("pinned artifact %q: absolute path and sha256 required", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		f.Close()
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		f.Close()
		return nil, fmt.Errorf("pinned artifact %s: sha256 mismatch", path)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func service(cfg Config) *ide.Service {
	return &ide.Service{Repo: ide.SQLRepository{DB: cfg.DB}, Enabled: cfg.IDEEnabled, Now: cfg.Now}
}

// codexComposer builds one composition per request (it is bound to one
// account id) and returns it as a Configurer.
type codexComposer func(ctx context.Context, uid int64) (interface {
	ConfigureExisting(context.Context, int64, string) error
	Close() error
}, error)

// codexJobRuntime is instanceweb.IdeCodexRuntime over the composition.
// PublishSnapshot keeps the previously wired implementation.
type codexJobRuntime struct {
	compose codexComposer
	prev    instanceweb.IdeCodexRuntime
}

func (r codexJobRuntime) PrepareGateway(ctx context.Context, req instanceweb.IdeCodexGatewayRequest) (string, error) {
	c, err := r.compose(ctx, req.OwnerID)
	if err != nil {
		return "connection_failed", nil
	}
	defer c.Close()
	name := req.SysUser
	if len(name) > 2 && name[:2] == "u_" {
		name = name[2:]
	}
	if err := c.ConfigureExisting(ctx, req.OwnerID, name); err != nil {
		return "connection_failed", nil
	}
	return "configured", nil
}

func (r codexJobRuntime) PublishSnapshot(ctx context.Context, uid int64, username string, st instanceweb.IdeCodexState) error {
	return r.prev.PublishSnapshot(ctx, uid, username, st)
}

// WireRC4 installs the enabled features; it refuses (error) when an enabled
// feature lacks a required artifact, so a misconfigured flag never silently
// runs with a partial setup.
func WireRC4(a *instanceweb.App, cfg Config, o RC4Options) error {
	svc := service(cfg)
	var authority *ide.CodexModelAuthority
	if o.ModelAuthority {
		var err error
		authority, err = ide.NewCodexModelAuthority(cfg.DB, o.Gateway, &ide.CodexModelAuthorityOptions{Enabled: true,
			DataDirectory: a.Settings.DataDir, ConfigDirectory: a.Settings.ConfigDir,
			GatewayPublicURL: cfg.GatewayPublicURL, OwnerUID: os.Getuid(), Now: cfg.Now})
		if err != nil {
			return fmt.Errorf("codex model authority: %w", err)
		}
	}
	if o.ModelAuthority {
		instanceweb.IdeSetCodexModels(a, func(ctx context.Context, uid int64) (string, []string, bool, error) {
			s, err := authority.Models(ctx, uid)
			return s.Model, s.PermittedModels, s.ProviderSupportsResponses, err
		})
	}
	if o.CodexJob {
		for _, p := range [][2]string{{o.CodexGatewayBin, o.CodexGatewaySHA}, {o.LauncherPath, o.LauncherSHA},
			{o.ExtWorkerPath, o.ExtWorkerSHA}, {o.ExtStartupPath, o.ExtStartupSHA}} {
			f, err := pinnedFile(p[0], p[1])
			if err != nil {
				return fmt.Errorf("codex job: %w", err)
			}
			f.Close()
		}
		if o.CodeServerSHA == "" {
			return errors.New("codex job: code-server sha256 required")
		}
		lf, _ := pinnedFile(o.LauncherPath, o.LauncherSHA)
		artifact, err := codexprocess.LoadLauncherArtifact(lf, o.LauncherSHA)
		lf.Close()
		if err != nil {
			return fmt.Errorf("codex job: launcher artifact: %w", err)
		}
		compose := func(ctx context.Context, uid int64) (interface {
			ConfigureExisting(context.Context, int64, string) error
			Close() error
		}, error) {
			worker, err := pinnedFile(o.ExtWorkerPath, o.ExtWorkerSHA)
			if err != nil {
				return nil, err
			}
			startup, err := pinnedFile(o.ExtStartupPath, o.ExtStartupSHA)
			if err != nil {
				worker.Close()
				return nil, err
			}
			boot, err := ide.NewExtensionBootstrap(svc, cfg.DB, &ide.ExtensionWorkerOptions{Enabled: true,
				WorkerFile: worker, WorkerSHA256: o.ExtWorkerSHA, CodeServerSHA256: o.CodeServerSHA,
				StartupFile: startup, StartupSHA256: o.ExtStartupSHA})
			if err != nil {
				worker.Close()
				startup.Close()
				return nil, err
			}
			gw, err := pinnedFile(o.CodexGatewayBin, o.CodexGatewaySHA)
			if err != nil {
				boot.Close()
				return nil, err
			}
			comp, err := ide.NewCodexJobComposition(ctx, svc, uid, &ide.CodexJobOptions{Enabled: true,
				DataDirectory: a.Settings.DataDir, ConfigDirectory: a.Settings.ConfigDir,
				GatewayPublicURL: cfg.GatewayPublicURL, PortalOrigin: a.Settings.BaseURL, WorkspaceGatewayURL: cfg.WorkspaceGatewayURL,
				GatewayFile: gw, GatewaySHA256: o.CodexGatewaySHA, Artifact: artifact, Bootstrap: boot})
			if err != nil {
				gw.Close()
				boot.Close()
				return nil, err
			}
			return closeBoth{comp, boot}, nil
		}
		instanceweb.IdeSetCodexRuntime(a, codexJobRuntime{compose: compose, prev: instanceweb.IdeCodexRuntimeOf(a)})
	}
	if o.ResetJob {
		// startup check of the pinned job binary and its configuration
		if _, err := ide.NewPasswordResetJobCaller(svc, cfg.DB, &ide.PasswordResetJobCallerOptions{Enabled: true,
			JobPath: o.ResetJobPath, JobSHA256: o.ResetJobSHA, ConfigPath: o.ResetConfigPath,
			Authorize: func(context.Context, int64, string, string) (ide.PasswordResetSessionData, error) {
				return ide.PasswordResetSessionData{}, errors.New("startup check only")
			}}); err != nil {
			return fmt.Errorf("ide reset job: %w", err)
		}
		instanceweb.UsrSetAdminIDEReset(a, func(ctx context.Context, uid int64, username, actor string, auth instanceweb.AdminResetAuthorizer) error {
			caller, err := ide.NewPasswordResetJobCaller(svc, cfg.DB, &ide.PasswordResetJobCallerOptions{Enabled: true,
				JobPath: o.ResetJobPath, JobSHA256: o.ResetJobSHA, ConfigPath: o.ResetConfigPath,
				Authorize: func(c context.Context, id int64, name, act string) (ide.PasswordResetSessionData, error) {
					s, err := auth(c, id, name, act)
					return ide.PasswordResetSessionData{AdminID: s.AdminID, AdminRevision: s.AdminRevision,
						Cookie: s.Cookie, CSRF: s.CSRF}, err
				}})
			if err != nil {
				return resetErr(err)
			}
			if _, err := caller.Reset(ctx, uid, username, actor); err != nil {
				return resetErr(err)
			}
			return nil
		})
	}
	return nil
}

type closeBoth struct {
	*ide.CodexJobComposition
	boot *ide.ExtensionBootstrap
}

func (c closeBoth) Close() error {
	e1 := c.CodexJobComposition.Close()
	e2 := c.boot.Close()
	return errors.Join(e1, e2)
}

// resetErr maps the reset job's refusals to Python-visible texts: an admin
// session/CSRF that no longer validates asks for a fresh admin sign-in
// ("请重新登录管理员账号。", web.py's admin re-auth text); the rest go through
// MapError (Python's texts) like the other IDE paths.
func resetErr(err error) error {
	switch {
	case errors.Is(err, ide.ErrAdminResetAuthorization):
		return instanceweb.IdeErr("请重新登录管理员账号。")
	}
	return MapError(err)
}
