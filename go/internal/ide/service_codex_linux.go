//go:build linux

package ide

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"openwises/platform/internal/codexprocess"
	"openwises/platform/internal/gateway"
)

// Codex authority bridge for the root service job (start of an "all" or
// "codex" account).
//
// What goes where:
//   - The upstream owner credentials (provider logins, OAuth) stay inside the
//     node gateway process. Nothing here reads or forwards them.
//   - The workspace receives only the account's OWN gateway key
//     (gateway_keys.secret_enc, decrypted with the instance master.key by this
//     root job) and the gateway base URL. Claude settings and the Codex
//     provider/launcher files are written into the account's home, private to
//     its OS user. Workspace requests go to the in-machine moderation proxy
//     (workspace_gateway_url, e.g. http://172.17.0.1:3426) or, when unset,
//     the public gateway URL; modproxy then forwards to the gateway, which
//     checks this key's plan, models and limits.
//   - The model/quota authority is the instance's own: the encrypted
//     ide_codex_profile preference, the plan's model list, and a strict usage
//     read for the account's key through the pinned gateway CLI, executed as
//     the non-root service owner (SUDO_UID), never as root.
//
// Codex is optional for start, as in the Python ide_codex.configure_existing:
// a missing preference, exhausted quota, missing extension or an unwired
// bridge never stops an otherwise permitted IDE. The outcome is audited
// (ide.codex.configure). Claude for an "all" account stays mandatory.

const (
	CodexOutcomeConfigured    = "configured"
	CodexOutcomeNotConfigured = "not_configured" // bridge not wired in the job configuration
	CodexOutcomeNotReady      = "not_ready"      // no preference / model not in plan / quota / key
	CodexOutcomeUnavailable   = "unavailable"    // pinned artifacts or native setup failed
)

type serviceCodexDependencies struct {
	gatewayFile func(path, digest string) (*os.File, error)
	launcher    func(path, digest string) (codexprocess.LauncherArtifact, error)
	execOwner   func() (codexJobExecution, error)
	executor    func(*os.File, codexJobExecution) gateway.Executor
	configure   func(context.Context, *CodexConfigurer, int64, string) error
}

func serviceCodexDefaults() serviceCodexDependencies {
	d := codexJobDefaults()
	return serviceCodexDependencies{
		gatewayFile: func(path, digest string) (*os.File, error) {
			if !provisionJobPath(path) {
				return nil, ErrProvisionJobNativeAuthority
			}
			f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if e != nil {
				return nil, ErrProvisionJobNativeAuthority
			}
			defer f.Close()
			return codexJobGatewayFile(f, digest)
		},
		launcher: func(path, digest string) (codexprocess.LauncherArtifact, error) {
			if !provisionJobPath(path) {
				return codexprocess.LauncherArtifact{}, ErrProvisionJobNativeAuthority
			}
			f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if e != nil {
				return codexprocess.LauncherArtifact{}, ErrProvisionJobNativeAuthority
			}
			defer f.Close()
			return codexprocess.LoadLauncherArtifact(f, digest)
		},
		execOwner: d.owner,
		executor:  d.executor,
		configure: func(ctx context.Context, c *CodexConfigurer, id int64, name string) error {
			return c.ConfigureExisting(ctx, id, name)
		},
	}
}

// newServiceCodexDependencies is replaced by tests only.
var newServiceCodexDependencies = serviceCodexDefaults

func (c ServiceJobConfiguration) codexWired() bool {
	return c.CodexGatewayPath != "" && c.CodexLauncherPath != "" && c.GatewayPublicURL != ""
}

// codexStartBridge is the optional Codex Configurer used by the service job.
// ConfigureExisting never fails the start; Outcome reports what happened.
type codexStartBridge struct {
	db      *sql.DB
	cfg     ServiceJobConfiguration
	dataDir string
	owner   int
	now     func() time.Time
	lookup  func(string) (ManagedHome, error)
	deps    serviceCodexDependencies
	outcome string
	stage   string // which step made the outcome unavailable (audit only)
}

func (b *codexStartBridge) Outcome() string { return b.outcome }

func (b *codexStartBridge) ConfigureExisting(ctx context.Context, id int64, name string) error {
	b.stage = ""
	b.outcome = b.attempt(ctx, id, name)
	detail := b.outcome
	if b.stage != "" {
		detail += " at " + b.stage
	}
	if b.db != nil && ctx != nil && ctx.Err() == nil {
		now := time.Now
		if b.now != nil {
			now = b.now
		}
		// Best effort, like the Python audit after prepare; no credentials.
		_, _ = b.db.ExecContext(ctx, `INSERT INTO main.audit_log(actor,action,target,detail,created_at) VALUES(?,?,?,?,?)`, "system", "ide.codex.configure", name, detail+"; no credentials logged", now().Unix())
		b.publishCodexSnapshot(name, now())
	}
	return nil
}

func (b *codexStartBridge) attempt(ctx context.Context, id int64, name string) string {
	if b == nil || !b.cfg.codexWired() {
		return CodexOutcomeNotConfigured
	}
	d := b.deps
	if ctx == nil || ctx.Err() != nil || b.db == nil || d.gatewayFile == nil || d.launcher == nil || d.execOwner == nil || d.executor == nil || d.configure == nil {
		b.stage = "inputs"
		return CodexOutcomeUnavailable
	}
	artifact, e := d.launcher(b.cfg.CodexLauncherPath, b.cfg.CodexLauncherSHA256)
	if e != nil || artifact.Size() <= 0 {
		b.stage = "launcher"
		return CodexOutcomeUnavailable
	}
	runAs, e := d.execOwner()
	if e != nil || runAs.uid == 0 || int(runAs.uid) != b.owner {
		b.stage = "owner"
		return CodexOutcomeUnavailable
	}
	gw, e := d.gatewayFile(b.cfg.CodexGatewayPath, b.cfg.CodexGatewaySHA256)
	if e != nil || gw == nil {
		b.stage = "gateway"
		return CodexOutcomeUnavailable
	}
	defer gw.Close()
	client := gateway.NewClient([]string{"owned-openwises-gateway"}, 30*time.Second)
	client.Exec = d.executor(gw, runAs)
	authority, e := NewCodexModelAuthority(b.db, client, &CodexModelAuthorityOptions{Enabled: true, DataDirectory: b.dataDir, ConfigDirectory: b.cfg.ConfigDirectory, GatewayPublicURL: b.cfg.GatewayPublicURL, OwnerUID: b.owner, Now: b.now})
	if e != nil {
		b.stage = "authority"
		return CodexOutcomeUnavailable
	}
	// Classify first: a missing preference/plan model/quota is not a fault.
	if _, e = authority.Models(ctx, id); e != nil {
		if errors.Is(e, ErrCodexModelUnavailable) || errors.Is(e, ErrDisabled) {
			return CodexOutcomeNotReady
		}
		b.stage = "models: " + auditError(e)
		return CodexOutcomeUnavailable
	}
	crypto, codec, e := codexJobCrypto(b.cfg.ConfigDirectory, b.owner)
	if e != nil {
		b.stage = "crypto"
		return CodexOutcomeUnavailable
	}
	factory, e := codexprocess.New(b.db, &codexprocess.Options{Enabled: true, Now: b.now})
	if e != nil {
		b.stage = "factory"
		return CodexOutcomeUnavailable
	}
	c := &CodexConfigurer{DB: b.db, Enabled: true, Now: b.now, GatewayPublicURL: b.cfg.GatewayPublicURL, WorkspaceGatewayURL: b.cfg.WorkspaceGatewayURL, PortalOrigin: b.cfg.PortalOrigin,
		Decrypt: crypto.decrypt, Home: b.lookup, Models: authority.Models, Codec: codec, Factory: factory, Artifact: artifact}
	if e = d.configure(ctx, c, id, name); e != nil {
		b.stage = "configure: " + auditError(e)
		return CodexOutcomeUnavailable
	}
	return CodexOutcomeConfigured
}

func newCodexStartBridge(db *sql.DB, cfg ServiceJobConfiguration, path string, owner int, now func() time.Time, lookup func(string) (ManagedHome, error)) *codexStartBridge {
	return &codexStartBridge{db: db, cfg: cfg, dataDir: filepath.Dir(path), owner: owner, now: now, lookup: lookup, deps: newServiceCodexDependencies()}
}

var _ Configurer = (*codexStartBridge)(nil)

// auditError is a short printable error text for the audit detail. Errors on
// these paths are package sentinels (no credentials or file contents).
func auditError(e error) string {
	if e == nil {
		return ""
	}
	out := []rune{}
	for _, r := range e.Error() {
		if r < 32 || r == 127 {
			r = 32
		}
		out = append(out, r)
		if len(out) >= 160 {
			break
		}
	}
	return string(out)
}
