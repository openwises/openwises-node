//go:build linux

package ide

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"syscall"
	"time"

	"openwises/platform/internal/ideextensions"
)

// ExtensionBootstrap installs defaults before the first real IDE row exists.
// It owns the same checked worker/stage descriptors as ExtensionWorker, but
// never relaxes ExtensionWorker.Install's existing-row requirement. Construction
// performs no account, extension or service operation. Missing native/stage
// remains a real worker failure unless the engine verifies an existing pin.
type ExtensionBootstrap struct{ worker *ExtensionWorker }

func (ExtensionBootstrap) String() string     { return "OpenWisesExtensionBootstrap(redacted)" }
func (b ExtensionBootstrap) GoString() string { return b.String() }
func (ExtensionBootstrap) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesExtensionBootstrap"}`), nil
}

func NewExtensionBootstrap(service *Service, db *sql.DB, options *ExtensionWorkerOptions) (*ExtensionBootstrap, error) {
	w, e := NewExtensionWorker(service, db, options)
	if e != nil {
		return nil, e
	}
	return &ExtensionBootstrap{worker: w}, nil
}

func (b *ExtensionBootstrap) Close() error {
	if b == nil {
		return nil
	}
	return b.worker.Close()
}

type bootstrapBinding struct {
	user       User
	key, group string
	plan       sql.NullInt64
}

// Qualification is fixed MAIN data, including any IDE row (even a malformed
// one). No private credential is selected. These selectors are not HTTP auth.
func (b *ExtensionBootstrap) current(ctx context.Context, id int64, username string) (bootstrapBinding, error) {
	var v bootstrapBinding
	if b == nil || b.worker == nil || id <= 0 {
		return v, ErrExtensionsWorker
	}
	w := b.worker
	if w.service == nil || w.db == nil || !(&OwnPasswordSetter{Service: w.service, DB: w.db}).sameRepository() {
		return v, ErrExtensionsWorker
	}
	var expiry sql.NullInt64
	var key sql.NullString
	var hasIDE bool
	e := w.db.QueryRowContext(ctx, `SELECT u.id,u.username,u.status,u.expires_at,COALESCE(u.ssh_access,0)!=0,COALESCE(p.ssh_access,0)!=0,k.key_id,u.ugroup,u.plan_id,EXISTS(SELECT 1 FROM main.ide_access i WHERE i.user_id=u.id) FROM main.users u LEFT JOIN main.plans p ON p.id=u.plan_id LEFT JOIN main.gateway_keys k ON k.user_id=u.id WHERE u.id=?`, id).Scan(&v.user.ID, &v.user.Username, &v.user.Status, &expiry, &v.user.UserSSH, &v.user.PlanSSH, &key, &v.group, &v.plan, &hasIDE)
	if e != nil || hasIDE || v.user.ID != id || v.user.Username != username || !key.Valid || strings.TrimSpace(key.String) == "" {
		return bootstrapBinding{}, ErrExtensionsWorker
	}
	if _, e = SystemUsername(v.user.Username); e != nil {
		return bootstrapBinding{}, ErrExtensionsWorker
	}
	v.user.ExpiresAt = expiry.Int64
	v.user.GatewayKey = true
	v.key = key.String
	if e = w.service.eligible(v.user); e != nil {
		return bootstrapBinding{}, e
	}
	return v, nil
}

func (b *ExtensionBootstrap) home(username string) (ManagedHome, error) {
	w := b.worker
	sys, e := SystemUsername(username)
	if e != nil || w.lookup == nil {
		return ManagedHome{}, ErrExtensionsWorker
	}
	h, e := w.lookup(sys)
	if e != nil || h.UID <= 0 || h.GID < 0 || uint64(h.UID) > uint64(^uint32(0)) || uint64(h.GID) > uint64(^uint32(0)) || (os.Geteuid() != 0 && (os.Geteuid() != h.UID || os.Getegid() != h.GID)) || ownPasswordPreflight(h) != nil {
		return ManagedHome{}, ErrExtensionsWorker
	}
	return h, nil
}

// PrepareBeforeRow has no account mutex acquisition: Provisioner already holds
// that mutex. The owned worker's single-run gate still excludes overlapping
// work on this bootstrap. Callers must retain the provisioning cross-process
// lock; these checks are neither a DB transaction nor a native ownership seal.
func (b *ExtensionBootstrap) PrepareBeforeRow(ctx context.Context, id int64, username string) (ExtensionWorkerResult, error) {
	return b.prepare(ctx, id, username, nil)
}

func (b *ExtensionBootstrap) prepare(ctx context.Context, id int64, username string, next Configurer) (ExtensionWorkerResult, error) {
	var out ExtensionWorkerResult
	if b == nil || b.worker == nil {
		return out, ErrExtensionsWorker
	}
	w := b.worker
	pre, preCancel := context.WithTimeout(ctx, 3*time.Second)
	defer preCancel()
	w.mu.Lock()
	if !w.enabled || w.closed {
		w.mu.Unlock()
		return out, ErrDisabled
	}
	if w.done != nil {
		w.mu.Unlock()
		return out, ErrExtensionsBusy
	}
	initial, e := b.current(pre, id, username)
	if e != nil {
		w.mu.Unlock()
		return out, e
	}
	home, e := b.home(username)
	if e != nil {
		w.mu.Unlock()
		return out, e
	}
	var stat syscall.Stat_t
	if w.worker == nil || w.run == nil || syscall.Fstat(int(w.worker.Fd()), &stat) != nil || stat.Dev != w.workerStat.Dev || stat.Ino != w.workerStat.Ino || stat.Size != w.workerStat.Size || stat.Mtim != w.workerStat.Mtim || stat.Ctim != w.workerStat.Ctim {
		w.mu.Unlock()
		return out, ErrExtensionsWorker
	}
	worker, e := extensionDup(w.worker)
	if e != nil {
		w.mu.Unlock()
		return out, ErrExtensionsWorker
	}
	codex, e := extensionDup(w.codex)
	if e != nil {
		worker.Close()
		w.mu.Unlock()
		return out, ErrExtensionsWorker
	}
	startup, e := extensionDup(w.startup)
	if e != nil {
		worker.Close()
		if codex != nil {
			codex.Close()
		}
		w.mu.Unlock()
		return out, ErrExtensionsWorker
	}
	defer worker.Close()
	if codex != nil {
		defer codex.Close()
	}
	if startup != nil {
		defer startup.Close()
	}
	runCtx, cancel := context.WithTimeout(ctx, 900*time.Second)
	done := make(chan struct{})
	w.cancel = cancel
	w.done = done
	run := w.run
	w.mu.Unlock()
	defer func() {
		cancel()
		w.mu.Lock()
		w.cancel = nil
		w.done = nil
		close(done)
		w.mu.Unlock()
	}()
	fresh, e := b.current(runCtx, id, username)
	actual, homeErr := b.home(username)
	if e != nil || fresh != initial || homeErr != nil || actual != home {
		return out, ErrExtensionsWorker
	}
	out.Attempted = true
	claude, claudeErr := extensionDup(w.claude)
	claudeHash := ""
	if claudeErr == nil && claude != nil {
		defer claude.Close()
		claudeHash = w.claudeHash
	} else {
		claude = nil
	}
	out.Installation, e = run(runCtx, worker, codex, startup, home, extensionRequest{"openwises-ide-extensions-v1", id, username, w.codeHash, w.startupHash, claudeHash, claude})
	if e != nil {
		out.OutcomeUnknown = true
		return out, ErrExtensionsWorker
	}
	fresh, e = b.current(runCtx, id, username)
	actual, homeErr = b.home(username)
	if e != nil || fresh != initial || homeErr != nil || actual != home {
		out.OutcomeUnknown = true
		return out, ErrExtensionsWorker
	}
	if !out.Installation.Complete {
		return out, ideextensions.ErrInstallPartial
	}
	if next != nil {
		// This is the real service-owned GroupConfigurer/native readback, not
		// an Installed flag promoted to native readiness or caller authority.
		if e = next.ConfigureExisting(runCtx, id, username); e != nil {
			return out, e
		}
		fresh, e = b.current(runCtx, id, username)
		actual, homeErr = b.home(username)
		if e != nil || fresh != initial || homeErr != nil || actual != home {
			out.OutcomeUnknown = true
			return out, ErrExtensionsWorker
		}
	}
	return out, nil
}

// BootstrapConfigurer composes only the initial provisioning path. Next must
// be the concrete service-owned runtime configuration; nil cannot mean ready.
// Existing-account maintenance should retain its original Configurer.
type BootstrapConfigurer struct {
	Bootstrap *ExtensionBootstrap
	Next      Configurer
}

func (BootstrapConfigurer) String() string     { return "OpenWisesBootstrapConfigurer(redacted)" }
func (v BootstrapConfigurer) GoString() string { return v.String() }
func (BootstrapConfigurer) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesBootstrapConfigurer"}`), nil
}
func (c *BootstrapConfigurer) ConfigureExisting(ctx context.Context, id int64, username string) error {
	if c == nil || c.Bootstrap == nil || c.Next == nil {
		return ErrProvisionDependency
	}
	_, e := c.Bootstrap.prepare(ctx, id, username, c.Next)
	return e
}
