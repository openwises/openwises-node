//go:build linux

package ide

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// Portal "configure Claude" for the account's own IDE. The instance web runs
// as the service owner and cannot write another OS account's home, so the
// write happens in the root extensions job (--claude-config), synchronously,
// before the default extension install is queued. The job re-reads the
// account from the database: active, IDE row, own gateway key, group
// claude/all. It writes only that account's own key and the gateway URL.

var ErrExtensionClaudeConfig = errors.New("OpenWises IDE Claude configuration job unavailable")

type extensionClaudeDependencies struct {
	rootDir string
	euid    func() int
	owner   func() (int, error)
	now     func() time.Time
	lookup  func(string) (ManagedHome, error)
}

func defaultExtensionClaudeDependencies() extensionClaudeDependencies {
	d := defaultExtensionJobDependencies()
	return extensionClaudeDependencies{rootDir: d.rootDir, euid: d.euid, owner: d.owner, now: time.Now, lookup: LookupManagedHome}
}

// RunExtensionClaudeConfig is the --claude-config mode of ide-extensions-job.
func RunExtensionClaudeConfig(ctx context.Context, configPath string, id int64) error {
	return runExtensionClaudeConfig(ctx, configPath, id, defaultExtensionClaudeDependencies())
}

func runExtensionClaudeConfig(ctx context.Context, configPath string, id int64, d extensionClaudeDependencies) (err error) {
	if ctx == nil || ctx.Err() != nil || d.euid == nil || d.euid() != 0 || d.owner == nil || d.lookup == nil || id <= 0 {
		return ErrExtensionJobPermission
	}
	owner, e := d.owner()
	if e != nil || owner <= 0 {
		return ErrExtensionJobPermission
	}
	cfg, _, e := readExtensionJobConfiguration(configPath, owner)
	if e != nil {
		return e
	}
	if !cfg.Enabled {
		return ErrDisabled
	}
	if cfg.ConfigDirectory == "" || cfg.GatewayPublicURL == "" {
		return ErrExtensionClaudeConfig
	}
	db, before, e := openExtensionJobDB(ctx, filepath.Dir(configPath), owner)
	if e != nil {
		return e
	}
	defer func() {
		if db.Close() != nil && err == nil {
			err = ErrExtensionJob
		}
	}()
	service := &Service{Repo: SQLRepository{DB: db}, Enabled: true, Now: d.now}
	qualifier := &ExtensionWorker{service: service, db: db}
	user, key, e := qualifier.current(ctx, id)
	if e != nil {
		return e
	}
	var group string
	if db.QueryRowContext(ctx, `SELECT ugroup FROM main.users WHERE id=?`, id).Scan(&group) != nil {
		return ErrExtensionClaudeConfig
	}
	if group != "claude" && group != "all" {
		return ErrConfiguration
	}
	lock, e := extensionJobLock(d.rootDir, before, id)
	if e != nil {
		return e
	}
	defer lock.Close()
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	crypto, e := readProvisionJobCrypto(cfg.ConfigDirectory, owner)
	if e != nil {
		return ErrConfiguration
	}
	claude := &ClaudeConfigurer{DB: db, Enabled: true, Now: d.now, GatewayPublicURL: cfg.GatewayPublicURL, WorkspaceGatewayURL: cfg.WorkspaceGatewayURL, Decrypt: crypto.decrypt, Home: d.lookup}
	if e = claude.ConfigureExisting(ctx, id, user.Username); e != nil {
		return e
	}
	fresh, freshKey, e := qualifier.current(ctx, id)
	_, after, pe := jobDataDirectory(filepath.Dir(configPath), owner)
	if e != nil || pe != nil || fresh != user || freshKey != key || !os.SameFile(before, after) {
		return ErrExtensionJob
	}
	return nil
}

// ConfigureClaude runs the job's --claude-config mode synchronously through
// the existing sudo policy. A nil error means the job wrote the settings.
func (s *ExtensionsScheduler) ConfigureClaude(ctx context.Context, id int64, username string) error {
	if s == nil || !s.enabled {
		return ErrDisabled
	}
	if s.runner == nil || s.uid == nil || s.uid() <= 0 || id <= 0 {
		return ErrExtensionClaudeConfig
	}
	user, _, e := (&ExtensionWorker{service: s.service, db: s.db}).current(ctx, id)
	if e != nil {
		return e
	}
	if user.Username != username {
		return ErrIdentity
	}
	cfg, _, e := readExtensionJobConfiguration(s.configPath, s.uid())
	if e != nil || cfg.ConfigDirectory == "" {
		return ErrExtensionClaudeConfig
	}
	if !cfg.Enabled {
		return ErrDisabled
	}
	artifact, e := protectedExtensionProgram(s.jobPath, s.jobSHA, "openwises/platform/cmd/ide-extensions-job")
	if e != nil {
		return ErrExtensionClaudeConfig
	}
	if artifact.Close() != nil {
		return ErrExtensionClaudeConfig
	}
	c, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if _, e = s.runner.Run(c, "/usr/bin/sudo", "-n", s.jobPath, "--server-config", s.configPath, "--user-id", strconv.FormatInt(id, 10), "--claude-config"); e != nil {
		return ErrExtensionClaudeConfig
	}
	return nil
}
