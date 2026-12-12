//go:build linux

package ide

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var ErrExtensionSchedule = errors.New("OpenWises IDE extension scheduling unavailable; inspect deployment")

type ExtensionScheduleOptions struct {
	Enabled                        bool
	JobPath, JobSHA256, ConfigPath string
	Runner                         Runner
}
type ExtensionsScheduler struct {
	service                     *Service
	db                          *sql.DB
	enabled                     bool
	jobPath, jobSHA, configPath string
	runner                      Runner
	uid                         func() int
}
type ExtensionScheduleResult struct {
	UserID                                                                     int64
	Attempted, Queued, AlreadyActive, ImplementationUnverified, OutcomeUnknown bool
}

func (ExtensionScheduleResult) String() string {
	return "OpenWisesExtensionScheduleResult(queue_metadata_only)"
}
func (v ExtensionScheduleResult) GoString() string { return v.String() }
func NewExtensionsScheduler(service *Service, db *sql.DB, options *ExtensionScheduleOptions) (*ExtensionsScheduler, error) {
	s := &ExtensionsScheduler{service: service, db: db, uid: os.Geteuid}
	if options == nil || !options.Enabled {
		return s, nil
	}
	if service == nil || db == nil || !(&OwnPasswordSetter{Service: service, DB: db}).sameRepository() || !filepath.IsAbs(options.ConfigPath) || filepath.Clean(options.ConfigPath) != options.ConfigPath {
		return nil, ErrExtensionSchedule
	}
	file, e := protectedExtensionProgram(options.JobPath, options.JobSHA256, "openwises/platform/cmd/ide-extensions-job")
	if e != nil {
		return nil, ErrExtensionSchedule
	}
	if file.Close() != nil {
		return nil, ErrExtensionSchedule
	}
	s.enabled = true
	s.jobPath = options.JobPath
	s.jobSHA = options.JobSHA256
	s.configPath = options.ConfigPath
	s.runner = options.Runner
	if s.runner == nil {
		s.runner = ExecRunner{}
	}
	return s, nil
}

// ScheduleExtensions supplies only the existing error-only callback. A nil
// error means queue accepted/already active, NEVER extension installation.
func (s *ExtensionsScheduler) ScheduleExtensions(ctx context.Context, id int64, username string) error {
	_, e := s.Schedule(ctx, id, username)
	return e
}
func (s *ExtensionsScheduler) Schedule(ctx context.Context, id int64, username string) (ExtensionScheduleResult, error) {
	out := ExtensionScheduleResult{UserID: id}
	if s == nil || !s.enabled {
		return out, ErrDisabled
	}
	if s.runner == nil || s.uid == nil || s.uid() <= 0 {
		return out, ErrExtensionSchedule
	}
	qualifier := &ExtensionWorker{service: s.service, db: s.db}
	user, key, e := qualifier.current(ctx, id)
	if e != nil || user.Username != username {
		return out, ErrExtensionSchedule
	}
	owner := s.uid()
	cfg, _, e := readExtensionJobConfiguration(s.configPath, owner)
	if e != nil {
		return out, ErrExtensionSchedule
	}
	if !cfg.Enabled {
		return out, ErrDisabled
	}
	expected, _, e := jobDataDirectory(filepath.Dir(s.configPath), owner)
	if e != nil {
		return out, ErrExtensionSchedule
	}
	rows, e := s.db.QueryContext(ctx, "PRAGMA database_list")
	if e != nil {
		return out, ErrExtensionSchedule
	}
	matched := false
	for rows.Next() {
		var seq int
		var name, path string
		if e = rows.Scan(&seq, &name, &path); e != nil {
			rows.Close()
			return out, ErrExtensionSchedule
		}
		if name == "main" && path == expected {
			matched = true
		}
	}
	scanErr := rows.Err()
	closeErr := rows.Close()
	if scanErr != nil || closeErr != nil || !matched {
		return out, ErrExtensionSchedule
	}
	artifact, e := protectedExtensionProgram(s.jobPath, s.jobSHA, "openwises/platform/cmd/ide-extensions-job")
	if e != nil {
		return out, ErrExtensionSchedule
	}
	if artifact.Close() != nil {
		return out, ErrExtensionSchedule
	}
	unit := "openwises-ide-extensions-" + strconv.FormatInt(id, 10) // one transient unit per account prevents overlap
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	state, stateErr := s.runner.Run(c, "/usr/bin/systemctl", "--user", "is-active", unit)
	cancel()
	observed := strings.TrimSpace(string(state))
	if observed == "active" || observed == "activating" {
		if stateErr != nil {
			return out, ErrExtensionSchedule
		}
		out.AlreadyActive = true
		out.ImplementationUnverified = true
		return out, nil
	}
	var exit interface{ ExitCode() int }
	expectedExit := stateErr == nil || (errors.As(stateErr, &exit) && (exit.ExitCode() == 3 || exit.ExitCode() == 4))
	if !expectedExit || (observed != "inactive" && observed != "failed" && observed != "unknown" && !(stateErr != nil && exit != nil && exit.ExitCode() == 4)) {
		return out, ErrExtensionSchedule
	}
	fresh, freshKey, e := qualifier.current(ctx, id)
	if e != nil || fresh != user || freshKey != key {
		return out, ErrExtensionSchedule
	}
	if _, _, e = readExtensionJobConfiguration(s.configPath, owner); e != nil {
		return out, ErrExtensionSchedule
	}
	out.Attempted = true
	c, cancel = context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, e = s.runner.Run(c, "/usr/bin/systemd-run", "--user", "--collect", "--unit="+unit, "--working-directory="+filepath.Dir(s.configPath), "--property=RuntimeMaxSec=900", "--property=CPUQuota=50%", "/usr/bin/sudo", "-n", s.jobPath, "--server-config", s.configPath, "--user-id", strconv.FormatInt(id, 10))
	if e != nil {
		out.OutcomeUnknown = true
		return out, ErrExtensionSchedule
	}
	out.Queued = true
	return out, nil
}

// StartupPin is the startup VSIX sha256 the current job configuration
// installs ("" = none or unreadable). Read on each call: a release
// switches the configuration file, not this process.
func (s *ExtensionsScheduler) StartupPin() string {
	cfg, _, e := readExtensionJobConfiguration(s.configPath, s.uid())
	if e != nil {
		return ""
	}
	return cfg.StartupSHA256
}
