//go:build linux

package ide

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type extensionScheduleRun func(context.Context, string, ...string) ([]byte, error)

func (f extensionScheduleRun) Run(c context.Context, p string, a ...string) ([]byte, error) {
	return f(c, p, a...)
}
func TestExtensionScheduleLegacyDedupeAndActualQueueShape(t *testing.T) {
	for _, state := range []string{"active", "activating", "inactive", "failed", "unknown", "queue-error"} {
		t.Run(state, func(t *testing.T) {
			e := extensionJobFixture(t)
			job, sha := extensionJobBuild(t, "ide-extensions-job")
			calls := 0
			runner := extensionScheduleRun(func(_ context.Context, program string, args ...string) ([]byte, error) {
				calls++
				if calls == 1 {
					if program != "/usr/bin/systemctl" || !reflect.DeepEqual(args, []string{"--user", "is-active", "openwises-ide-extensions-1"}) {
						t.Fatal("unit identity/dedupe changed")
					}
					if state == "queue-error" {
						return []byte("inactive\n"), nil
					}
					return []byte(state + "\n"), nil
				}
				want := []string{"--user", "--collect", "--unit=openwises-ide-extensions-1", "--working-directory=" + e.dir, "--property=RuntimeMaxSec=900", "--property=CPUQuota=50%", "/usr/bin/sudo", "-n", job, "--server-config", e.path, "--user-id", "1"}
				if program != "/usr/bin/systemd-run" || !reflect.DeepEqual(args, want) {
					t.Fatal("queue did not use fixed privileged Go job argv")
				}
				if state == "queue-error" {
					return nil, errors.New("private bus response not for output")
				}
				return []byte("recorded queue acceptance, not installation"), nil
			})
			s, err := NewExtensionsScheduler(&Service{Repo: SQLRepository{DB: e.db}, Enabled: true}, e.db, &ExtensionScheduleOptions{Enabled: true, JobPath: job, JobSHA256: sha, ConfigPath: e.path, Runner: runner})
			if err != nil {
				t.Fatal(err)
			}
			s.uid = func() int { return e.owner }
			out, err := s.Schedule(context.Background(), 1, "alice")
			if state == "active" || state == "activating" {
				if err != nil || calls != 1 || !out.AlreadyActive || !out.ImplementationUnverified || out.Attempted || out.Queued {
					t.Fatal("running legacy unit duplicated/claimed Go install", err, out)
				}
			} else if state == "queue-error" {
				if err != ErrExtensionSchedule || !out.Attempted || out.Queued || !out.OutcomeUnknown {
					t.Fatal("lost/failed queue response became confirmed", err, out)
				}
			} else if err != nil || calls != 2 || !out.Attempted || !out.Queued || out.AlreadyActive {
				t.Fatal("eligible inactive queue not accepted", err, out)
			}
		})
	}
}
func TestExtensionScheduleDefaultOffAndSourceGuards(t *testing.T) {
	off, err := NewExtensionsScheduler(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := off.Schedule(context.Background(), 1, "alice"); err != ErrDisabled || out.Attempted {
		t.Fatal("defaultOFF consulted deployment")
	}
	for _, kind := range []string{"configDisabled", "rootBusUID", "mainRevoked", "dbMismatch", "badBus", "jobChanged", "configChanged"} {
		t.Run(kind, func(t *testing.T) {
			e := extensionJobFixture(t)
			job, sha := extensionJobBuild(t, "ide-extensions-job")
			calls := 0
			if kind == "configDisabled" {
				e.cfg.Enabled = false
				e.path = extensionJobConfigFile(t, e.dir, e.owner, e.cfg)
			}
			runner := extensionScheduleRun(func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				calls++
				if kind == "configChanged" {
					if err := os.WriteFile(e.path, []byte(`{}`), 0600); err != nil {
						t.Fatal(err)
					}
					return []byte("inactive\n"), nil
				}
				return nil, errors.New("user bus unavailable private detail")
			})
			s, err := NewExtensionsScheduler(&Service{Repo: SQLRepository{DB: e.db}, Enabled: true}, e.db, &ExtensionScheduleOptions{Enabled: true, JobPath: job, JobSHA256: sha, ConfigPath: e.path, Runner: runner})
			if err != nil {
				t.Fatal(err)
			}
			s.uid = func() int { return e.owner }
			switch kind {
			case "rootBusUID":
				s.uid = func() int { return 0 }
			case "mainRevoked":
				if _, err = e.db.Exec(`UPDATE main.users SET status='suspended';CREATE TEMP TABLE users AS SELECT * FROM main.users;UPDATE temp.users SET status='active'`); err != nil {
					t.Fatal(err)
				}
			case "dbMismatch":
				other := extensionJobFixture(t)
				s.configPath = other.path
			case "jobChanged":
				if err = os.Chmod(job, 0777); err != nil {
					t.Fatal(err)
				}
			}
			out, err := s.Schedule(context.Background(), 1, "alice")
			if err == nil || out.Attempted || out.Queued {
				t.Fatal("guard/bus failure queued", err, out)
			}
			if kind != "badBus" && kind != "configChanged" && calls != 0 {
				t.Fatal("preflight guard consulted bus")
			}
			if strings.Contains(err.Error(), "private detail") {
				t.Fatal("bus details escaped")
			}
		})
	}
}
func TestExtensionSchedulePrivateConfigProducer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned synthetic fixture unavailable")
	}
	e := extensionJobFixture(t)
	if err := os.Chown(e.dir, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join(e.dir, "platform.db"), 0, 0); err != nil {
		t.Fatal(err)
	}
	cfg := e.cfg
	cfg.Enabled = false
	path, err := writeExtensionJobConfiguration(e.dir, cfg, 0)
	if err != nil {
		t.Fatal(err)
	}
	again, err := writeExtensionJobConfiguration(e.dir, cfg, 0)
	if err != nil || path != again {
		t.Fatal("immutable metadata writer not idempotent")
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("config not600")
	}
	if _, err = WriteExtensionJobConfiguration(e.dir, cfg); err != ErrExtensionJobPermission {
		t.Fatal("root publication impersonated nonroot server config")
	}
}
