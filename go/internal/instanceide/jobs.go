//go:build linux

package instanceide

import (
	"context"
	"errors"
	"fmt"

	"openwises/platform/internal/ide"
	"openwises/platform/internal/instanceweb"
)

// Root provision and extensions jobs. Both OFF unless set; each is a
// root-owned binary under /usr/local/lib/openwises/jobs whose file name ends
// in -<sha256>, run through the existing sudo policy with a private,
// digest-named configuration in the instance data directory.

// JobOptions are the cmd/instance flags.
type JobOptions struct {
	ProvisionJob                      bool
	ProvisionJobPath, ProvisionJobSHA string
	ProvisionConfigPath               string

	ExtensionsJob                       bool
	ExtensionsJobPath, ExtensionsJobSHA string
	ExtensionsConfigPath                string
}

// WireJobs installs the enabled jobs after a startup check of the pinned
// binaries (a refusal stops the service). Call after Wire and before
// WireOpsWorker.
func WireJobs(a *instanceweb.App, cfg Config, o JobOptions) error {
	svc := service(cfg)
	if o.ExtensionsJob {
		sched, err := ide.NewExtensionsScheduler(svc, cfg.DB, &ide.ExtensionScheduleOptions{Enabled: true,
			JobPath: o.ExtensionsJobPath, JobSHA256: o.ExtensionsJobSHA, ConfigPath: o.ExtensionsConfigPath, Runner: cfg.Runner})
		if err != nil {
			return fmt.Errorf("ide extensions job: %w", err)
		}
		h := NewHost(cfg)
		h.ext = sched
		instanceweb.IdeSetHost(a, h)
	}
	if o.ProvisionJob {
		caller, err := ide.NewProvisionJobCaller(svc, cfg.DB, &ide.ProvisionJobCallerOptions{Enabled: true,
			JobPath: o.ProvisionJobPath, JobSHA256: o.ProvisionJobSHA, ConfigPath: o.ProvisionConfigPath})
		if err != nil {
			return fmt.Errorf("ide provision job: %w", err)
		}
		instanceweb.UsrSetIDEProvision(a, provisionFunc(caller))
	}
	return nil
}

type provisioner interface {
	Provision(ctx context.Context, id int64, actor string) (ide.ProvisionJobResult, error)
}

func provisionFunc(p provisioner) instanceweb.IdeProvisionJob {
	return func(ctx context.Context, uid int64, _ string, actor string) (int64, bool, error) {
		r, err := p.Provision(ctx, uid, actor)
		if err != nil {
			return 0, false, provisionErr(err)
		}
		got := r.Provisioned()
		return int64(got.Port()), got.Existing(), nil
	}
}

// provisionErr: the job's own refusals carry Chinese texts already; the
// deployment-level ErrProvisionJob becomes the dependency text.
func provisionErr(err error) error {
	for _, s := range []error{ide.ErrProvisionBusy, ide.ErrProvisionPort, ide.ErrProvisionDependency, ide.ErrProvisionPartial,
		ide.ErrProvisionUnknown, ide.ErrProvisionStartPending} {
		if errors.Is(err, s) {
			return instanceweb.IdeErr(s.Error())
		}
	}
	if errors.Is(err, ide.ErrProvisionJob) {
		return instanceweb.IdeErr(ide.ErrProvisionDependency.Error())
	}
	return MapError(err)
}
