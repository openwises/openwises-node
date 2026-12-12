//go:build linux

package instanceide

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"openwises/platform/internal/ide"
)

func TestWireJobsAllOff(t *testing.T) {
	a := rc4App(t)
	if err := WireJobs(a, ConfigFor(a), JobOptions{}); err != nil {
		t.Fatal(err)
	}
	// Unwired: extension install still fails like Python's RuntimeError.
	if err := NewHost(ConfigFor(a)).ScheduleExtensionInstall(context.Background(), 1, "alice"); err == nil {
		t.Fatal("unwired scheduler queued")
	}
}

func TestWireJobsRefusesUnpinned(t *testing.T) {
	a := rc4App(t)
	job, sum := writeArtifact(t, "job", "not the job")
	for name, o := range map[string]JobOptions{
		"prov: no path":      {ProvisionJob: true, ProvisionJobSHA: sum, ProvisionConfigPath: "/nonexistent/c.json"},
		"prov: not the job":  {ProvisionJob: true, ProvisionJobPath: job, ProvisionJobSHA: sum, ProvisionConfigPath: "/nonexistent/c.json"},
		"prov: sha mismatch": {ProvisionJob: true, ProvisionJobPath: job, ProvisionJobSHA: strings.Repeat("0", 64), ProvisionConfigPath: "/nonexistent/c.json"},
		"ext: no path":       {ExtensionsJob: true, ExtensionsJobSHA: sum, ExtensionsConfigPath: "/nonexistent/c.json"},
		"ext: not the job":   {ExtensionsJob: true, ExtensionsJobPath: job, ExtensionsJobSHA: sum, ExtensionsConfigPath: "/nonexistent/c.json"},
		"ext: relative cfg":  {ExtensionsJob: true, ExtensionsJobPath: job, ExtensionsJobSHA: sum, ExtensionsConfigPath: "c.json"},
	} {
		if err := WireJobs(a, ConfigFor(a), o); err == nil {
			t.Fatalf("%s: wired", name)
		}
	}
}

type fakeProvisioner struct {
	err   error
	actor string
}

func (f *fakeProvisioner) Provision(_ context.Context, id int64, actor string) (ide.ProvisionJobResult, error) {
	f.actor = actor
	return ide.ProvisionJobResult{}, f.err
}

func TestProvisionFunc(t *testing.T) {
	p := &fakeProvisioner{}
	port, existing, err := provisionFunc(p)(context.Background(), 1, "alice", "admin")
	if err != nil || port != 0 || existing || p.actor != "admin" {
		t.Fatal(port, existing, err)
	}
	for in, want := range map[error]string{
		ide.ErrProvisionJob: ide.ErrProvisionDependency.Error(),
		fmt.Errorf("x: %w", ide.ErrProvisionStartPending): ide.ErrProvisionStartPending.Error(),
		ide.ErrProvisionUnknown:                           ide.ErrProvisionUnknown.Error(),
		ide.ErrProvisionBusy:                              ide.ErrProvisionBusy.Error(),
		ide.ErrInactive:                                   ide.ErrInactive.Error(),
		ide.ErrDisabled:                                   "服务器当前未开放网页 IDE",
	} {
		p.err = in
		_, _, err := provisionFunc(p)(context.Background(), 1, "alice", "admin")
		if err == nil || err.Error() != want {
			t.Errorf("%v -> %v, want %q", in, err, want)
		}
	}
}
