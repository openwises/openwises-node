//go:build linux

package ide

// ConfigureCodexNow runs the service job's Codex bridge for one existing
// workspace (owner 2026-11-14: Codex for seats provisioned before
// Codex-at-provision, without an admin IDE start). Root only, invoked by
// the operator (sudo, SUDO_UID = the instance service account): it reads
// the service job configuration like the service job does and returns the
// audited outcome (configured / not_ready / unavailable / not_configured).

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// ConfigureCodexNow configures Codex for user id/name with the service job
// configuration at path.
func ConfigureCodexNow(ctx context.Context, path string, id int64, name string) (string, error) {
	if os.Geteuid() != 0 {
		return "", errors.New("run as root (sudo)")
	}
	d := codexJobDefaults()
	runAs, e := d.owner()
	if e != nil || runAs.uid == 0 {
		return "", errors.New("SUDO_UID must name the instance service account")
	}
	owner := int(runAs.uid)
	if _, e = SystemUsername(name); e != nil {
		return "", e
	}
	cfg, e := readServiceJobConfiguration(path, owner)
	if e != nil {
		return "", e
	}
	if !cfg.codexWired() {
		return CodexOutcomeNotConfigured, nil
	}
	db, _, e := openProvisionJobDB(ctx, filepath.Dir(path), owner)
	if e != nil {
		return "", e
	}
	defer db.Close()
	b := newCodexStartBridge(db, cfg, path, owner, time.Now, LookupManagedHome)
	if e = b.ConfigureExisting(ctx, id, name); e != nil {
		return "", e
	}
	return b.Outcome(), nil
}
