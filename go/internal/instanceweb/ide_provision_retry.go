package instanceweb

import (
	"context"
	"sync"
	"time"
)

// IDE provisioning retries (owner 2026-11-20): the automatic provision at
// seat creation can fail once (seen on fresh nodes); a buyer must never
// depend on a manual rerun. Each orders pass looks for active users with SSH
// and no IDE whose last IDE event is ide.provision_failed and retries in the
// background with backoff 1, 2, 4, 8, 16 minutes (at most 6 attempts in all).
const ideRetryMax = 6

var ideRetryMu sync.Mutex

func ideRetryBackoff(failures int) int64 {
	if failures < 1 {
		return 0
	}
	d := int64(60) << (failures - 1)
	if d > 16*60 {
		d = 16 * 60
	}
	return d
}

type ideRetryCandidate struct {
	uid      int64
	username string
	failures int
	last     int64
}

func (a *App) ideRetryCandidates(ctx context.Context) ([]ideRetryCandidate, error) {
	rows, err := a.Store.DB.QueryContext(ctx, `SELECT u.id,u.username,
 (SELECT count(*) FROM audit_log l WHERE l.action='ide.provision_failed' AND l.target=u.username),
 (SELECT max(created_at) FROM audit_log l WHERE l.action='ide.provision_failed' AND l.target=u.username)
 FROM users u
 WHERE u.status='active' AND (u.expires_at IS NULL OR u.expires_at>?)
   AND NOT EXISTS (SELECT 1 FROM ide_access i WHERE i.user_id=u.id)
   AND EXISTS (SELECT 1 FROM audit_log l WHERE l.action='ide.provision_failed' AND l.target=u.username)
   AND NOT EXISTS (SELECT 1 FROM audit_log l WHERE l.action='ide.provisioned' AND l.target=u.username
     AND l.id>(SELECT max(f.id) FROM audit_log f WHERE f.action='ide.provision_failed' AND f.target=u.username))`, a.nowUnix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ideRetryCandidate
	for rows.Next() {
		var c ideRetryCandidate
		if err := rows.Scan(&c.uid, &c.username, &c.failures, &c.last); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RetryIDEProvisions starts at most one background retry per pass.
func (a *App) RetryIDEProvisions(ctx context.Context) {
	if !a.Settings.IDEEnabled || !ideRetryMu.TryLock() {
		return
	}
	cands, err := a.ideRetryCandidates(ctx)
	if err != nil {
		ideRetryMu.Unlock()
		a.logf("instance: ide retry: %v", err)
		return
	}
	now := a.nowUnix()
	for _, c := range cands {
		if c.failures >= ideRetryMax || now-c.last < ideRetryBackoff(c.failures) {
			continue
		}
		go func(c ideRetryCandidate) {
			defer ideRetryMu.Unlock()
			rctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
			defer cancel()
			info, err := a.usrHost().ProvisionIDE(rctx, c.uid, c.username, "")
			if err != nil {
				_ = a.audit(rctx, nil, "system", "ide.provision_failed", c.username, "retry: "+err.Error())
				return
			}
			_ = a.audit(rctx, nil, "system", "ide.provisioned", c.username, pyStr(info["url"]))
			// Report the new IDE host now, not on the next pass.
			if err := a.WriteIDEHosts(rctx); err != nil {
				a.logf("instance: ide hosts: %v", err)
			}
		}(c)
		return
	}
	ideRetryMu.Unlock()
}
