package hub

import (
	"encoding/json"
	"strings"

	"openwises/platform/internal/identity"
)

// Node cloud IDE hostnames (owner 2026-11-11). The node agent reports
// its IDE route labels with the node-config exchange (nodeconfig:
// node_ide_hosts); the broker converges the node's Cloudflare names to
// them through the provider (cfprovider.SyncIDEHosts: one proxied
// CNAME <label>.<zone> per IDE user to the node's own tunnel, ingress
// to the node relay). Only a node whose connector delivery is usable
// and whose owner consent/binding still holds is synced; suspending
// the tunnel removes the names (cfprovider.Disable) and marks the set
// for a fresh sync once the tunnel is ready again.

// IDEHostProvider is the optional provider surface
// (*cfprovider.Provider satisfies it).
type IDEHostProvider interface {
	SyncIDEHosts(allocation string, labels []string) error
}

// IDESyncer is the scheduler's IDE step (*TunnelBroker satisfies it).
type IDESyncer interface {
	SyncIDE(limit int) (int, error)
}

const (
	// ideNotReadyWait: a node whose tunnel is not usable is looked at
	// again after five minutes.
	ideNotReadyWait = 300
	// ideMaxBackoff caps the failure back-off (60 s doubling).
	ideMaxBackoff = 3600
)

func ideMissingTable(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "no such table") || strings.Contains(m, "does not exist")
}

// SyncIDE converges up to limit nodes whose reported IDE labels differ
// from the last converged set. It returns how many converged.
func (b *TunnelBroker) SyncIDE(limit int) (int, error) {
	if !b.Enabled || limit < 1 {
		return 0, nil
	}
	prov, ok := b.Provider.(IDEHostProvider)
	if !ok {
		return 0, nil
	}
	db := b.A.DB()
	now := b.A.Now()
	rows, err := db.Query(`SELECT instance_id,hosts,digest,attempts FROM node_ide_hosts
        WHERE digest<>applied_digest AND next_at<=? ORDER BY next_at,instance_id LIMIT ?`, now, limit)
	if err != nil {
		if ideMissingTable(err) {
			return 0, nil
		}
		return 0, err
	}
	type job struct {
		id, hosts, digest string
		attempts          int64
	}
	var jobs []job
	for rows.Next() {
		var j job
		if err := rows.Scan(&j.id, &j.hosts, &j.digest, &j.attempts); err != nil {
			rows.Close()
			return 0, err
		}
		jobs = append(jobs, j)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	done := 0
	for _, j := range jobs {
		if !b.ideReady(j.id) {
			if _, err := db.Exec(`UPDATE node_ide_hosts SET next_at=? WHERE instance_id=? AND digest=?`,
				now+ideNotReadyWait, j.id, j.digest); err != nil {
				return done, err
			}
			continue
		}
		var labels []string
		err := json.Unmarshal([]byte(j.hosts), &labels)
		if err == nil {
			err = prov.SyncIDEHosts(b.Allocation(j.id), labels)
		}
		if err != nil {
			attempts := j.attempts + 1
			wait := int64(ideMaxBackoff)
			if attempts <= 6 {
				wait = 60 << (attempts - 1)
			}
			if _, err := db.Exec(`UPDATE node_ide_hosts SET attempts=?,next_at=? WHERE instance_id=? AND digest=?`,
				attempts, now+wait, j.id, j.digest); err != nil {
				return done, err
			}
			continue
		}
		if _, err := db.Exec(`UPDATE node_ide_hosts SET applied_digest=digest,attempts=0,next_at=0 WHERE instance_id=? AND digest=?`,
			j.id, j.digest); err != nil {
			return done, err
		}
		done++
	}
	return done, nil
}

// ideReady: the node's connector delivery is usable and its owner
// consent, binding and device still hold (the tunnel broker context).
func (b *TunnelBroker) ideReady(instanceID string) bool {
	var usable int64
	var owner string
	if err := b.A.DB().QueryRow(`SELECT usable,owner_id FROM instance_connector_delivery WHERE instance_id=?`,
		instanceID).Scan(&usable, &owner); err != nil || usable == 0 {
		return false
	}
	ok := false
	_ = b.Service.Store().WithConn(func(c *identity.Conn) error {
		_, _, err := b.context(c, instanceID, &owner)
		ok = err == nil
		return nil
	})
	return ok
}

// resetIDE marks a suspended node's IDE set for a fresh sync (its
// names were removed with the tunnel).
func (b *TunnelBroker) resetIDE(instanceID string) {
	_, _ = b.A.DB().Exec(`UPDATE node_ide_hosts SET applied_digest='',attempts=0,next_at=0 WHERE instance_id=?`, instanceID)
}
