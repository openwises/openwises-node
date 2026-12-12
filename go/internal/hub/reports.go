package hub

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/nodeconfig"
)

// NetworkReports ports instance_network_reports.NetworkReports: the
// owner-consented diagnostic queue. Instance DPoP identifies the
// sender; a separate recent-owner policy authorizes submission.

const ReportsPath = "/instance/v1/network-report"

// FreshnessWindow is the published-report freshness window (B2: agents
// report every 240s, so the window is 600s).
const FreshnessWindow = 600

const reportsSchema = `
CREATE TABLE IF NOT EXISTS instance_network_consent_pending(
 instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS instance_network_policy(
 instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,device_id TEXT NOT NULL,
 allowed INTEGER NOT NULL,updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS instance_network_queue(
 instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,device_id TEXT NOT NULL,
 sequence INTEGER NOT NULL,seen_at INTEGER NOT NULL,payload TEXT NOT NULL,digest TEXT NOT NULL,
 published_sequence INTEGER NOT NULL DEFAULT 0,next_at INTEGER NOT NULL DEFAULT 0,
 attempts INTEGER NOT NULL DEFAULT 0,lease TEXT,lease_until INTEGER NOT NULL DEFAULT 0,
 published_digest TEXT NOT NULL DEFAULT '',
 queue_state TEXT NOT NULL DEFAULT 'ready',queue_revision INTEGER NOT NULL DEFAULT 1,
 last_failure TEXT NOT NULL DEFAULT '',terminal_at INTEGER NOT NULL DEFAULT 0,
 recovery_count INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS instance_network_queue_audit(
 id TEXT PRIMARY KEY,instance_id TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,
 revision INTEGER NOT NULL,created INTEGER NOT NULL);
`

type NetworkReports struct {
	Service Service
	A       Accounts
	Enabled bool
	// OnRefused / OnAccepted (optional, 2026-11-11 node alert) observe
	// Submit after the instance proved its token: a refusal with its
	// fixed code, or an accepted report. Never called for an
	// unauthenticated request.
	OnRefused  func(instanceID, code string)
	OnAccepted func(instanceID string)
}

// NewNetworkReports requires the identity store and the accounts store
// to be the same database, exactly as Python's constructor.
func NewNetworkReports(service Service, accounts Accounts, enabled bool) (*NetworkReports, error) {
	storeDB, err := service.Store().DB()
	if err != nil {
		return nil, err
	}
	accountsDB := accounts.DB()
	if storeDB != accountsDB {
		// A store factory handle is single-use (see sameDatabase);
		// close it once the identity comparison is done.
		defer storeDB.Close()
	}
	if !sameDatabase(storeDB, accountsDB) {
		return nil, errors.New("Same account store required")
	}
	return &NetworkReports{Service: service, A: accounts, Enabled: enabled}, nil
}

// Initialize creates the queue tables (with the published_digest
// backfill for older schemas).
func (r *NetworkReports) Initialize() error {
	if r.Service == nil {
		return errors.New("Queue service required")
	}
	return r.Service.Store().WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		for _, stmt := range strings.Split(reportsSchema, ";") {
			if strings.TrimSpace(stmt) != "" {
				if _, err := c.Exec(stmt); err != nil {
					return err
				}
			}
		}
		rows, err := c.Query(`PRAGMA table_info(instance_network_queue)`)
		if err != nil {
			return err
		}
		columns := map[string]bool{}
		for _, row := range rows {
			columns[row.Str("name")] = true
		}
		for _, column := range []struct{ name, definition string }{
			{"published_digest", "TEXT NOT NULL DEFAULT ''"}, {"queue_state", "TEXT NOT NULL DEFAULT 'ready'"},
			{"queue_revision", "INTEGER NOT NULL DEFAULT 1"}, {"last_failure", "TEXT NOT NULL DEFAULT ''"},
			{"terminal_at", "INTEGER NOT NULL DEFAULT 0"}, {"recovery_count", "INTEGER NOT NULL DEFAULT 0"},
			{"failing_since", "INTEGER NOT NULL DEFAULT 0"},
		} {
			if !columns[column.name] {
				if _, err := c.Exec("ALTER TABLE instance_network_queue ADD COLUMN " + column.name + " " + column.definition); err != nil {
					return err
				}
			}
		}
		// Same existing schema writer lock covers concurrent customer/worker startup,
		// additive column checks and conversion of exhausted legacy rows.
		// Only a legacy exhausted row (no recorded failure: written by a
		// binary before queue_state) or a permanent failure (queueParkable)
		// is stopped here; a row failing transiently keeps retrying past
		// the limit. A legacy stop is revivable by a fresh report.
		_, err = c.Exec(`UPDATE instance_network_queue SET queue_state='dead',queue_revision=queue_revision+1,
   last_failure='attempt_limit',terminal_at=?,next_at=?,lease=NULL,lease_until=?,published_sequence=0,published_digest=''
   WHERE queue_state='ready' AND attempts>=? AND (last_failure='' OR last_failure IN `+queueParkableSQL+`)`, r.A.Now(), QueueParkedUntil, QueueParkedUntil, QueueAttemptLimit)
		return err
	})
}

func (r *NetworkReports) policyRow(c *identity.Conn, instanceID string) (*identity.Row, error) {
	return c.QueryRow(`SELECT * FROM instance_network_policy WHERE instance_id=?`, instanceID)
}

// Consent ports NetworkReports.consent.
func (r *NetworkReports) Consent(handle, origin, csrf, instanceID string, allowed bool) (map[string]any, error) {
	if !r.Enabled {
		return nil, pairing("not_found", 404)
	}
	owner, err := r.Service.Owner(handle, origin, csrf)
	if err != nil {
		return nil, err
	}
	now := r.A.Now()
	store := r.Service.Store()
	var result map[string]any
	err = store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		snapshot, err := r.Service.Snapshot(c, instanceID, now, allowed)
		if err != nil {
			return err
		}
		if err := snapshot.Binding.RequireOwner(owner); err != nil {
			return err
		}
		row, err := registrationRow(c, store, instanceID)
		if err != nil {
			return err
		}
		if row == nil || row.Str("owner_id") != owner {
			return pairing("binding_mismatch", 403)
		}
		if allowed {
			device, err := store.DeviceRow(c, row.Str("device_id"))
			if err != nil {
				return err
			}
			if device == nil || !device.Null("revoked_at") || device.Null("activated_at") || device.Int("expires_at") <= now {
				return pairing("device_revoked", 403)
			}
		}
		old, err := r.policyRow(c, instanceID)
		if err != nil {
			return err
		}
		if old != nil && (old.Str("owner_id") != owner || old.Int("updated_at") > now) {
			return pairing("access_denied", 403)
		}
		allowedInt := int64(0)
		if allowed {
			allowedInt = 1
		}
		if _, err := c.Exec(`INSERT INTO instance_network_policy VALUES(?,?,?,?,?) ON CONFLICT(instance_id)
                DO UPDATE SET device_id=excluded.device_id,allowed=excluded.allowed,updated_at=excluded.updated_at`,
			instanceID, owner, row.Str("device_id"), allowedInt, now); err != nil {
			return err
		}
		if _, err := c.Exec(`UPDATE instance_network_queue SET published_sequence=0,published_digest='',
            next_at=CASE WHEN queue_state='ready' THEN 0 ELSE next_at END,
            queue_revision=queue_revision+1 WHERE instance_id=?`, instanceID); err != nil {
			return err
		}
		event := "network_consent"
		if !allowed {
			event = "network_withdrawn"
		}
		if err := store.Audit(c, event, row.Str("device_id"), owner); err != nil {
			return err
		}
		result = map[string]any{"instance_id": instanceID, "automatic_network": allowed}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case float64:
		if n == float64(int64(n)) {
			return int64(n), true
		}
	}
	return 0, false
}

// Submit ports NetworkReports.submit.
func (r *NetworkReports) Submit(body map[string]any, accessToken, rawProof, peer string) (map[string]any, error) {
	if !r.Enabled {
		return nil, pairing("not_found", 404)
	}
	instanceID, sequence, canonical, digest, err := parseReportBody(body)
	if err != nil {
		return nil, err
	}
	return r.submitParsed(instanceID, sequence, canonical, digest, accessToken, rawProof, peer)
}

// parseReportBody validates a network report body and returns its parts,
// the canonical JSON of its sorted addresses and their digest. "addresses": null is an empty list:
// agents up to 1.0.14 (d63fe138) marshal a nil slice that way when the
// machine has no global address (Docker Desktop behind NAT), and refusing
// it left those nodes without a connector (a029 2026-11-22, Mac node #7).
func parseReportBody(body map[string]any) (string, int64, string, string, error) {
	invalid := func() (string, int64, string, string, error) { return "", 0, "", "", pairing("invalid_request", 400) }
	if len(body) != 4 {
		return invalid()
	}
	for _, k := range []string{"schema_version", "instance_id", "sequence", "addresses"} {
		if _, ok := body[k]; !ok {
			return invalid()
		}
	}
	schemaVersion, ok := asInt64(body["schema_version"])
	if !ok || schemaVersion != 1 {
		return invalid()
	}
	instanceID, ok := body["instance_id"].(string)
	if !ok || len(instanceID) == 0 || len(instanceID) > 200 {
		return invalid()
	}
	sequence, ok := asInt64(body["sequence"])
	if !ok || sequence < 1 || sequence > (1<<63-1) {
		return invalid()
	}
	addrList, ok := body["addresses"].([]any)
	if body["addresses"] == nil {
		addrList, ok = []any{}, true
	}
	if !ok || len(addrList) > 16 {
		return invalid()
	}
	var addresses []string
	for _, value := range addrList {
		s, ok := value.(string)
		if !ok || len(s) > 64 {
			return invalid()
		}
		class := connectivity.ClassifyAddress(s)
		if !class.GlobalCandidate || class.Canonical != s {
			return invalid()
		}
		for _, seen := range addresses {
			if seen == s {
				return invalid()
			}
		}
		addresses = append(addresses, s)
	}
	sorted := append([]string{}, addresses...)
	sort.Strings(sorted)
	canonical := canonicalJSON(sorted)
	digestSum := sha256.Sum256([]byte(canonical))
	digest := hex.EncodeToString(digestSum[:])
	return instanceID, sequence, canonical, digest, nil
}

// submitParsed is Submit after the body checks.
func (r *NetworkReports) submitParsed(instanceID string, sequence int64, canonical, digest, accessToken, rawProof, peer string) (map[string]any, error) {
	proof, err := r.Service.Proof(rawProof, ReportsPath, &accessToken, peer)
	if err != nil {
		return nil, err
	}
	store := r.Service.Store()
	if err := store.ReserveProof(proof); err != nil {
		return nil, err
	}
	now := r.A.Now()
	var result map[string]any
	var authErr *identity.PairingError
	authed := false
	err = store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		auth, perr, err := store.AuthorizeInTransaction(c, accessToken, proof, "license:heartbeat", false)
		if err != nil {
			return err
		}
		if perr != nil {
			authErr = perr
			return nil
		}
		authed = true
		policy, err := r.reportPolicy(c, store, instanceID, fmt.Sprint(auth.UserID), auth.DeviceID, now)
		if err != nil {
			return err
		}
		registration, err := registrationRow(c, store, instanceID)
		if err != nil {
			return err
		}
		if policy == nil || policy.Int("allowed") == 0 || registration == nil ||
			policy.Str("owner_id") != auth.UserID || policy.Str("device_id") != auth.DeviceID ||
			registration.Str("device_id") != auth.DeviceID || registration.Str("owner_id") != auth.UserID {
			return pairing("network_consent_required", 403)
		}
		snapshot, err := r.Service.Snapshot(c, instanceID, now, false)
		if err != nil {
			return err
		}
		if err := snapshot.Binding.RequireOwner(auth.UserID); err != nil {
			return err
		}
		old, err := c.QueryRow(`SELECT * FROM instance_network_queue WHERE instance_id=?`, instanceID)
		if err != nil {
			return err
		}
		if old != nil && (now < old.Int("seen_at") || old.Str("owner_id") != auth.UserID) {
			return pairing("clock_or_binding_rollback", 409)
		}
		if old != nil && old.Str("device_id") == auth.DeviceID && sequence <= old.Int("sequence") {
			if sequence == old.Int("sequence") && digest == old.Str("digest") {
				result = map[string]any{"accepted": true, "sequence": sequence}
				return nil
			}
			return pairing("report_replay", 409)
		}
		if err := r.storeReportInTx(c, instanceID, policy.Str("owner_id"), auth.DeviceID, sequence, now, canonical, digest); err != nil {
			return err
		}
		result = map[string]any{"accepted": true, "sequence": sequence}
		return nil
	})
	r.observeSubmit(instanceID, authed && authErr == nil, err)
	if err != nil {
		return nil, err
	}
	if authErr != nil {
		return nil, authErr
	}
	return result, nil
}

// observeSubmit feeds OnRefused / OnAccepted for an authenticated
// submission: a PairingError refusal reports its code, success reports
// acceptance; anything else (store errors) reports nothing.
func (r *NetworkReports) observeSubmit(instanceID string, authed bool, err error) {
	if !authed {
		return
	}
	if err == nil {
		if r.OnAccepted != nil {
			r.OnAccepted(instanceID)
		}
		return
	}
	var pe *identity.PairingError
	if r.OnRefused != nil && errors.As(err, &pe) {
		r.OnRefused(instanceID, pe.Code)
	}
}

// Job is one claimed queue row (Python claim_jobs dict).
type Job struct {
	InstanceID         string
	OwnerID            string
	DeviceID           string
	Sequence           int64
	SeenAt             int64
	Payload            string
	Digest             string
	PublishedSequence  int64
	PublishedDigest    string
	NextAt             int64
	Attempts           int64
	Lease              string
	LeaseUntil         int64
	Allowed            bool
	Revision           int64
	FailureCode        string
	CredentialsAllowed bool
	// Deferred: process asked to wait (owner rebind grace); Tick then
	// calls Defer instead of Finish.
	Deferred bool
}

// RebindDeferDelay is how long a job deferred for an owner rebind waits.
const RebindDeferDelay int64 = 30

// RebindGrace reports whether the node has an open owner rebind
// (pending, acked or applied, not expired) or one done within the last
// FreshnessWindow (the agent reports for the new owner right after).
// A store without the rebind table has none.
func (r *NetworkReports) RebindGrace(instanceID string) bool {
	grace := false
	_ = r.Service.Store().WithConn(func(c *identity.Conn) error {
		now := r.A.Now()
		row, err := c.QueryRow(`SELECT count(*) AS n FROM node_owner_rebinds WHERE instance_id=?
 AND ((state IN (?,?,?) AND expires_at>?) OR (state=? AND done_at>=?))`,
			instanceID, nodeconfig.RebindPending, nodeconfig.RebindAcked, nodeconfig.RebindApplied, now, nodeconfig.RebindDone, now-FreshnessWindow)
		if err != nil || row == nil {
			return nil
		}
		grace = row.Int("n") > 0
		return nil
	})
	return grace
}

// Defer releases a still-current lease without counting an attempt or
// publishing: the job runs again after delay seconds.
func (r *NetworkReports) Defer(job *Job, delay int64) error {
	if job == nil {
		return nil
	}
	return r.Service.Store().WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		now := r.A.Now()
		row, err := c.QueryRow(`SELECT * FROM instance_network_queue WHERE instance_id=?`, job.InstanceID)
		if err != nil {
			return err
		}
		if !queueJobMatches(row, job, now) {
			return nil
		}
		_, err = c.Exec(`UPDATE instance_network_queue SET next_at=?,lease=NULL,lease_until=0,queue_revision=queue_revision+1 WHERE instance_id=? AND lease=? AND queue_revision=?`,
			now+delay, job.InstanceID, job.Lease, job.Revision)
		return err
	})
}

func (r *NetworkReports) allowedInTx(c *identity.Conn, instanceID, ownerID, deviceID string) (bool, error) {
	policy, err := r.policyRow(c, instanceID)
	if err != nil {
		return false, err
	}
	registration, err := registrationRow(c, r.Service.Store(), instanceID)
	if err != nil {
		return false, err
	}
	return policy != nil && policy.Int("allowed") != 0 && policy.Str("owner_id") == ownerID &&
		registration != nil && policy.Str("device_id") == deviceID &&
		registration.Str("device_id") == deviceID && registration.Str("owner_id") == ownerID, nil
}

// Visible ports NetworkReports.visible (the registry visibility hook).
func (r *NetworkReports) Visible(instanceID string) bool {
	store := r.Service.Store()
	visible := false
	_ = store.WithConn(func(c *identity.Conn) error {
		policy, err := r.policyRow(c, instanceID)
		if err != nil {
			return err
		}
		if policy == nil {
			visible = true // existing manual publication unchanged
			return nil
		}
		row, err := c.QueryRow(`SELECT * FROM instance_network_queue WHERE instance_id=?`, instanceID)
		if err != nil || row == nil {
			return err
		}
		allowed, err := r.currentQueueAuthority(c, row, r.A.Now())
		if err != nil {
			return err
		}
		age := r.A.Now() - row.Int("seen_at")
		visible = row.Str("queue_state") == "ready" && allowed && row.Int("published_sequence") == row.Int("sequence") && age >= 0 && age <= FreshnessWindow
		return nil
	})
	return visible
}

// ClaimJobs atomically leases a bounded batch. Expired in-flight work counts as
// a failed attempt; otherwise a crashing worker could retry forever.
func (r *NetworkReports) ClaimJobs(limit int) ([]*Job, error) {
	if limit < 1 || limit > 25 {
		return nil, errors.New("Bounded provider batch required")
	}
	store := r.Service.Store()
	var jobs []*Job
	err := store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		now := r.A.Now()
		rows, err := c.Query(`SELECT * FROM instance_network_queue WHERE queue_state='ready' AND next_at<=? AND lease_until<=? ORDER BY next_at,instance_id LIMIT ?`, now, now, limit)
		if err != nil {
			return err
		}
		for _, row := range rows {
			attempts := row.Int("attempts")
			failure := row.Str("last_failure")
			if !row.Null("lease") {
				// An expired lease (worker crash, restart) is transient: it
				// counts an attempt but never stops the task.
				failure = "lease_expired"
				attempts++
			}
			leaseBytes := make([]byte, 16)
			if _, err := rand.Read(leaseBytes); err != nil {
				return err
			}
			job := &Job{InstanceID: row.Str("instance_id"), OwnerID: row.Str("owner_id"), DeviceID: row.Str("device_id"),
				Sequence: row.Int("sequence"), SeenAt: row.Int("seen_at"), Payload: row.Str("payload"), Digest: row.Str("digest"),
				PublishedSequence: row.Int("published_sequence"), PublishedDigest: row.Str("published_digest"),
				NextAt: row.Int("next_at"), Attempts: attempts, Lease: hex.EncodeToString(leaseBytes), LeaseUntil: now + 30,
				Revision: row.Int("queue_revision") + 1}
			allowed, err := r.allowedInTx(c, job.InstanceID, job.OwnerID, job.DeviceID)
			if err != nil {
				return err
			}
			job.Allowed = allowed
			credentials, err := r.queueCredentialsInTx(c, row, now)
			if err != nil {
				return err
			}
			job.CredentialsAllowed = credentials
			n, err := c.Exec(`UPDATE instance_network_queue SET lease=?,lease_until=?,attempts=?,queue_revision=?,last_failure=? WHERE instance_id=? AND queue_revision=? AND queue_state='ready'`,
				job.Lease, job.LeaseUntil, attempts, job.Revision, failure, job.InstanceID, row.Int("queue_revision"))
			if err != nil {
				return err
			}
			if n != 1 {
				return errors.New("Queue lease was not confirmed")
			}
			jobs = append(jobs, job)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return jobs, nil
}

// JobCurrent is a lease/generation fence immediately before provider work.
// Current authority is also checked by the canonical registry and again at
// Finish; an obsolete job may never publish visibility or alter a newer lease.
func (r *NetworkReports) JobCurrent(job *Job) bool {
	if job == nil {
		return false
	}
	valid := false
	_ = r.Service.Store().WithConn(func(c *identity.Conn) error {
		row, err := c.QueryRow(`SELECT * FROM instance_network_queue WHERE instance_id=?`, job.InstanceID)
		if err != nil {
			return err
		}
		valid = queueJobMatches(row, job, r.A.Now())
		return nil
	})
	return valid
}

func queueJobMatches(row *identity.Row, job *Job, now int64) bool {
	return row != nil && job != nil && row.Str("queue_state") == "ready" && row.Str("lease") != "" && row.Str("lease") == job.Lease &&
		row.Int("lease_until") > now && row.Int("queue_revision") == job.Revision && row.Int("sequence") == job.Sequence &&
		row.Str("device_id") == job.DeviceID && row.Str("owner_id") == job.OwnerID && row.Str("digest") == job.Digest
}

// Finish commits only a still-current, unexpired lease. Failed generations
// retain their budget across incoming reports and stop after nine failures.
func (r *NetworkReports) Finish(job *Job, published bool) (bool, error) {
	if job == nil {
		return false, nil
	}
	success := false
	err := r.Service.Store().WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		now := r.A.Now()
		row, err := c.QueryRow(`SELECT * FROM instance_network_queue WHERE instance_id=?`, job.InstanceID)
		if err != nil {
			return err
		}
		if !queueJobMatches(row, job, now) {
			return nil
		}
		allowed, err := r.currentQueueAuthority(c, row, now)
		if err != nil {
			return err
		}
		age := now - row.Int("seen_at")
		success = published && allowed && age >= 0 && age <= FreshnessWindow
		if published && !allowed {
			job.FailureCode = "authority_denied"
		}
		// Only a permanent failure stops the task after QueueAttemptLimit
		// attempts. A transient one (provider timeout, 5xx, 429, a crash:
		// publication_pending, reconcile_failed, lease_expired, ...) keeps
		// retrying with capped backoff, forever; nodealerts raises an admin
		// alert once it has failed for QueueFailingAlertAfter.
		if code := queueFailureCode(job.FailureCode); !success && queueParkable(code) && row.Int("attempts")+1 >= QueueAttemptLimit {
			return r.parkQueueInTx(c, row, "dead", code, "worker", now)
		}
		attempts, delay, publishedSeq, publishedDigest, reason, failingSince := int64(0), int64(30), int64(0), "", "", int64(0)
		if success {
			publishedSeq = row.Int("sequence")
			publishedDigest = row.Str("digest")
		} else {
			attempts = row.Int("attempts") + 1
			delay = QueueBackoff(attempts)
			reason = queueFailureCode(job.FailureCode)
			failingSince = row.Int("failing_since")
			if failingSince <= 0 {
				failingSince = now
			}
		}
		n, err := c.Exec(`UPDATE instance_network_queue SET published_sequence=?,published_digest=?,next_at=?,attempts=?,last_failure=?,failing_since=?,lease=NULL,lease_until=0,queue_revision=queue_revision+1 WHERE instance_id=? AND lease=? AND queue_revision=?`,
			publishedSeq, publishedDigest, now+delay, attempts, reason, failingSince, job.InstanceID, job.Lease, job.Revision)
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("Queue completion was not confirmed")
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return success, nil
}

// storeReportInTx is reached only after authenticated replay/owner validation.
// A new report does not reset a ready task's budget, and an in-flight lease
// stays parked until its expiry so report supersession cannot turn worker
// crashes into uncounted retries. A task stopped for a cause a fresh report
// answers (queueRevivable: the node went quiet, freshness_invalid, or a
// legacy transient stop) is ready again on it, with a new budget, so a node
// that was powered off comes back by itself (2026-11-28). A task stopped by
// a permanent refusal or by an administrator stays stopped.
func (r *NetworkReports) storeReportInTx(c *identity.Conn, instance, owner, device string, sequence, now int64, payload, digest string) error {
	before, err := c.QueryRow(`SELECT queue_state,last_failure FROM instance_network_queue WHERE instance_id=?`, instance)
	if err != nil {
		return err
	}
	revive := `instance_network_queue.queue_state='dead' AND instance_network_queue.last_failure IN ` + queueRevivableSQL
	_, err = c.Exec(`INSERT INTO instance_network_queue(instance_id,owner_id,device_id,sequence,seen_at,payload,digest)
 VALUES(?,?,?,?,?,?,?) ON CONFLICT(instance_id) DO UPDATE SET device_id=excluded.device_id,
 sequence=excluded.sequence,seen_at=excluded.seen_at,payload=excluded.payload,digest=excluded.digest,
 published_sequence=0,queue_revision=instance_network_queue.queue_revision+1,
 queue_state=CASE WHEN `+revive+` THEN 'ready' ELSE instance_network_queue.queue_state END,
 attempts=CASE WHEN `+revive+` THEN 0 ELSE instance_network_queue.attempts END,
 next_at=CASE WHEN `+revive+` THEN 0 ELSE instance_network_queue.next_at END,
 lease=CASE WHEN `+revive+` THEN NULL ELSE instance_network_queue.lease END,
 lease_until=CASE WHEN `+revive+` THEN 0 ELSE instance_network_queue.lease_until END,
 terminal_at=CASE WHEN `+revive+` THEN 0 ELSE instance_network_queue.terminal_at END,
 failing_since=CASE WHEN `+revive+` THEN 0 ELSE instance_network_queue.failing_since END`, instance, owner, device, sequence, now, payload, digest)
	if err != nil || before == nil || before.Str("queue_state") != "dead" || !queueRevivable(before.Str("last_failure")) {
		return err
	}
	row, err := c.QueryRow(`SELECT * FROM instance_network_queue WHERE instance_id=?`, instance)
	if err != nil || row == nil || row.Str("queue_state") != "ready" {
		return err
	}
	return r.queueAuditInTx(c, row, "worker", "revived", row.Int("queue_revision"), now)
}

// reportPolicy is the network policy a report is judged by. A consent
// recorded at bind time (instance_network_consent_pending: -16 automatic
// networking, or the ticked 「接入网络并公开展示」) becomes the policy on
// the node's first authenticated report. Before, only the tunnel step
// applied it, and that step needs a queued report, which needs the policy:
// fresh nodes never got a public origin (2026-11-27, go-centre-39).
func (r *NetworkReports) reportPolicy(c *identity.Conn, store *identity.Store, instanceID, owner, deviceID string, now int64) (*identity.Row, error) {
	policy, err := r.policyRow(c, instanceID)
	if err != nil || policy != nil {
		return policy, err
	}
	applied, err := applyPendingConsent(c, store, instanceID, owner, deviceID, now)
	if err != nil {
		return nil, err
	}
	if !applied && autoNetworkDefault(c, instanceID) && liveRegistration(c, store, instanceID, owner, deviceID) {
		// -16 automatic networking is the default: a bound node with no
		// recorded choice (no policy, no pending consent, the owner did
		// not switch it off, not suspended) is consented the same way, so
		// network_consent_required now means "the owner turned it off".
		if _, err := c.Exec(`INSERT INTO instance_network_consent_pending(instance_id,owner_id,created) VALUES(?,?,?)
 ON CONFLICT(instance_id) DO NOTHING`, instanceID, owner, now); err != nil {
			return nil, err
		}
		if applied, err = applyPendingConsent(c, store, instanceID, owner, deviceID, now); err != nil {
			return nil, err
		}
		if !applied {
			if _, err := c.Exec(`DELETE FROM instance_network_consent_pending WHERE instance_id=? AND created=?`, instanceID, now); err != nil {
				return nil, err
			}
		}
	}
	if !applied {
		return nil, nil
	}
	return r.policyRow(c, instanceID)
}

// liveRegistration: the node is registered to this owner on this device.
func liveRegistration(c *identity.Conn, store *identity.Store, instanceID, owner, deviceID string) bool {
	reg, err := registrationRow(c, store, instanceID)
	return err == nil && reg != nil && reg.Str("owner_id") == owner && reg.Str("device_id") == deviceID
}

// autoNetworkDefault reports whether automatic networking applies to a
// node without a recorded choice: no 自动联网 off switch (node_auto_network
// enabled=0) and no administrator suspension. Unreadable state (e.g. a
// store without those tables) never consents.
func autoNetworkDefault(c *identity.Conn, instanceID string) bool {
	off, err := c.QueryRow(`SELECT enabled FROM node_auto_network WHERE instance_id=?`, instanceID)
	if err != nil || (off != nil && off.Int("enabled") == 0) {
		return false
	}
	sus, err := c.QueryRow(`SELECT instance_id FROM node_suspensions WHERE instance_id=?`, instanceID)
	return err == nil && sus == nil
}
