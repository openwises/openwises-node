package hub

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/identity"
)

const QueueAttemptLimit int64 = 9

// Both existing claim predicates are parked, so a previous worker binary cannot
// revive a terminal row even if its report/consent code clears next_at.
const QueueParkedUntil int64 = 253402300799

// QueueBackoffMax caps the retry delay of a failing task (1 h).
const QueueBackoffMax int64 = 3600

// QueueBackoff is the retry delay after the attempt-th failure: 2^n
// seconds, capped at QueueBackoffMax.
func QueueBackoff(attempt int64) int64 {
	if attempt < 1 {
		return 1
	}
	if attempt >= 12 {
		return QueueBackoffMax
	}
	return min(int64(1)<<attempt, QueueBackoffMax)
}

// queueParkable: the permanent failures that may stop a task after
// QueueAttemptLimit attempts (consent withdrawn, authorization refused,
// an invalid report, a stopped node). freshness_invalid parks too (the
// node is not reporting; retrying cannot help) but is queueRevivable.
// Everything else is transient and never stops a task.
func queueParkable(code string) bool {
	switch code {
	case "consent_not_allowed", "authority_denied", "payload_invalid", "network_invalid", "operator_stopped", "freshness_invalid":
		return true
	}
	return false
}

// queueParkableSQL is queueParkable as an SQL list.
const queueParkableSQL = `('consent_not_allowed','authority_denied','payload_invalid','network_invalid','operator_stopped','freshness_invalid')`

// queueRevivable: a stopped task a fresh authenticated report restarts.
func queueRevivable(code string) bool {
	switch code {
	case "freshness_invalid", "attempt_limit", "lease_expired", "publication_pending", "reconcile_failed", "process_panic", "enroll_failed", "authority_denied_retry":
		return true
	}
	return false
}

// queueRevivableSQL is queueRevivable as an SQL list.
const queueRevivableSQL = `('freshness_invalid','attempt_limit','lease_expired','publication_pending','reconcile_failed','process_panic','enroll_failed','authority_denied_retry')`

func queueFailureCode(code string) string {
	switch code {
	case "attempt_limit", "lease_expired", "publication_pending", "consent_not_allowed", "freshness_invalid", "payload_invalid", "enroll_failed", "reconcile_failed", "process_panic", "network_invalid", "authority_denied", "authority_denied_retry", "operator_stopped":
		return code
	default:
		return "publication_pending"
	}
}

// currentQueueAuthority checks the same registered instance, consent, active
// license and live identity device. It never mints or changes authorization.
func (r *NetworkReports) currentQueueAuthority(c *identity.Conn, row *identity.Row, now int64) (bool, error) {
	if row == nil || !r.Enabled {
		return false, nil
	}
	if err := r.Service.Gate(); err != nil {
		return false, nil
	}
	allowed, err := r.allowedInTx(c, row.Str("instance_id"), row.Str("owner_id"), row.Str("device_id"))
	if err != nil || !allowed {
		return false, err
	}
	snapshot, err := r.Service.Snapshot(c, row.Str("instance_id"), now, true)
	if err != nil {
		var denied *identity.PairingError
		if errors.As(err, &denied) {
			return false, nil
		}
		return false, err
	}
	if snapshot == nil || snapshot.Status != "active" || snapshot.EntitlementEnd <= now {
		return false, nil
	}
	registration, err := registrationRow(c, r.Service.Store(), row.Str("instance_id"))
	if err != nil {
		return false, err
	}
	b := snapshot.Binding
	if registration == nil || b.InstanceID != row.Str("instance_id") || b.OwnerID != row.Str("owner_id") ||
		registration.Str("owner_id") != b.OwnerID || registration.Str("order_id") != b.OrderID || registration.Str("license_id") != b.LicenseID ||
		registration.Str("device_id") != row.Str("device_id") || snapshot.Revision < registration.Int("binding_revision") {
		return false, nil
	}
	store := r.Service.Store()
	device, err := store.DeviceRow(c, row.Str("device_id"))
	if err != nil {
		return false, err
	}
	if device == nil || device.Str("user_id") != row.Str("owner_id") || !device.Null("revoked_at") || device.Null("activated_at") || device.Int("expires_at") <= now {
		return false, nil
	}
	account, err := store.LoadAccount(c, row.Str("owner_id"))
	if err != nil {
		return false, err
	}
	return account != nil && account.AvailableIdentity() && !account.Expired(now) && account.Subject == device.Str("subject") && subtle.ConstantTimeCompare([]byte(account.PasswordStamp), []byte(device.Str("stamp"))) == 1, nil
}

func (r *NetworkReports) queueAuditInTx(c *identity.Conn, row *identity.Row, actor, action string, revision, now int64) error {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return err
	}
	_, err := c.Exec(`INSERT INTO instance_network_queue_audit(id,instance_id,actor,action,revision,created) VALUES(?,?,?,?,?,?)`, hex.EncodeToString(value), row.Str("instance_id"), actor, action, revision, now)
	if err != nil {
		return err
	}
	if actor == "worker" {
		return r.Service.Store().Audit(c, "network_task_"+action, row.Str("device_id"), row.Str("owner_id"))
	}
	return r.Service.Store().ManagementAudit(c, "network_task_"+action, row.Str("device_id"), actor)
}
func (r *NetworkReports) parkQueueInTx(c *identity.Conn, row *identity.Row, state, reason, actor string, now int64) error {
	attempts := row.Int("attempts")
	if state == "dead" {
		attempts = QueueAttemptLimit
	}
	revision := row.Int("queue_revision") + 1
	n, err := c.Exec(`UPDATE instance_network_queue SET queue_state=?,queue_revision=?,last_failure=?,terminal_at=?,attempts=?,next_at=?,lease=NULL,lease_until=?,published_sequence=0,published_digest='' WHERE instance_id=? AND queue_revision=?`,
		state, revision, queueFailureCode(reason), now, attempts, QueueParkedUntil, QueueParkedUntil, row.Str("instance_id"), row.Int("queue_revision"))
	if err != nil {
		return err
	}
	if n != 1 {
		return &adminpages.NodeQueueConflict{}
	}
	return r.queueAuditInTx(c, row, actor, state, revision, now)
}

// QueueManagement is installed only with the very customer account port used
// by the UID-authenticated configuration channel. The admin process holds no
// database handle and cannot turn a request hint into node authority.
type QueueManagement struct {
	Reports  *NetworkReports
	accounts adminpages.AccountsPort
}

func NewQueueManagement(reports *NetworkReports, accounts adminpages.AccountsPort) (*QueueManagement, error) {
	if reports == nil || reports.A == nil || reports.Service == nil || accounts == nil || accounts.PlaneName() != "customer" || reports.A.DB() != accounts.DB() {
		return nil, errors.New("Same customer accounts required")
	}
	return &QueueManagement{reports, accounts}, nil
}
func (q *QueueManagement) ServesAccounts(accounts adminpages.AccountsPort) bool {
	return q != nil && q.Reports != nil && q.Reports.A != nil && q.accounts != nil && accounts != nil && q.accounts == accounts && q.Reports.A.DB() == accounts.DB()
}
func queueActor(actor string) bool {
	if actor == "" || !utf8.ValidString(actor) || utf8.RuneCountInString(actor) > 128 {
		return false
	}
	for _, r := range actor {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func (q *QueueManagement) Perform(ctx context.Context, operation string, payload map[string]any, actor string) (map[string]any, error) {
	if q == nil || q.Reports == nil || !q.ServesAccounts(q.accounts) {
		return nil, adminpages.RuntimeErr("Node tasks unavailable")
	}
	if !queueActor(actor) {
		return nil, errors.New("Invalid actor")
	}
	if operation == "list" {
		return q.list(ctx, payload)
	}
	if operation != "action" {
		return nil, errors.New("Unsupported node task operation")
	}
	instance, revision, action, err := adminpages.NodeTaskActionArgs(payload)
	if err != nil {
		return nil, err
	}
	err = q.Reports.Service.Store().WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		now := q.Reports.A.Now()
		row, err := c.QueryRow(`SELECT * FROM instance_network_queue WHERE instance_id=?`, instance)
		if err != nil {
			return err
		}
		if row == nil || row.Int("queue_revision") != revision {
			return &adminpages.NodeQueueConflict{}
		}
		if action == "stop" {
			if row.Str("queue_state") != "ready" {
				return &adminpages.NodeQueueConflict{}
			}
			return q.Reports.parkQueueInTx(c, row, "stopped", "operator_stopped", "admin-plane:"+actor, now)
		}
		if row.Str("queue_state") != "dead" && row.Str("queue_state") != "stopped" {
			return &adminpages.NodeQueueConflict{}
		}
		allowed, err := q.Reports.currentQueueAuthority(c, row, now)
		if err != nil {
			return err
		}
		age := now - row.Int("seen_at")
		if !allowed || age < 0 || age > FreshnessWindow {
			return &adminpages.NodeQueueAuthorityRequired{}
		}
		n, err := c.Exec(`UPDATE instance_network_queue SET queue_state='ready',queue_revision=queue_revision+1,attempts=0,next_at=0,lease=NULL,lease_until=0,last_failure='',terminal_at=0,recovery_count=recovery_count+1,published_sequence=0,published_digest='' WHERE instance_id=? AND queue_revision=?`, instance, revision)
		if err != nil {
			return err
		}
		if n != 1 {
			return &adminpages.NodeQueueConflict{}
		}
		return q.Reports.queueAuditInTx(c, row, "admin-plane:"+actor, "retry", revision+1, now)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"changed": true}, nil
}
func (q *QueueManagement) list(ctx context.Context, payload map[string]any) (map[string]any, error) {
	state, search, offset, limit, err := adminpages.NodeTaskListArgs(payload)
	if err != nil {
		return nil, err
	}
	where, args := " WHERE 1=1", []any{}
	if state != "all" {
		where += " AND queue_state=?"
		args = append(args, state)
	}
	if search != "" {
		like := "%" + strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(strings.ToLower(search)) + "%"
		where += " AND (LOWER(instance_id) LIKE ? ESCAPE '!' OR LOWER(owner_id) LIKE ? ESCAPE '!')"
		args = append(args, like, like)
	}
	var response map[string]any
	err = q.Reports.Service.Store().WithConn(func(c *identity.Conn) error {
		// The shared schema writer lock gives COUNT and page a coherent view even
		// when PG uses READ COMMITTED and a worker completes between statements.
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		count, err := c.QueryRow(`SELECT count(*) AS total FROM instance_network_queue`+where, args...)
		if err != nil {
			return err
		}
		pageArgs := append(append([]any{}, args...), limit, offset)
		rows, err := c.Query(`SELECT instance_id,owner_id,queue_state AS state,queue_revision AS revision,sequence,seen_at,attempts,next_at,lease_until,last_failure,terminal_at,recovery_count FROM instance_network_queue`+where+` ORDER BY terminal_at DESC,instance_id LIMIT ? OFFSET ?`, pageArgs...)
		if err != nil {
			return err
		}
		result := adminpages.NodeTaskPage{State: state, Search: search, Offset: offset, Limit: limit, Total: count.Int("total"), Rows: []map[string]any{}}
		fields := []string{"instance_id", "owner_id", "state", "revision", "sequence", "seen_at", "attempts", "next_at", "lease_until", "last_failure", "terminal_at", "recovery_count"}
		for _, row := range rows {
			value := map[string]any{}
			for _, field := range fields {
				value[field] = row.Any(field)
			}
			result.Rows = append(result.Rows, value)
		}
		response = adminpages.NodeTaskResult(result)
		_, err = adminpages.ParseNodeTaskResult(response, payload)
		return err
	})
	if err != nil {
		return nil, err
	}
	return response, nil
}

// queueCredentialsInTx checks account/password identity separately from the
// registry's trusted device/authority verdict. Keeping these separate preserves
// its reviewed per-reason tunnel cleanup behavior.
func (r *NetworkReports) queueCredentialsInTx(c *identity.Conn, row *identity.Row, now int64) (bool, error) {
	if row == nil {
		return false, nil
	}
	store := r.Service.Store()
	device, err := store.DeviceRow(c, row.Str("device_id"))
	if err != nil || device == nil {
		return false, err
	}
	account, err := store.LoadAccount(c, row.Str("owner_id"))
	if err != nil {
		return false, err
	}
	return account != nil && account.AvailableIdentity() && !account.Expired(now) && account.Subject == device.Str("subject") && device.Str("user_id") == row.Str("owner_id") && subtle.ConstantTimeCompare([]byte(account.PasswordStamp), []byte(device.Str("stamp"))) == 1, nil
}
func (r *NetworkReports) JobCredentialsCurrent(job *Job) bool {
	valid := false
	_ = r.Service.Store().WithConn(func(c *identity.Conn) error {
		row, err := c.QueryRow(`SELECT * FROM instance_network_queue WHERE instance_id=?`, job.InstanceID)
		if err != nil {
			return err
		}
		now := r.A.Now()
		if !queueJobMatches(row, job, now) {
			return nil
		}
		valid, err = r.queueCredentialsInTx(c, row, now)
		return err
	})
	return valid
}
