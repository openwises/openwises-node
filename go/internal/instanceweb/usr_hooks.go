package instanceweb

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Port of platform/app/hooks.py (enqueue, deliver, alerts) plus the small
// query helpers the usr_* files share.

// usrQ is satisfied by *sql.DB and *sql.Conn.
type usrQ interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func usrRows(ctx context.Context, c usrQ, q string, args ...any) ([]map[string]any, error) {
	rows, err := c.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return scanRows(rows)
}

func usrRow(ctx context.Context, c usrQ, q string, args ...any) (map[string]any, error) {
	rows, err := usrRows(ctx, c, q, args...)
	if err != nil || len(rows) == 0 {
		return map[string]any(nil), err
	}
	return rows[0], nil
}

func usrExec(ctx context.Context, c usrQ, q string, args ...any) (int64, error) {
	res, err := c.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// usrTx runs fn in one transaction (Python's `with db() as c:` block:
// commit on success, roll back on any error).
func (a *App) usrTx(ctx context.Context, fn func(c *sql.Conn) error) error {
	return a.Store.withTx(ctx, fn)
}

func usrInt(v any) int64 { n, _ := toInt64(v); return n }

// ---------- hooks.py ----------

var usrHookEvents = map[string]bool{"user.activated": true, "user.pubkey_changed": true, "user.suspended": true,
	"user.restored": true, "user.deleted": true}

var usrHookBackoff = []int64{60, 300, 900, 3600}

func usrISO(ts any) any {
	if !truthy(ts) {
		return nil
	}
	f, _ := toFloatIf(ts)
	return time.Unix(int64(f), 0).UTC().Format("2006-01-02T15:04:05Z")
}

// usrPyDumps is json.dumps(v, ensure_ascii=False) with default separators.
func usrPyDumps(v any) string {
	var b bytes.Buffer
	if err := (pyEncoder{sep: ", ", kv: ": "}).encode(&b, v); err != nil {
		panic(err)
	}
	return b.String()
}

// usrHookPayload mirrors hooks.payload.
func (a *App) usrHookPayload(event string, user map[string]any, planName, reason string) *OMap {
	m := NewOMap()
	m.Set("event", event)
	m.Set("username", user["username"])
	m.Set("system_user", a.Settings.SSHUserPrefix+pyStr(user["username"]))
	m.Set("email", user["email"])
	m.Set("plan", planName)
	pub := any("")
	if event == "user.activated" || event == "user.pubkey_changed" || event == "user.restored" {
		pub = user["ssh_pubkey"]
	}
	m.Set("ssh_pubkey", pub)
	m.Set("expires_at", usrISO(user["expires_at"]))
	m.Set("reason", reason)
	m.Set("occurred_at", usrISO(a.nowUnix()))
	return m
}

// usrHookWanted mirrors hooks.wanted.
func (a *App) usrHookWanted(ctx context.Context, c usrQ, user map[string]any) (bool, error) {
	if len(a.usrHookCmd()) == 0 || !truthy(user["plan_id"]) {
		return false, nil
	}
	row, err := usrRow(ctx, c, "SELECT ssh_access FROM plans WHERE id=?", user["plan_id"])
	if err != nil {
		return false, err
	}
	return row != nil && truthy(row["ssh_access"]), nil
}

// usrHookEnqueue mirrors hooks.enqueue: the job id, or 0 for None.
func (a *App) usrHookEnqueue(ctx context.Context, c usrQ, event string, user map[string]any, reason string) (int64, error) {
	if !usrHookEvents[event] {
		return 0, fmt.Errorf("hooks: unknown event %q", event)
	}
	ok, err := a.usrHookWanted(ctx, c, user)
	if err != nil || !ok {
		return 0, err
	}
	plan, err := usrRow(ctx, c, "SELECT name FROM plans WHERE id=?", user["plan_id"])
	if err != nil {
		return 0, err
	}
	name := ""
	if plan != nil {
		name = pyStr(plan["name"])
	}
	body := usrPyDumps(a.usrHookPayload(event, user, name, reason))
	t := a.nowUnix()
	res, err := c.ExecContext(ctx, "INSERT INTO hook_jobs (event, user_id, payload, next_at, created_at, updated_at) "+
		"VALUES (?,?,?,?,?,?)", event, user["id"], body, t, t, t)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// usrHookDeliver mirrors hooks.deliver.
func (a *App) usrHookDeliver(ctx context.Context, jobID int64) error {
	db := a.Store.DB
	job, err := usrRow(ctx, db, "SELECT * FROM hook_jobs WHERE id=?", jobID)
	if err != nil || job == nil || pyStr(job["status"]) != "pending" {
		return err
	}
	older, err := usrRow(ctx, db, "SELECT 1 FROM hook_jobs WHERE user_id IS ? AND status IN ('pending','failed') AND id<?",
		job["user_id"], jobID)
	if err != nil || older != nil {
		return err
	}
	ok, msg := a.usrHook()(ctx, pyStr(job["payload"]))
	t := a.nowUnix()
	attempts := usrInt(job["attempts"]) + 1
	event := pyStr(job["event"])
	return a.usrTx(ctx, func(c *sql.Conn) error {
		switch {
		case ok:
			if _, err := c.ExecContext(ctx, "UPDATE hook_jobs SET status='done', attempts=?, last_error='', updated_at=? WHERE id=?",
				attempts, t, jobID); err != nil {
				return err
			}
			return a.audit(ctx, c, "system", "hook.ok", event, fmt.Sprintf("job %d", jobID))
		case attempts >= a.usrHookRetries():
			if _, err := c.ExecContext(ctx, "UPDATE hook_jobs SET status='failed', attempts=?, last_error=?, updated_at=? WHERE id=?",
				attempts, msg, t, jobID); err != nil {
				return err
			}
			return a.audit(ctx, c, "system", "hook.failed", event, fmt.Sprintf("job %d: %s", jobID, msg))
		default:
			i := attempts - 1
			if i > int64(len(usrHookBackoff)-1) {
				i = int64(len(usrHookBackoff) - 1)
			}
			if _, err := c.ExecContext(ctx, "UPDATE hook_jobs SET attempts=?, last_error=?, next_at=?, updated_at=? WHERE id=?",
				attempts, msg, t+usrHookBackoff[i], t, jobID); err != nil {
				return err
			}
			return a.audit(ctx, c, "system", "hook.retry", event, fmt.Sprintf("job %d attempt %d: %s", jobID, attempts, msg))
		}
	})
}

// usrHookAlerts mirrors hooks.alerts.
func usrHookAlerts(ctx context.Context, c usrQ) ([]map[string]any, error) {
	return usrRows(ctx, c, "SELECT * FROM hook_jobs WHERE status='failed' ORDER BY id DESC")
}
