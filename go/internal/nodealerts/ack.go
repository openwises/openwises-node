package nodealerts

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"unicode/utf8"
)

// AckSchema (c92): one row per acknowledged alert episode. An episode is
// (instance, kind, since); a later episode of the same kind has another
// since and shows again.
const AckSchema = `CREATE TABLE IF NOT EXISTS node_alert_acks(instance_id TEXT NOT NULL,kind TEXT NOT NULL,since INTEGER NOT NULL,actor TEXT NOT NULL,at INTEGER NOT NULL,PRIMARY KEY(instance_id,kind,since))`

func init() { Schema = append(Schema, AckSchema) }

// PerformAs runs the administrator write operations: ack
// {instance_id, kind, since} -> {"state": "acked"|"already"}. Every ack
// writes an auth_audit row in the same transaction.
func (m Manager) PerformAs(operation string, payload map[string]any, actor string) (map[string]any, error) {
	if m.DB == nil || m.Now == nil || operation != "ack" || actor == "" || len(actor) > 128 || !utf8.ValidString(actor) || strings.ContainsAny(actor, "\x00\r\n") || len(payload) != 3 {
		return nil, errRequest
	}
	var a Alert
	if !str(payload, "instance_id", &a.InstanceID) || !str(payload, "kind", &a.Kind) || !num(payload, "since", &a.Since) ||
		a.InstanceID == "" || len(a.InstanceID) > 128 || a.Kind == "" || len(a.Kind) > 40 || a.Since < 0 {
		return nil, errRequest
	}
	tx, err := m.DB().BeginTx(context.Background(), nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO node_alert_acks VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING`, a.InstanceID, a.Kind, a.Since, actor, m.Now())
	if err != nil {
		return nil, err
	}
	state := "already"
	if n, _ := res.RowsAffected(); n == 1 {
		state = "acked"
		if _, err := tx.Exec(`INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "admin-plane:"+actor,
			"nodealert.ack:"+a.InstanceID+":"+a.Kind+":"+strconv.FormatInt(a.Since, 10), m.Now()); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return map[string]any{"state": state}, nil
}

// withoutAcked drops acknowledged episodes (admin list and count only).
func withoutAcked(db *sql.DB, alerts []Alert) []Alert {
	rows, err := db.Query(`SELECT instance_id,kind,since FROM node_alert_acks`)
	if err != nil {
		return alerts
	}
	defer rows.Close()
	acked := map[string]bool{}
	for rows.Next() {
		var iid, kind string
		var since int64
		if rows.Scan(&iid, &kind, &since) == nil {
			acked[iid+"\x00"+kind+"\x00"+strconv.FormatInt(since, 10)] = true
		}
	}
	if len(acked) == 0 {
		return alerts
	}
	kept := make([]Alert, 0, len(alerts))
	for _, a := range alerts {
		if !acked[a.InstanceID+"\x00"+a.Kind+"\x00"+strconv.FormatInt(a.Since, 10)] {
			kept = append(kept, a)
		}
	}
	return kept
}
