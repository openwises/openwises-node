// Package nodealerts (issue #31, pragmatic scope): heartbeat-stale and
// auth-failure alerts for bound instances, read from what the center
// already records.
//
// Rules (all times are center clock seconds):
//
//   - STALE: the instance has an active license binding
//     (license_authority_bindings.status='active', entitlement_end in
//     the future), a heartbeat on record (instance_registrations
//     .last_issued_at, server issue time) from a non-revoked device,
//     and that heartbeat is more than StaleAfter (15 min, the same
//     directory.NodeOnlineWindow rule as 我的节点 and the directory)
//     old. A binding that never sent a heartbeat is "never online",
//     not stale. Since = last heartbeat + StaleAfter.
//   - AUTH: the instance keeps presenting refused credentials:
//     at least AuthFailThreshold attributable refusals recorded in
//     instance_auth_failures, the newest within AuthWindow and after
//     the last successful heartbeat; or a rotation op left ISSUED for
//     more than RotationStuckAfter with no heartbeat since it was
//     reserved (private rotation schema, read only when present).
//
// The refusal counter is written only at refusal points where the
// requester proved the instance's registered key or token (see
// licensing.InstanceService.AuthFailure), so an unauthenticated
// instance id cannot raise an alert for someone else's node. One row
// per instance; the count is capped and resets after a successful
// heartbeat or AuthWindow of silence.
//   - REPORTS: heartbeats are accepted (the node is not stale) but the
//     center has refused its network reports for more than
//     ReportRefusedAfter (30 min): an authenticated report was refused
//     with a fixed code (network_consent_required, ...) recorded in
//     instance_network_refusals, the newest refusal within StaleAfter.
//     Detail = the refusal code. The row is removed by the next
//     accepted report. (2026-11-11 Hanoi: consent bound to a revoked
//     device after a recovery; nobody saw it until the tunnel broke.)
//
// Owner email (MailPass): one mail per outage once a node has been
// stale for MailAfter (1 h), recorded in node_alert_mail before it is
// sent, so a crash or a second worker never sends twice. The record
// is removed when a newer heartbeat arrives, which re-arms the next
// outage. At most MailPerPass mails per pass, at most MailMaxAttempts
// attempts per outage, and outages older than MailMaxAge are never
// mailed (no backlog burst on first deployment). Without a configured
// mailer the pass sends nothing and records nothing.
//
// -15r (owner Kris): a node bound less than NewNodeQuiet (2 h) ago that
// is refused only for network_consent_required raises no REPORTS alert
// (reports.go BoundAt); that mail, once due, is one plain line with one
// link to the owner's automatic-networking page. Every mail names the
// node by city and number, never by instance id or hostname (names.go),
// and each node gets at most one mail per alert kind per UTC day, with
// the day's occurrence count (daily.go).
//   - NETWORK_DEAD (deadjobs_admin.go): the node's network delivery job is
//     dead for a reason other than consent_not_allowed; admins are
//     mailed once per dead episode, owners not at all.
package nodealerts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"openwises/platform/internal/directory"
	"openwises/platform/internal/nodeplace"
)

const (
	StaleAfter         int64 = directory.NodeOnlineWindow
	AuthFailThreshold  int64 = 3
	AuthWindow         int64 = 24 * 3600
	RotationStuckAfter int64 = 3600
	MailAfter          int64 = 3600
	MailMaxAge         int64 = 7 * 24 * 3600
	MailMaxAttempts    int64 = 3
	MailPerPass              = 20
	MaxAlerts                = 500
	failureCap         int64 = 1_000_000

	KindStale   = "stale"
	KindAuth    = "auth"
	KindReports = "reports_refused"

	ReportRefusedAfter int64 = 1800
	// ReportStreakGap: a refusal after this much silence starts a new
	// streak (first_at resets).
	ReportStreakGap int64 = 3600
)

// Schema is applied with the portal core tables (customer accounts).
var Schema = []string{
	`CREATE TABLE IF NOT EXISTS instance_auth_failures(instance_id TEXT PRIMARY KEY,code TEXT NOT NULL,failures INTEGER NOT NULL,first_at INTEGER NOT NULL,last_at INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS node_alert_mail(instance_id TEXT PRIMARY KEY,outage_since INTEGER NOT NULL,state TEXT NOT NULL,attempts INTEGER NOT NULL,updated_at INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS instance_network_refusals(instance_id TEXT PRIMARY KEY,code TEXT NOT NULL,refusals INTEGER NOT NULL,first_at INTEGER NOT NULL,last_at INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS node_alert_report_mail(instance_id TEXT PRIMARY KEY,refused_since INTEGER NOT NULL,state TEXT NOT NULL,attempts INTEGER NOT NULL,updated_at INTEGER NOT NULL)`,
	// chain.go (CHAIN alert).
	`CREATE TABLE IF NOT EXISTS node_chain_health(instance_id TEXT PRIMARY KEY,checked_at INTEGER NOT NULL,links TEXT NOT NULL,broken TEXT NOT NULL,broken_since INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS node_alert_chain_mail(instance_id TEXT PRIMARY KEY,broken_since INTEGER NOT NULL,state TEXT NOT NULL,attempts INTEGER NOT NULL,updated_at INTEGER NOT NULL)`,
	// daily.go (one mail per node, kind and UTC day).
	DailySchema,
	// deadjobs_admin.go (NETWORK_DEAD admin mail, one per dead episode).
	DeadMailSchema,
	// seatiso_admin.go (SEAT_ISO admin mail, one per degraded episode).
	SeatIsoMailSchema,
}

// Alert is one alert row. Hostname is "" when the node has no
// directory row; LastHeartbeat is 0 when none is on record.
type Alert struct {
	InstanceID       string
	OwnerID          string
	OwnerEmail       string
	OwnerDisplayName string
	Hostname         string
	LastHeartbeat    int64
	Kind             string
	Since            int64
	Detail           string
	// Mail-only fields, filled by MailPass (never on the wire): the
	// node's mail name (names.go) and today's occurrence count
	// (daily.go).
	NameZH, NameEN string
	DayCount       int64
}

// RecordAuthFailure counts one attributable credential refusal for
// instanceID. code is a fixed refusal code (never request data).
func RecordAuthFailure(db *sql.DB, instanceID, code string, now int64) error {
	if db == nil || instanceID == "" || len(instanceID) > 200 || len(code) > 64 {
		return nil
	}
	reset := `(instance_auth_failures.last_at < ? OR instance_auth_failures.last_at < COALESCE((SELECT MAX(r.last_issued_at) FROM instance_registrations r WHERE r.instance_id=instance_auth_failures.instance_id),0))`
	_, err := db.Exec(`INSERT INTO instance_auth_failures(instance_id,code,failures,first_at,last_at) VALUES(?,?,1,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET
 failures=CASE WHEN `+reset+` THEN 1 WHEN instance_auth_failures.failures>=? THEN instance_auth_failures.failures ELSE instance_auth_failures.failures+1 END,
 first_at=CASE WHEN `+reset+` THEN excluded.first_at ELSE instance_auth_failures.first_at END,
 code=excluded.code,last_at=excluded.last_at`,
		instanceID, code, now, now, now-AuthWindow, failureCap, now-AuthWindow)
	return err
}

type failure struct {
	code               string
	count, first, last int64
}

// heartbeats returns instance -> newest heartbeat from a non-revoked
// device (falls back to all devices when the device table is absent).
func heartbeats(db *sql.DB) (map[string]int64, error) {
	out := map[string]int64{}
	rows, err := db.Query(`SELECT r.instance_id,MAX(r.last_issued_at) FROM instance_registrations r WHERE r.last_issued_at IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM instance_identity_devices d WHERE d.id=r.device_id AND d.revoked_at IS NOT NULL) GROUP BY r.instance_id`)
	if err != nil {
		rows, err = db.Query(`SELECT instance_id,MAX(last_issued_at) FROM instance_registrations WHERE last_issued_at IS NOT NULL GROUP BY instance_id`)
		if err != nil {
			return nil, err
		}
	}
	defer rows.Close()
	for rows.Next() {
		var iid string
		var hb sql.NullInt64
		if err := rows.Scan(&iid, &hb); err != nil {
			return nil, err
		}
		if hb.Valid && hb.Int64 > 0 {
			out[iid] = hb.Int64
		}
	}
	return out, rows.Err()
}

// hostnames maps instance -> listed domain (instance_directory_links,
// else the derived directory.SiteIDFor). Missing tables read as none.
func hostnames(db *sql.DB, ids []string) map[string]string {
	out := map[string]string{}
	links := map[string]string{}
	if rows, err := db.Query(`SELECT instance_id,site_id FROM instance_directory_links`); err == nil {
		for rows.Next() {
			var iid, sid string
			if rows.Scan(&iid, &sid) == nil {
				links[iid] = sid
			}
		}
		rows.Close()
	}
	domains := map[string]string{}
	if rows, err := db.Query(`SELECT id,domain FROM partner_sites`); err == nil {
		for rows.Next() {
			var id, domain string
			if rows.Scan(&id, &domain) == nil {
				domains[id] = domain
			}
		}
		rows.Close()
	}
	for _, iid := range ids {
		for _, sid := range []string{links[iid], directory.SiteIDFor(iid)} {
			if d, ok := domains[sid]; ok && sid != "" && d != "" {
				out[iid] = d
				break
			}
		}
	}
	return out
}

// Scan returns the current alerts, newest first, at most MaxAlerts.
// ownerID != "" limits them to that owner's bindings. An error means
// the licensing tables could not be read.
func Scan(db *sql.DB, now int64, ownerID string) ([]Alert, error) {
	if db == nil {
		return nil, fmt.Errorf("nodealerts: no database")
	}
	q := `SELECT b.instance_id,b.owner_id,COALESCE(a.email,''),COALESCE(p.display_name,'') FROM license_authority_bindings b LEFT JOIN accounts a ON a.id=b.owner_id
 LEFT JOIN profiles p ON p.uid=a.id
 WHERE b.status='active' AND b.entitlement_end>?`
	args := []any{now}
	if ownerID != "" {
		q += ` AND b.owner_id=?`
		args = append(args, ownerID)
	}
	rows, err := db.Query(q+` ORDER BY b.instance_id`, args...)
	if err != nil {
		return nil, err
	}
	type binding struct{ iid, owner, email, displayName string }
	var bound []binding
	for rows.Next() {
		var b binding
		if err := rows.Scan(&b.iid, &b.owner, &b.email, &b.displayName); err != nil {
			rows.Close()
			return nil, err
		}
		bound = append(bound, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(bound) == 0 {
		return []Alert{}, nil
	}
	beats, err := heartbeats(db)
	if err != nil {
		return nil, err
	}
	fails := map[string]failure{}
	if rows, err := db.Query(`SELECT instance_id,code,failures,first_at,last_at FROM instance_auth_failures WHERE failures>=? AND last_at>=?`,
		AuthFailThreshold, now-AuthWindow); err == nil {
		for rows.Next() {
			var iid string
			var f failure
			if rows.Scan(&iid, &f.code, &f.count, &f.first, &f.last) == nil {
				fails[iid] = f
			}
		}
		rows.Close()
	}
	stuck := map[string]int64{}
	if rows, err := db.Query(`SELECT instance_id,MIN(first_reserved_at) FROM instance_rotation_ops WHERE state='ISSUED' AND first_reserved_at<=? GROUP BY instance_id`,
		now-RotationStuckAfter); err == nil {
		for rows.Next() {
			var iid string
			var at int64
			if rows.Scan(&iid, &at) == nil {
				stuck[iid] = at
			}
		}
		rows.Close()
	}
	refused := reportRefusals(db, now)
	chains := chainBreaks(db, now)
	dead := deadJobs(db)
	failing := failingJobs(db, now)
	// -18 location hints: administrators only.
	hints := map[string]nodeplace.Hint{}
	// Seat isolation (seatiso_admin.go): administrators only.
	seatIso := map[string]failure{}
	// Refused transfer asks (transfer_refused_admin.go): administrators only.
	refusals := map[string]failure{}
	// Ending node licenses (license_ending_admin.go): administrators only.
	ending := map[string]failure{}
	// Expiring node devices (device_expiring_admin.go): administrators only.
	devices := map[string]failure{}
	// Nearly full workspace disks (disk_admin.go): administrators only.
	disks := map[string]failure{}
	if ownerID == "" {
		disks = diskNearlyFull(db)
		ending = licenseEnding(db, now)
		devices = deviceExpiring(db, now)
		hints = nodeplace.Hints(context.Background(), db)
		seatIso = seatIsoDegraded(db)
		refusals = transferRefusals(db, now)
	}
	out := []Alert{}
	ids := []string{}
	for _, b := range bound {
		last := beats[b.iid]
		base := Alert{InstanceID: b.iid, OwnerID: b.owner, OwnerEmail: b.email, OwnerDisplayName: safeOwnerDisplayName(b.displayName), LastHeartbeat: last}
		before := len(out)
		if last > 0 && now-last > StaleAfter {
			a := base
			a.Kind, a.Since = KindStale, last+StaleAfter
			out = append(out, a)
		}
		if f, ok := fails[b.iid]; ok && f.last > last {
			a := base
			a.Kind, a.Since, a.Detail = KindAuth, f.first, f.code
			out = append(out, a)
		} else if at, ok := stuck[b.iid]; ok && last < at {
			a := base
			a.Kind, a.Since, a.Detail = KindAuth, at, "rotation_stuck"
			out = append(out, a)
		}
		quiet := false
		if f, ok := refused[b.iid]; ok && last > 0 && now-last <= StaleAfter {
			if newNodeConsent(db, b.iid, f.code, now) {
				// A node bound under NewNodeQuiet ago that still waits
				// for its owner to turn on automatic networking: no
				// alert yet (and no CHAIN alert in its place).
				quiet = true
			} else {
				a := base
				a.Kind, a.Since, a.Detail = KindReports, f.first, f.code
				out = append(out, a)
			}
		}
		if f, ok := dead[b.iid]; ok {
			a := base
			a.Kind, a.Since, a.Detail = KindNetworkDead, f.first, f.code
			out = append(out, a)
		} else if f, ok := failing[b.iid]; ok {
			a := base
			a.Kind, a.Since, a.Detail = KindNetworkFailing, f.first, f.code
			out = append(out, a)
		}
		// CHAIN only when nothing more precise is raised for the node.
		if f, ok := chains[b.iid]; ok && len(out) == before && !quiet {
			a := base
			a.Kind, a.Since, a.Detail = KindChain, f.first, f.code
			out = append(out, a)
		}
		if f, ok := refusals[b.iid]; ok {
			a := base
			a.Kind, a.Since, a.Detail = KindTransferRefused, f.first, f.code
			out = append(out, a)
		}
		if f, ok := ending[b.iid]; ok {
			a := base
			a.Kind, a.Since, a.Detail = KindLicenseEnding, f.first, f.code
			out = append(out, a)
		}
		if f, ok := devices[b.iid]; ok {
			a := base
			a.Kind, a.Since, a.Detail = KindDeviceExpiring, f.first, f.code
			out = append(out, a)
		}
		if f, ok := seatIso[b.iid]; ok {
			a := base
			a.Kind, a.Since, a.Detail = KindSeatIso, f.first, f.code
			out = append(out, a)
		}
		if f, ok := disks[b.iid]; ok {
			a := base
			a.Kind, a.Since, a.Detail = KindDiskFull, f.first, f.code
			out = append(out, a)
		}
		if h, ok := hints[b.iid]; ok {
			a := base
			a.Kind, a.Since, a.Detail = KindLocationHint, h.Since, h.Detail
			out = append(out, a)
		}
		if len(out) > before {
			ids = append(ids, b.iid)
		}
	}
	hosts := hostnames(db, ids)
	for i := range out {
		out[i].Hostname = hosts[out[i].InstanceID]
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Since != out[j].Since {
			return out[i].Since > out[j].Since
		}
		if out[i].InstanceID != out[j].InstanceID {
			return out[i].InstanceID < out[j].InstanceID
		}
		return out[i].Kind < out[j].Kind
	})
	if len(out) > MaxAlerts {
		out = out[:MaxAlerts]
	}
	return out, nil
}

// Sender delivers one plain-text mail.
type Sender func(to, subject, body string) error

// MailPass runs one owner-mail pass (see the package doc). origin is
// the customer origin used for the troubleshooting link. It returns
// the number of mails sent.
func MailPass(db *sql.DB, now int64, origin string, ready bool, send Sender) (int, error) {
	// Recovery: a heartbeat newer than the recorded outage (or no
	// registration at all) ends the outage and re-arms the next one.
	if _, err := db.Exec(`DELETE FROM node_alert_mail WHERE
 NOT EXISTS(SELECT 1 FROM instance_registrations r WHERE r.instance_id=node_alert_mail.instance_id)
 OR EXISTS(SELECT 1 FROM instance_registrations r WHERE r.instance_id=node_alert_mail.instance_id AND r.last_issued_at>node_alert_mail.outage_since)`); err != nil {
		return 0, err
	}
	// A report refusal streak that ended (accepted report) or restarted
	// re-arms its mail.
	if _, err := db.Exec(`DELETE FROM node_alert_report_mail WHERE NOT EXISTS(SELECT 1 FROM instance_network_refusals f
 WHERE f.instance_id=node_alert_report_mail.instance_id AND f.first_at=node_alert_report_mail.refused_since)`); err != nil {
		return 0, err
	}
	// A chain break that ended (healthy pass) or restarted re-arms its mail.
	if _, err := db.Exec(`DELETE FROM node_alert_chain_mail WHERE NOT EXISTS(SELECT 1 FROM node_chain_health h
 WHERE h.instance_id=node_alert_chain_mail.instance_id AND h.broken_since=node_alert_chain_mail.broken_since)`); err != nil {
		return 0, err
	}
	if !ready || send == nil {
		return 0, nil
	}
	alerts, err := Scan(db, now, "")
	if err != nil {
		return 0, err
	}
	if err := recordOccurrences(db, alerts, now); err != nil {
		return 0, err
	}
	sent, tried := 0, 0
	for _, a := range alerts {
		if tried >= MailPerPass {
			break
		}
		if a.Kind == KindReports || a.Kind == KindChain {
			if a.OwnerEmail == "" || now-a.Since > MailMaxAge {
				continue
			}
			table, col, mail := "node_alert_report_mail", "refused_since", ReportsRefusedMail
			if a.Kind == KindChain {
				table, col, mail = "node_alert_chain_mail", "broken_since", ChainMail
			}
			claimed, err := claimStreak(db, table, col, a.InstanceID, a.Since, now)
			if err != nil {
				return sent, err
			}
			if !claimed {
				continue
			}
			state, ok, err := sendGrouped(db, a, now, origin, mail, send, &tried)
			if err != nil {
				return sent, err
			}
			if ok {
				sent++
			}
			if _, err := db.Exec(`UPDATE `+table+` SET state=?,updated_at=? WHERE instance_id=? AND `+col+`=?`,
				state, now, a.InstanceID, a.Since); err != nil {
				return sent, err
			}
			continue
		}
		age := now - a.LastHeartbeat
		if a.Kind != KindStale || a.OwnerEmail == "" || age < MailAfter || age > MailMaxAge {
			continue
		}
		claimed, err := claim(db, a.InstanceID, a.LastHeartbeat, now)
		if err != nil {
			return sent, err
		}
		if !claimed {
			continue
		}
		state, ok, err := sendGrouped(db, a, now, origin, StaleMail, send, &tried)
		if err != nil {
			return sent, err
		}
		if ok {
			sent++
		}
		if _, err := db.Exec(`UPDATE node_alert_mail SET state=?,updated_at=? WHERE instance_id=? AND outage_since=?`,
			state, now, a.InstanceID, a.LastHeartbeat); err != nil {
			return sent, err
		}
	}
	return sent, nil
}

// sendGrouped sends the claimed mail of a unless another outage of the
// same kind was already mailed today (daily.go). It returns the claim's
// new state: "sent", "failed" (retried later) or "grouped" (never
// mailed), and whether a mail went out.
func sendGrouped(db *sql.DB, a Alert, now int64, origin string, mail func(Alert, string) (string, string), send Sender, tried *int) (string, bool, error) {
	slot, count, err := takeDaySlot(db, a, now)
	if err != nil {
		return "", false, err
	}
	if !slot {
		return "grouped", false, nil
	}
	*tried++
	a.DayCount = count
	a.NameZH, a.NameEN = NodeName(db, a.InstanceID, a.Hostname, now)
	subject, body := mail(a, origin)
	if err := send(a.OwnerEmail, subject, body); err != nil {
		if err := releaseDaySlot(db, a, now); err != nil {
			return "", false, err
		}
		return "failed", false, nil
	}
	return "sent", true, nil
}

// claim records the attempt for (instance, outage) before sending.
// It returns false when this outage was already mailed, is being
// mailed, or ran out of attempts.
func claim(db *sql.DB, iid string, outage, now int64) (bool, error) {
	var since, attempts int64
	var state string
	err := db.QueryRow(`SELECT outage_since,state,attempts FROM node_alert_mail WHERE instance_id=?`, iid).Scan(&since, &state, &attempts)
	switch {
	case err == sql.ErrNoRows:
		res, err := db.Exec(`INSERT INTO node_alert_mail(instance_id,outage_since,state,attempts,updated_at) VALUES(?,?,'sending',1,?) ON CONFLICT(instance_id) DO NOTHING`,
			iid, outage, now)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		return n == 1, err
	case err != nil:
		return false, err
	}
	if since != outage {
		// An older outage the recovery step has not cleared (clock
		// moved backwards): start over for this one.
		res, err := db.Exec(`UPDATE node_alert_mail SET outage_since=?,state='sending',attempts=1,updated_at=? WHERE instance_id=? AND outage_since=?`,
			outage, now, iid, since)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		return n == 1, err
	}
	if state != "failed" || attempts >= MailMaxAttempts {
		return false, nil
	}
	res, err := db.Exec(`UPDATE node_alert_mail SET state='sending',attempts=attempts+1,updated_at=? WHERE instance_id=? AND outage_since=? AND state='failed' AND attempts=?`,
		now, iid, outage, attempts)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Time formats a center timestamp for alerts and mails.
func Time(ts int64) string {
	return time.Unix(ts, 0).UTC().Format("2006-01-02 15:04") + " UTC"
}

// mailName is a's mail name (zh, en): NameZH/NameEN as MailPass fills
// them, else the unnamed form (never the instance id or hostname).
func mailName(a Alert) (string, string) {
	zh, en := a.NameZH, a.NameEN
	if zh == "" || en == "" {
		uzh, uen := nodeNameText("", "", 0)
		if zh == "" {
			zh = uzh
		}
		if en == "" {
			en = uen
		}
	}
	return zh, en
}

// StaleMail is the bilingual owner mail for one stale node.
func StaleMail(a Alert, origin string) (subject, body string) {
	zh, en := mailName(a)
	countZH, countEN := dayCount(a.DayCount)
	last := Time(a.LastHeartbeat)
	guide := origin + "/account#heartbeat"
	subject = "OpenWises：节点 " + zh + " 心跳已中断" + " / OpenWises: node " + en + " stopped sending heartbeats"
	body = "你好，\n\n" +
		"你的节点 " + zh + " 自 " + last + " 起没有发送心跳，已超过 1 小时。\n" +
		"请确认电脑或服务器已开机并联网、软件仍在运行。排障说明：" + guide + "\n" +
		"同一节点的同类提醒每天（UTC）最多一封。\n" + countZH +
		"\n" +
		"Hello,\n\n" +
		"Your node " + en + " has not sent a heartbeat since " + last + ", more than 1 hour ago.\n" +
		"Check that the computer or server is on and connected and that the software is still running. Troubleshooting: " + guide + "\n" +
		"You get at most one mail like this per node per day (UTC).\n" + countEN +
		"\nOpenWises\n"
	return subject, body
}

// ListLimit is the most alerts one channel page carries (the
// configuration channel caps a message at 64 KiB).
const ListLimit = 100

// Manager serves the configuration-channel operations
// nodealerts.list {} -> {"alerts": [...], "total": n},
// nodealerts.count {} -> {"count": n} and
// nodealerts.chain {} -> {"nodes": [...], "total": n} over the customer
// accounts DB.
type Manager struct {
	DB  func() *sql.DB
	Now func() int64
}

// Perform runs one operation (without the "nodealerts." prefix).
func (m Manager) Perform(operation string, payload map[string]any) (map[string]any, error) {
	if m.DB == nil || m.Now == nil || len(payload) != 0 {
		return nil, errRequest
	}
	if operation == "chain" {
		rows, err := ChainRows(m.DB(), m.Now())
		if err != nil {
			return nil, err
		}
		if tests := nodeplace.TestNodes(context.Background(), m.DB()); len(tests) > 0 {
			kept := rows[:0]
			for _, r := range rows {
				if !tests[r.InstanceID] {
					kept = append(kept, r)
				}
			}
			rows = kept
		}
		total := int64(len(rows))
		if len(rows) > ListLimit {
			rows = rows[:ListLimit]
		}
		list := make([]any, 0, len(rows))
		for _, r := range rows {
			list = append(list, ChainRowToMap(r))
		}
		return listResponse("nodes", list, total)
	}
	alerts, err := Scan(m.DB(), m.Now(), "")
	if err != nil {
		return nil, err
	}
	alerts = withoutAcked(m.DB(), withoutTestNodes(m.DB(), alerts))
	switch operation {
	case "count":
		return map[string]any{"count": int64(len(alerts))}, nil
	case "list":
		total := int64(len(alerts))
		if len(alerts) > ListLimit {
			alerts = alerts[:ListLimit]
		}
		list := make([]any, 0, len(alerts))
		for _, a := range alerts {
			list = append(list, ToMap(a))
		}
		return listResponse("alerts", list, total)
	}
	return nil, errRequest
}

// withoutTestNodes drops the alerts of 「测试节点」 (-18): the admin
// 节点告警 list and the 今天要处理 count leave them out; they show on the
// node list only (2026-11-27). The owner's own alerts keep them.
func withoutTestNodes(db *sql.DB, alerts []Alert) []Alert {
	tests := nodeplace.TestNodes(context.Background(), db)
	if len(tests) == 0 {
		return alerts
	}
	kept := make([]Alert, 0, len(alerts))
	for _, a := range alerts {
		if !tests[a.InstanceID] {
			kept = append(kept, a)
		}
	}
	return kept
}

var errRequest = errors.New("Invalid node alert request")

// ToMap / FromMap are the configuration-channel wire form of an alert.
func ToMap(a Alert) map[string]any {
	return map[string]any{
		"instance_id": a.InstanceID, "owner_email": a.OwnerEmail, "hostname": a.Hostname,
		"owner_display_name": safeOwnerDisplayName(a.OwnerDisplayName),
		"last_heartbeat":     a.LastHeartbeat, "kind": a.Kind, "since": a.Since, "detail": a.Detail,
	}
}

// FromMap validates one wire alert (exact keys, typed values).
func FromMap(m map[string]any) (Alert, bool) {
	if len(m) != 7 && len(m) != 8 {
		return Alert{}, false
	}
	var a Alert
	if len(m) == 8 && !ownerDisplayNameFromMap(m, &a.OwnerDisplayName) {
		return Alert{}, false
	}
	ok := str(m, "instance_id", &a.InstanceID) && str(m, "owner_email", &a.OwnerEmail) &&
		str(m, "hostname", &a.Hostname) && num(m, "last_heartbeat", &a.LastHeartbeat) &&
		str(m, "kind", &a.Kind) && num(m, "since", &a.Since) && str(m, "detail", &a.Detail)
	if !ok || a.InstanceID == "" || (a.Kind != KindStale && a.Kind != KindAuth && a.Kind != KindReports && a.Kind != KindChain && a.Kind != KindNetworkDead && a.Kind != KindNetworkFailing && a.Kind != KindTransferRefused && a.Kind != KindLocationHint && a.Kind != KindSeatIso && a.Kind != KindLicenseEnding && a.Kind != KindDeviceExpiring && a.Kind != KindDiskFull) ||
		(a.Kind == KindDiskFull && !diskDetailRe.MatchString(a.Detail)) ||
		(a.Kind == KindLicenseEnding && a.Detail != "orphan" && a.Detail != "license") ||
		(a.Kind == KindDeviceExpiring && a.Detail != "device") ||
		(a.Kind == KindChain && !ValidLink(a.Detail)) || (a.Kind == KindSeatIso && !validSeatIsoDetail(a.Detail)) {
		return Alert{}, false
	}
	return a, true
}

func str(m map[string]any, k string, dst *string) bool {
	v, ok := m[k].(string)
	*dst = v
	return ok
}

func num(m map[string]any, k string, dst *int64) bool {
	switch n := m[k].(type) {
	case int:
		*dst = int64(n)
		return true
	case int64:
		*dst = n
		return true
	}
	return false
}
