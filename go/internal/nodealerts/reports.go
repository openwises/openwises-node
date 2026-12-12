package nodealerts

// REPORTS alert (2026-11-11): heartbeat accepted but network reports
// refused. The hub records each authenticated refusal of a network
// report (RecordReportRefusal) and clears the row on the next accepted
// report (ClearReportRefusal); Scan raises the alert once the streak is
// older than ReportRefusedAfter while heartbeats keep arriving, and
// MailPass mails the owner once per streak with the fix.

import (
	"database/sql"
	"net/url"
	"regexp"
)

var reportCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// RecordReportRefusal counts one authenticated refusal of instanceID's
// network report. code is the fixed refusal code (never request data).
// A refusal after ReportStreakGap of silence starts a new streak.
func RecordReportRefusal(db *sql.DB, instanceID, code string, now int64) error {
	if db == nil || instanceID == "" || len(instanceID) > 200 || !reportCodePattern.MatchString(code) {
		return nil
	}
	_, err := db.Exec(`INSERT INTO instance_network_refusals(instance_id,code,refusals,first_at,last_at) VALUES(?,?,1,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET
 first_at=CASE WHEN instance_network_refusals.last_at<? OR instance_network_refusals.last_at>excluded.last_at THEN excluded.first_at ELSE instance_network_refusals.first_at END,
 refusals=CASE WHEN instance_network_refusals.last_at<? OR instance_network_refusals.last_at>excluded.last_at THEN 1 WHEN instance_network_refusals.refusals>=? THEN instance_network_refusals.refusals ELSE instance_network_refusals.refusals+1 END,
 code=excluded.code,last_at=excluded.last_at`,
		instanceID, code, now, now, now-ReportStreakGap, now-ReportStreakGap, failureCap)
	return err
}

// ClearReportRefusal ends instanceID's refusal streak (accepted report).
func ClearReportRefusal(db *sql.DB, instanceID string) error {
	if db == nil || instanceID == "" {
		return nil
	}
	_, err := db.Exec(`DELETE FROM instance_network_refusals WHERE instance_id=?`, instanceID)
	return err
}

// reportRefusals: instance -> streak refused for over ReportRefusedAfter
// and still refused within StaleAfter. A missing table reads as none.
func reportRefusals(db *sql.DB, now int64) map[string]failure {
	out := map[string]failure{}
	rows, err := db.Query(`SELECT instance_id,code,refusals,first_at,last_at FROM instance_network_refusals WHERE first_at<=? AND last_at>=?`,
		now-ReportRefusedAfter, now-StaleAfter)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid string
		var f failure
		if rows.Scan(&iid, &f.code, &f.count, &f.first, &f.last) == nil {
			out[iid] = f
		}
	}
	return out
}

// claimStreak records the mail attempt for (instance, streak) before
// sending, with claim's rules, over a streak mail table
// (node_alert_report_mail/refused_since, node_alert_chain_mail/
// broken_since: fixed identifiers from this package, never input).
func claimStreak(db *sql.DB, table, col, iid string, since, now int64) (bool, error) {
	var stored, attempts int64
	var state string
	err := db.QueryRow(`SELECT `+col+`,state,attempts FROM `+table+` WHERE instance_id=?`, iid).Scan(&stored, &state, &attempts)
	switch {
	case err == sql.ErrNoRows:
		res, err := db.Exec(`INSERT INTO `+table+`(instance_id,`+col+`,state,attempts,updated_at) VALUES(?,?,'sending',1,?) ON CONFLICT(instance_id) DO NOTHING`,
			iid, since, now)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		return n == 1, err
	case err != nil:
		return false, err
	}
	if stored != since {
		res, err := db.Exec(`UPDATE `+table+` SET `+col+`=?,state='sending',attempts=1,updated_at=? WHERE instance_id=? AND `+col+`=?`,
			since, now, iid, stored)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		return n == 1, err
	}
	if state != "failed" || attempts >= MailMaxAttempts {
		return false, nil
	}
	res, err := db.Exec(`UPDATE `+table+` SET state='sending',attempts=attempts+1,updated_at=? WHERE instance_id=? AND `+col+`=? AND state='failed' AND attempts=?`,
		now, iid, since, attempts)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ConsentPath is the owner's network consent page for one instance
// (relative to the customer origin).
func ConsentPath(instanceID string) string {
	return "/instances/v1/onboarding/network?instance_id=" + url.QueryEscape(instanceID)
}

// CodeConsentRequired is the refusal of a node whose owner has not
// turned on automatic networking (instance_network_policy) yet.
const CodeConsentRequired = "network_consent_required"

// NewNodeQuiet (-15r): a node bound less than 2 hours ago that is
// refused with CodeConsentRequired raises no REPORTS alert (nor its
// mail): its owner is usually still in the install steps.
const NewNodeQuiet int64 = 2 * 3600

// BoundAt is when the centre bound instanceID: the first use of an
// install code for it (node_install_codes.used_at, written in the same
// exchange that claims the binding), else the time its permanent number
// was assigned (node_numbers.assigned_at; bindings claimed without an
// install code). 0 when neither is recorded (no quiet period).
func BoundAt(db *sql.DB, instanceID string) int64 {
	var at sql.NullInt64
	if db.QueryRow(`SELECT MIN(used_at) FROM node_install_codes WHERE instance_id=? AND used_at IS NOT NULL`, instanceID).Scan(&at) == nil && at.Valid && at.Int64 > 0 {
		return at.Int64
	}
	at = sql.NullInt64{}
	if db.QueryRow(`SELECT assigned_at FROM node_numbers WHERE instance_id=?`, instanceID).Scan(&at) == nil && at.Valid && at.Int64 > 0 {
		return at.Int64
	}
	return 0
}

// newNodeConsent reports a CodeConsentRequired refusal of a node bound
// under NewNodeQuiet ago.
func newNodeConsent(db *sql.DB, instanceID, code string, now int64) bool {
	if code != CodeConsentRequired {
		return false
	}
	at := BoundAt(db, instanceID)
	return at > 0 && at <= now && now-at < NewNodeQuiet
}

// ReportFix is the bilingual fix for a refusal code (zh, en).
func ReportFix(code, consentURL string) (zh, en string) {
	switch code {
	case CodeConsentRequired:
		return zhEn("节点所有者需要重新确认网络展示同意（恢复连接或更换设备后，原同意已失效）："+consentURL,
			"The node owner must give network consent again (after a recovery or device change the previous consent no longer applies): "+consentURL)
	case "binding_mismatch", "clock_or_binding_rollback":
		return zhEn("节点的绑定已变化（例如恢复连接后）。请节点所有者重新确认网络展示同意："+consentURL+"；仍失败请联系支持。",
			"The node's binding changed (for example after a recovery). The owner should give network consent again: "+consentURL+", and contact support if it keeps failing")
	case "report_replay":
		return zhEn("节点软件的报告序号回退了。请重启节点软件；仍失败请联系支持。",
			"The node software's report sequence went backwards. Restart the node software, and contact support if it keeps failing")
	}
	return zhEn("请节点所有者检查网络展示同意："+consentURL+"；仍失败请联系支持。",
		"The owner should check the node's network consent: "+consentURL+", and contact support if it keeps failing")
}

// ReportsRefusedMail is the bilingual owner mail for one REPORTS alert.
// No instance id, refusal code or hostname: those are in the admin
// alert view only.
func ReportsRefusedMail(a Alert, origin string) (subject, body string) {
	zh, en := mailName(a)
	countZH, countEN := dayCount(a.DayCount)
	link := origin + ConsentPath(a.InstanceID)
	if a.Detail == CodeConsentRequired {
		// Plain words, one link (the owner's 自动接入与联盟展示 page).
		subject = "OpenWises：节点 " + zh + " 还没开启自动接入" + " / OpenWises: node " + en + " has not turned on automatic networking"
		body = "你好 / Hello,\n\n" +
			"节点 " + zh + " 还没开启自动接入，开启后才会上线。\n" +
			"Node " + en + " has not turned on automatic networking yet. It goes online once this is on.\n\n" +
			"开启" + " / Turn it on → " + link + "\n\n" +
			"同一节点的同类提醒每天（UTC）最多一封。\n" +
			"You get at most one mail like this per node per day (UTC).\n" + countZH + countEN +
			"\nOpenWises\n"
		return subject, body
	}
	fzh, fen := ReportFix(a.Detail, link)
	since := Time(a.Since)
	subject = "OpenWises：节点 " + zh + " 的网络报告被拒绝" + " / OpenWises: network reports of node " + en + " refused"
	body = "你好，\n\n" +
		"你的节点 " + zh + " 心跳正常，但自 " + since + " 起平台一直拒绝它的网络报告，已超过 30 分钟。节点的公开访问地址可能因此失效。\n" +
		"处理方法：" + fzh + "\n" +
		"同一节点的同类提醒每天（UTC）最多一封。\n" + countZH +
		"\n" +
		"Hello,\n\n" +
		"Your node " + en + " is sending heartbeats, but the platform has refused its network reports since " + since + ", more than 30 minutes. The node's public address may stop working.\n" +
		"Fix: " + fen + "\n" +
		"You get at most one mail like this per node per day (UTC).\n" + countEN +
		"\nOpenWises\n"
	return subject, body
}
