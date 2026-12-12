package nodealerts

// NETWORK_DEAD (2026-11-27, after the 11-24..27 Hanoi #3 incident): a
// node's network delivery job (hub instance_network_queue) that went
// dead - the scheduler stopped retrying it - is an admin alert in
// 节点告警, unless the reason is consent_not_allowed (the owner
// declined or has not given network consent: not an incident).
//
//   - Since = the job's terminal_at (seen_at when no terminal time is
//     recorded), Detail = its last_failure reason code.
//   - The alert lasts while the row stays dead and disappears when the
//     job leaves dead (retried, stopped, or delivered).
//   - DeadJobMailPass mails the administrators once per job and dead
//     episode (instance id + since), claimed in node_alert_dead_mail
//     before sending, so a crash or a second worker never sends twice;
//     the record goes when the episode ends, which re-arms the next one.
//     Episodes older than MailMaxAge are never mailed.
//
// Owners get no mail for it (it is the centre's job, not the node's).

import (
	"database/sql"
	"net/url"
	"strings"
)

// KindNetworkDead is the alert kind of a dead network delivery job.
const KindNetworkDead = "network_dead"

// KindNetworkFailing (2026-11-28): a network job that has kept failing
// for QueueFailingAlertAfter. Transient failures (provider timeouts, 5xx,
// 429) never stop a job any more (hub queue: capped backoff, retried
// forever), so a long failing episode is the admin alert instead. Since =
// the episode start (queue failing_since); the alert clears on the first
// success. Mailed like a dead job (one mail per episode).
const KindNetworkFailing = "network_failing"

// QueueFailingAlertAfter is how long a job fails before it alerts (2 h).
const QueueFailingAlertAfter int64 = 2 * 3600

// ReasonConsentNotAllowed is the dead reason that never alerts.
const ReasonConsentNotAllowed = "consent_not_allowed"

// DeadMailSchema records the admin mail of one dead episode.
const DeadMailSchema = `CREATE TABLE IF NOT EXISTS node_alert_dead_mail(instance_id TEXT PRIMARY KEY,dead_since INTEGER NOT NULL,state TEXT NOT NULL,attempts INTEGER NOT NULL,updated_at INTEGER NOT NULL)`

// deadSinceSQL is the episode start of a queue row q.
const deadSinceSQL = `CASE WHEN q.terminal_at>0 THEN q.terminal_at ELSE q.seen_at END`

// deadJobs maps instance -> the dead job (code = reason, first = since).
// A missing queue table reads as none.
func deadJobs(db *sql.DB) map[string]failure {
	out := map[string]failure{}
	rows, err := db.Query(`SELECT q.instance_id,q.last_failure,`+deadSinceSQL+` FROM instance_network_queue q
 WHERE q.queue_state='dead' AND q.last_failure<>?`, ReasonConsentNotAllowed)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid string
		var f failure
		if rows.Scan(&iid, &f.code, &f.first) == nil {
			out[iid] = f
		}
	}
	return out
}

// failingJobs maps instance -> a job failing since at least
// QueueFailingAlertAfter (code = last reason, first = episode start). A
// store without the queue table or the failing_since column reads none.
func failingJobs(db *sql.DB, now int64) map[string]failure {
	out := map[string]failure{}
	rows, err := db.Query(`SELECT q.instance_id,q.last_failure,q.failing_since FROM instance_network_queue q
 WHERE q.queue_state='ready' AND q.failing_since>0 AND q.failing_since<=?`, now-QueueFailingAlertAfter)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid string
		var f failure
		if rows.Scan(&iid, &f.code, &f.first) == nil {
			out[iid] = f
		}
	}
	return out
}

// FailingJobText is the bilingual alert line of a long failing job.
func FailingJobText(code string) (en, zh string) {
	ren, rzh := deadReason(code)
	return "Network job keeps failing: " + ren + ". It retries by itself (at most hourly); public access may be down. Check the provider (Cloudflare) and the node.",
		"网络任务持续失败：" + rzh + "。系统会自动重试（最长每小时一次），公开访问可能中断。请检查服务商（Cloudflare）和节点。"
}

// taskReasons is the plain wording of each node task reason code
// (adminpages node tasks page and the dead-job alert): en, zh.
var taskReasons = map[string][2]string{
	"attempt_limit":          {"Retry limit reached", "已达重试上限"},
	"lease_expired":          {"Worker lease expired", "执行租约已过期"},
	"publication_pending":    {"Publication not confirmed", "尚未确认发布"},
	"consent_not_allowed":    {"Owner consent unavailable", "所属用户授权不可用"},
	"freshness_invalid":      {"A fresh node report is required", "需要节点重新上报"},
	"payload_invalid":        {"Invalid node report", "节点上报不符合要求"},
	"enroll_failed":          {"Network enrollment failed", "网络登记未成功"},
	"reconcile_failed":       {"Public access reconciliation failed", "公开链路同步未成功"},
	"process_panic":          {"Execution interrupted", "执行中断"},
	"network_invalid":        {"Network report needs review", "需检查网络上报"},
	"authority_denied":       {"Current authorization unavailable", "当前授权不可用"},
	"authority_denied_retry": {"Current authorization unavailable", "当前授权不可用"},
	"operator_stopped":       {"Stopped by administrator", "管理员已停止"},
}

// TaskReasonText is the plain wording of a node task reason code (en,
// zh); ok is false for an unknown or empty code.
func TaskReasonText(code string) (en, zh string, ok bool) {
	pair, ok := taskReasons[code]
	return pair[0], pair[1], ok
}

// deadReason is TaskReasonText with a fallback for unknown codes.
func deadReason(code string) (en, zh string) {
	if en, zh, ok := TaskReasonText(code); ok {
		return en, zh
	}
	return "Stopped after repeated failures", "多次失败后已停止"
}

// NodeTasksPath is the admin node-tasks page filtered to this node's
// dead job (its 恢复任务 / Restore task action is there).
func NodeTasksPath(instanceID, lang string) string {
	v := url.Values{"state": {"dead"}, "q": {instanceID}, "offset": {"0"}}
	if lang != "" {
		v.Set("lang", lang)
	}
	return "/admin/node-tasks?" + v.Encode()
}

// DeadJobText is the bilingual alert line of a dead network job: what
// stopped, the reason in plain words and the fix.
func DeadJobText(code string) (en, zh string) {
	ren, rzh := deadReason(code)
	return "Network job stopped: " + ren + ". Public access is not being kept up for this node. Check the cause, then use Restore task on the node tasks page.",
		"网络任务已停止：" + rzh + "。该节点的公开访问不再自动维护。请检查原因后，在节点任务页点「恢复任务」。"
}

// DeadJobMail is the bilingual admin mail of one dead episode.
// adminOrigin is the admin plane origin.
func DeadJobMail(a Alert, adminOrigin string) (subject, body string) {
	zh, en := mailName(a)
	ren, rzh := deadReason(a.Detail)
	link := strings.TrimRight(adminOrigin, "/") + NodeTasksPath(a.InstanceID, "")
	since := Time(a.Since)
	if a.Kind == KindNetworkFailing {
		subject = "OpenWises：节点 " + zh + " 网络任务持续失败 / OpenWises: node " + en + " network job keeps failing"
		body = "管理员你好，\n\n" +
			"节点 " + zh + " 的网络任务自 " + since + " 起持续失败（原因：" + rzh + "，代码 " + a.Detail + "）。系统会自动重试（最长每小时一次），公开访问可能中断。\n" +
			"请检查服务商（Cloudflare）和节点：" + link + "\n" +
			"同一段失败只提醒一次；任务成功后告警自动关闭。\n\n" +
			"Hello administrator,\n\n" +
			"The network job of node " + en + " has kept failing since " + since + " (reason: " + ren + ", code " + a.Detail + "). It retries by itself (at most hourly); public access may be down.\n" +
			"Check the provider (Cloudflare) and the node: " + link + "\n" +
			"You get one mail per failing episode; the alert clears once the job succeeds.\n\nOpenWises\n"
		return subject, body
	}
	subject = "OpenWises：节点 " + zh + " 网络任务已停止 / OpenWises: node " + en + " network job stopped"
	body = "管理员你好，\n\n" +
		"节点 " + zh + " 的网络任务自 " + since + " 起已停止（原因：" + rzh + "，代码 " + a.Detail + "）。\n" +
		"该节点的公开访问不再自动维护。请检查原因后在节点任务页点「恢复任务」：" + link + "\n" +
		"同一次停止只提醒一次；任务恢复后告警自动关闭。\n\n" +
		"Hello administrator,\n\n" +
		"The network job of node " + en + " has been stopped since " + since + " (reason: " + ren + ", code " + a.Detail + ").\n" +
		"Public access is no longer kept up for this node. Check the cause, then use Restore task on the node tasks page: " + link + "\n" +
		"You get one mail per stop; the alert clears once the job runs again.\n\nOpenWises\n"
	return subject, body
}

// DeadJobMailPass runs the admin mail step (see the file comment) and
// returns the number of mails sent. Without a sender or recipients it
// only re-arms ended episodes.
func DeadJobMailPass(db *sql.DB, now int64, adminOrigin string, recipients []string, send Sender) (int, error) {
	if _, err := db.Exec(DeadMailSchema); err != nil {
		return 0, err
	}
	// An episode that ended (job left dead) or restarted re-arms its mail.
	// A failing episode (KindNetworkFailing) keeps its record while the
	// job still fails since the same time; a store without failing_since
	// falls back to the dead-only rule.
	_, err := db.Exec(`DELETE FROM node_alert_dead_mail WHERE NOT EXISTS(SELECT 1 FROM instance_network_queue q
 WHERE q.instance_id=node_alert_dead_mail.instance_id AND ((q.queue_state='dead' AND q.last_failure<>? AND `+deadSinceSQL+`=node_alert_dead_mail.dead_since)
 OR (q.queue_state='ready' AND q.failing_since>0 AND q.failing_since=node_alert_dead_mail.dead_since)))`, ReasonConsentNotAllowed)
	if err != nil {
		_, err = db.Exec(`DELETE FROM node_alert_dead_mail WHERE NOT EXISTS(SELECT 1 FROM instance_network_queue q
 WHERE q.instance_id=node_alert_dead_mail.instance_id AND q.queue_state='dead' AND q.last_failure<>? AND `+deadSinceSQL+`=node_alert_dead_mail.dead_since)`, ReasonConsentNotAllowed)
	}
	if err != nil {
		if _, qerr := db.Exec(`SELECT 1 FROM instance_network_queue LIMIT 1`); qerr == nil {
			return 0, err
		}
		// No queue table (centre without the hub): nothing is dead.
		_, err = db.Exec(`DELETE FROM node_alert_dead_mail`)
		return 0, err
	}
	if send == nil || len(recipients) == 0 {
		return 0, nil
	}
	alerts, err := Scan(db, now, "")
	if err != nil {
		return 0, err
	}
	sent, tried := 0, 0
	for _, a := range alerts {
		if (a.Kind != KindNetworkDead && a.Kind != KindNetworkFailing) || now-a.Since > MailMaxAge {
			continue
		}
		if tried >= MailPerPass {
			break
		}
		claimed, err := claimStreak(db, "node_alert_dead_mail", "dead_since", a.InstanceID, a.Since, now)
		if err != nil {
			return sent, err
		}
		if !claimed {
			continue
		}
		tried++
		a.NameZH, a.NameEN = NodeName(db, a.InstanceID, a.Hostname, now)
		subject, body := DeadJobMail(a, adminOrigin)
		ok := 0
		for _, to := range recipients {
			if send(to, subject, body) == nil {
				ok++
			}
		}
		state := "failed"
		if ok > 0 {
			state = "sent"
			sent += ok
		}
		if _, err := db.Exec(`UPDATE node_alert_dead_mail SET state=?,updated_at=? WHERE instance_id=? AND dead_since=?`,
			state, now, a.InstanceID, a.Since); err != nil {
			return sent, err
		}
	}
	return sent, nil
}
