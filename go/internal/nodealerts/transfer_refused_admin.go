package nodealerts

// TRANSFER_REFUSED (2026-11-28): the owner answered an administrator's
// node transfer ask with 「这不是我同意的」 (portal
// node_transfer_ask_card.go; node_transfer_confirms row with used_at set
// and transfer_id "refused"). That is an admin alert in 节点告警.
//
//   - Since = the refusal time (used_at), Detail = "owner_refused".
//   - It lasts TransferRefusedAlertFor (7 days) after the refusal.
//   - Admin only (ownerID ""); test nodes are left out like every admin
//     alert (the refusal itself is audited either way).
//   - TransferRefusedMailPass mails the administrators once per refusal
//     (instance id + refusal time), claimed in node_alert_xfer_mail before
//     sending; records older than 30 days are dropped.

import (
	"context"
	"database/sql"
	"strings"

	"openwises/platform/internal/nodeplace"
)

// KindTransferRefused is the alert kind of a refused node transfer ask.
const KindTransferRefused = "transfer_refused"

// TransferRefusedAlertFor is how long a refusal stays an alert.
const TransferRefusedAlertFor int64 = 7 * 86400

// TransferRefusedMailSchema records the admin mail of one refusal.
const TransferRefusedMailSchema = `CREATE TABLE IF NOT EXISTS node_alert_xfer_mail(instance_id TEXT PRIMARY KEY,refused_at INTEGER NOT NULL,state TEXT NOT NULL,attempts INTEGER NOT NULL,updated_at INTEGER NOT NULL)`

// transferRefusals maps instance -> its newest refusal within
// TransferRefusedAlertFor. A missing table reads as none.
func transferRefusals(db *sql.DB, now int64) map[string]failure {
	out := map[string]failure{}
	rows, err := db.Query(`SELECT instance_id,MAX(used_at) FROM node_transfer_confirms WHERE transfer_id='refused' AND used_at>? GROUP BY instance_id`, now-TransferRefusedAlertFor)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var iid string
		f := failure{code: "owner_refused"}
		if rows.Scan(&iid, &f.first) == nil {
			out[iid] = f
		}
	}
	return out
}

// TransferRefusedText is the bilingual alert line (en, zh).
func TransferRefusedText() (en, zh string) {
	return "The node owner refused a transfer request (「这不是我同意的」). Nothing changed on the node. Check who asked for the transfer and why.",
		"节点主人拒绝了转移请求（「这不是我同意的」），节点没有变化。请核实是谁、为什么发起这次转移。"
}

// TransferRefusedMail is the bilingual admin mail of one refusal.
func TransferRefusedMail(a Alert, adminOrigin string) (subject, body string) {
	zh, en := mailName(a)
	link := strings.TrimRight(adminOrigin, "/") + NodeDetailPath(a.InstanceID, "")
	at := Time(a.Since)
	subject = "OpenWises：节点 " + zh + " 的主人拒绝了转移 / OpenWises: owner of node " + en + " refused a transfer"
	body = "管理员你好，\n\n" +
		"节点 " + zh + " 的主人在 " + at + " 拒绝了一次节点转移请求（「这不是我同意的」），节点没有变化。\n" +
		"请核实是谁、为什么发起这次转移：" + link + "\n\n" +
		"Hello administrator,\n\n" +
		"The owner of node " + en + " refused a node transfer request at " + at + " (\"I did not agree to this\"). Nothing changed on the node.\n" +
		"Check who asked for the transfer and why: " + link + "\n\nOpenWises\n"
	return subject, body
}

// TransferRefusedMailPass runs the admin mail step (see the file comment)
// and returns the number of mails sent.
func TransferRefusedMailPass(db *sql.DB, now int64, adminOrigin string, recipients []string, send Sender) (int, error) {
	if _, err := db.Exec(TransferRefusedMailSchema); err != nil {
		return 0, err
	}
	if _, err := db.Exec(`DELETE FROM node_alert_xfer_mail WHERE refused_at<?`, now-30*86400); err != nil {
		return 0, err
	}
	if send == nil || len(recipients) == 0 {
		return 0, nil
	}
	alerts, err := Scan(db, now, "")
	if err != nil {
		return 0, err
	}
	tests := nodeplace.TestNodes(context.Background(), db)
	sent, tried := 0, 0
	for _, a := range alerts {
		if a.Kind != KindTransferRefused || tests[a.InstanceID] || now-a.Since > MailMaxAge {
			continue
		}
		if tried >= MailPerPass {
			break
		}
		claimed, err := claimStreak(db, "node_alert_xfer_mail", "refused_at", a.InstanceID, a.Since, now)
		if err != nil {
			return sent, err
		}
		if !claimed {
			continue
		}
		tried++
		a.NameZH, a.NameEN = NodeName(db, a.InstanceID, a.Hostname, now)
		subject, body := TransferRefusedMail(a, adminOrigin)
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
		if _, err := db.Exec(`UPDATE node_alert_xfer_mail SET state=?,updated_at=? WHERE instance_id=? AND refused_at=?`,
			state, now, a.InstanceID, a.Since); err != nil {
			return sent, err
		}
	}
	return sent, nil
}
