package nodealerts

// SEAT_ISO (node 1.0.19, 2026-11-27): a node whose seat guard reports
// seat isolation as partly degraded (cap seat_iso_degraded, nodeconfig
// seat_iso.go) is an admin alert in 节点告警.
//
//   - Since = the start of the degraded episode (node_seat_iso.since),
//     Detail = the reported codes, comma-separated ("" when none came).
//   - One alert per node while it stays degraded; it clears when the
//     node reports seat_iso_ok again (or stops reporting either cap). A
//     later ok→degraded regression is a new episode (new since).
//   - Admin only: Scan raises it for the administrators' view
//     (ownerID ""); test nodes are left out like every admin alert.
//   - SeatIsoMailPass mails the administrators once per episode
//     (instance id + since), claimed in node_alert_seatiso_mail before
//     sending; the record goes when the episode ends, which re-arms the
//     next one. Episodes older than MailMaxAge are never mailed.

import (
	"context"
	"database/sql"
	"net/url"
	"strings"

	"openwises/platform/internal/nodeplace"
)

// KindSeatIso is the alert kind of degraded seat isolation.
const KindSeatIso = "seat_iso_degraded"

// SeatIsoMailSchema records the admin mail of one degraded episode.
const SeatIsoMailSchema = `CREATE TABLE IF NOT EXISTS node_alert_seatiso_mail(instance_id TEXT PRIMARY KEY,degraded_since INTEGER NOT NULL,state TEXT NOT NULL,attempts INTEGER NOT NULL,updated_at INTEGER NOT NULL)`

// seatIsoDegraded maps instance -> (codes, since). A missing table reads
// as none.
func seatIsoDegraded(db *sql.DB) map[string]failure {
	out := map[string]failure{}
	rows, err := db.Query(`SELECT instance_id,codes,since FROM node_seat_iso WHERE result='degraded' AND since>0`)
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

// validSeatIsoDetail: "" or comma-separated [a-z0-9_]{1,40} codes.
func validSeatIsoDetail(d string) bool {
	if d == "" {
		return true
	}
	for _, c := range strings.Split(d, ",") {
		if len(c) == 0 || len(c) > 40 {
			return false
		}
		for _, r := range c {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
				return false
			}
		}
	}
	return true
}

// NodeDetailPath is the admin node detail page of one node.
func NodeDetailPath(instanceID, lang string) string {
	v := url.Values{"instance_id": {instanceID}}
	if lang != "" {
		v.Set("lang", lang)
	}
	return "/admin/nodes/detail?" + v.Encode()
}

// SeatIsoText is the bilingual alert line (en, zh).
func SeatIsoText() (en, zh string) {
	return "Isolation: partly degraded. Some seat isolation steps could not apply on this node; seats may see more of the machine than they should. Check the codes, then the node's system.",
		"隔离：部分降级。此节点有部分席位隔离措施未生效，席位可能看到超出范围的内容。请查看代码后检查节点系统。"
}

// SeatIsoMail is the bilingual admin mail of one degraded episode.
func SeatIsoMail(a Alert, adminOrigin string) (subject, body string) {
	zh, en := mailName(a)
	link := strings.TrimRight(adminOrigin, "/") + NodeDetailPath(a.InstanceID, "")
	since := Time(a.Since)
	codes := a.Detail
	if codes == "" {
		codes = "—"
	}
	subject = "OpenWises：节点 " + zh + " 席位隔离部分降级 / OpenWises: node " + en + " seat isolation partly degraded"
	body = "管理员你好，\n\n" +
		"节点 " + zh + " 自 " + since + " 起报告席位隔离部分降级（代码：" + codes + "）。\n" +
		"请在节点详情页查看：" + link + "\n" +
		"同一次降级只提醒一次；节点恢复正常后告警自动关闭。\n\n" +
		"Hello administrator,\n\n" +
		"Node " + en + " reports seat isolation as partly degraded since " + since + " (codes: " + codes + ").\n" +
		"See the node detail page: " + link + "\n" +
		"You get one mail per episode; the alert clears once the node reports isolation OK again.\n\nOpenWises\n"
	return subject, body
}

// SeatIsoMailPass runs the admin mail step (see the file comment) and
// returns the number of mails sent. Without a sender or recipients it
// only re-arms ended episodes.
func SeatIsoMailPass(db *sql.DB, now int64, adminOrigin string, recipients []string, send Sender) (int, error) {
	if _, err := db.Exec(SeatIsoMailSchema); err != nil {
		return 0, err
	}
	// An episode that ended (ok again, row gone) or restarted re-arms.
	if _, err := db.Exec(`DELETE FROM node_alert_seatiso_mail WHERE NOT EXISTS(SELECT 1 FROM node_seat_iso s
 WHERE s.instance_id=node_alert_seatiso_mail.instance_id AND s.result='degraded' AND s.since=node_alert_seatiso_mail.degraded_since)`); err != nil {
		if !missingTable(err) {
			return 0, err
		}
		// No seat isolation table yet: nothing is degraded.
		_, err = db.Exec(`DELETE FROM node_alert_seatiso_mail`)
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
		if a.Kind != KindSeatIso || tests[a.InstanceID] || now-a.Since > MailMaxAge {
			continue
		}
		if tried >= MailPerPass {
			break
		}
		claimed, err := claimStreak(db, "node_alert_seatiso_mail", "degraded_since", a.InstanceID, a.Since, now)
		if err != nil {
			return sent, err
		}
		if !claimed {
			continue
		}
		tried++
		a.NameZH, a.NameEN = NodeName(db, a.InstanceID, a.Hostname, now)
		subject, body := SeatIsoMail(a, adminOrigin)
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
		if _, err := db.Exec(`UPDATE node_alert_seatiso_mail SET state=?,updated_at=? WHERE instance_id=? AND degraded_since=?`,
			state, now, a.InstanceID, a.Since); err != nil {
			return sent, err
		}
	}
	return sent, nil
}
