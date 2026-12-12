package liveentry

// Q19/CW06 (issue #25): the runtime Cloudflare credential alert
// lifecycle. The startup scope check (hub.go) gates the scheduler; this
// pass, run by the worker on its own ticker, keeps checking the same
// in-memory credential the scheduler uses and owns the persistent
// cloudflare_scope runtime alert from then on:
//
//   - a failing check (invalid / expired / inactive token, missing
//     permission) opens or updates the alert; detail is the fixed
//     cfprovider.TokenCheck.AlertDetail format, never response text;
//   - a valid token expiring within 14 days opens token_expiring;
//   - a passing check clears it, except when this process started with
//     a failing token (scheduler built disabled): then the alert reads
//     restart_required until a restart re-runs the startup gate;
//   - an indeterminate check (network, 5xx, 429) changes nothing, until
//     cfprovider.CheckFailingAfter (3) consecutive passes had no verdict:
//     then, when no other alert is open, check_failing opens (counter in
//     cloudflare_check_state, reset by any verdict). 10502 "Too many
//     authentication failures" is a refusal (token_invalid), not "no
//     verdict": 2026-11-24..27 the rejected token was throttled, every
//     pass read as no verdict and no alert ever opened.
//
// Admin mail: each new alert detail is mailed once to the active admin
// accounts (plus OPENWISES_ALERT_EMAIL recipients), repeated every
// 24 h while it stays open, retried up to 3 times when sending fails,
// and a recovery mail follows when a mailed alert clears. The attempt
// is recorded in cloudflare_alert_mail before sending, so a crash never
// sends twice. Without configured mail nothing is sent or recorded.

import (
	"database/sql"
	"strings"
	"time"

	"openwises/platform/internal/cfprovider"
)

const (
	CFScopeAlertKey      = "cloudflare_scope"
	cfAlertRestartNeeded = "restart_required"
	cfMailRepeat         = int64(24 * 3600)
	cfMailMaxAttempts    = int64(3)
	cfMailStuckSending   = int64(3600)
	cfMailMaxRecipients  = 10
)

// CFTokenPassResult reports one pass (fixed codes only).
type CFTokenPassResult struct {
	// Checked is false when there is no provider (no credential file).
	Checked bool
	// Unavailable: no verdict this pass (alert state unchanged unless
	// this made Streak reach cfprovider.CheckFailingAfter).
	Unavailable bool
	// Streak is the number of consecutive no-verdict passes.
	Streak int64
	// Detail is the alert detail now open ("" = no alert).
	Detail string
	// Cleared is true when this pass removed an open alert.
	Cleared bool
	Mailed  int
}

// CFMail is the admin mail seam of the pass.
type CFMail struct {
	Ready bool
	Send  func(to, subject, body string) error
	// Extra recipients (OPENWISES_ALERT_EMAIL) besides admin accounts.
	Extra []string
	// AdminURL is the admin page linked from the mail.
	AdminURL string
}

// CloudflareTokenPass runs one check (see the file comment).
func (a *Assembly) CloudflareTokenPass(now time.Time, mail CFMail) (CFTokenPassResult, error) {
	if a == nil || a.Hub == nil || a.Hub.Provider == nil {
		return CFTokenPassResult{}, nil
	}
	return cfTokenPass(a.Accounts.DB(), a.Hub.Provider.CheckToken(), a.Hub.ScopeOK, now, mail)
}

func cfTokenPass(db *sql.DB, check cfprovider.TokenCheck, scopeOK bool, now time.Time, mail CFMail) (CFTokenPassResult, error) {
	res := CFTokenPassResult{Checked: true}
	current, err := readRuntimeAlert(db, CFScopeAlertKey)
	if err != nil {
		return res, err
	}
	if check.Problem == cfprovider.TokenCheckUnavailable {
		res.Unavailable, res.Detail = true, current
		streak, err := cfCheckStreak(db, now.Unix(), true)
		if err != nil {
			return res, err
		}
		res.Streak = streak
		if streak < cfprovider.CheckFailingAfter || (current != "" && current != cfprovider.TokenCheckFailing) {
			// No verdict yet, or a precise verdict alert stays open.
			return res, nil
		}
		res.Detail = cfprovider.TokenCheckFailing
		if current != res.Detail {
			if _, err := db.Exec(`INSERT INTO runtime_alerts(key,detail,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET detail=excluded.detail,updated_at=excluded.updated_at`,
				CFScopeAlertKey, res.Detail, now.Unix()); err != nil {
				return res, err
			}
		}
		n, err := cfAlertMail(db, res.Detail, now.Unix(), mail)
		res.Mailed = n
		return res, err
	}
	if _, err := cfCheckStreak(db, now.Unix(), false); err != nil {
		return res, err
	}
	detail := check.AlertDetail(now)
	if check.Problem == cfprovider.TokenOK && !scopeOK {
		detail = cfAlertRestartNeeded
		if check.ExpiringSoon(now) {
			detail += ";expires=" + time.Unix(check.ExpiresAt, 0).UTC().Format("2006-01-02")
		}
	}
	res.Detail = detail
	if detail == "" {
		if current != "" {
			if _, err := db.Exec(`DELETE FROM runtime_alerts WHERE key=?`, CFScopeAlertKey); err != nil {
				return res, err
			}
			res.Cleared = true
		}
	} else if detail != current {
		if _, err := db.Exec(`INSERT INTO runtime_alerts(key,detail,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET detail=excluded.detail,updated_at=excluded.updated_at`,
			CFScopeAlertKey, detail, now.Unix()); err != nil {
			return res, err
		}
	}
	n, err := cfAlertMail(db, detail, now.Unix(), mail)
	res.Mailed = n
	return res, err
}

// cfCheckStreak counts consecutive no-verdict passes: unavailable adds
// one and returns the new count, a verdict resets it to 0.
func cfCheckStreak(db *sql.DB, now int64, unavailable bool) (int64, error) {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS cloudflare_check_state(key TEXT PRIMARY KEY,unavailable INTEGER NOT NULL,since INTEGER NOT NULL,updated_at INTEGER NOT NULL)`); err != nil {
		return 0, err
	}
	if !unavailable {
		_, err := db.Exec(`DELETE FROM cloudflare_check_state WHERE key=?`, CFScopeAlertKey)
		return 0, err
	}
	if _, err := db.Exec(`INSERT INTO cloudflare_check_state(key,unavailable,since,updated_at) VALUES(?,1,?,?)
 ON CONFLICT(key) DO UPDATE SET unavailable=cloudflare_check_state.unavailable+1,updated_at=excluded.updated_at`, CFScopeAlertKey, now, now); err != nil {
		return 0, err
	}
	var n int64
	err := db.QueryRow(`SELECT unavailable FROM cloudflare_check_state WHERE key=?`, CFScopeAlertKey).Scan(&n)
	return n, err
}

func readRuntimeAlert(db *sql.DB, key string) (string, error) {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS runtime_alerts(key TEXT PRIMARY KEY,detail TEXT NOT NULL,updated_at INTEGER NOT NULL)`); err != nil {
		return "", err
	}
	var detail string
	err := db.QueryRow(`SELECT detail FROM runtime_alerts WHERE key=?`, key).Scan(&detail)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return detail, err
}

// cfAlertMail runs the admin mail step for the alert now open
// (detail, "" when none).
func cfAlertMail(db *sql.DB, detail string, now int64, mail CFMail) (int, error) {
	if !mail.Ready || mail.Send == nil {
		return 0, nil
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS cloudflare_alert_mail(key TEXT PRIMARY KEY,detail TEXT NOT NULL,state TEXT NOT NULL,attempts INTEGER NOT NULL,sent_at INTEGER NOT NULL,updated_at INTEGER NOT NULL)`); err != nil {
		return 0, err
	}
	var rowDetail, state string
	var attempts, sentAt, updatedAt int64
	err := db.QueryRow(`SELECT detail,state,attempts,sent_at,updated_at FROM cloudflare_alert_mail WHERE key=?`, CFScopeAlertKey).
		Scan(&rowDetail, &state, &attempts, &sentAt, &updatedAt)
	have := err == nil
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	if detail == "" {
		if !have {
			return 0, nil
		}
		// Recovery: forget the record first (one recovery mail at most).
		if _, err := db.Exec(`DELETE FROM cloudflare_alert_mail WHERE key=?`, CFScopeAlertKey); err != nil {
			return 0, err
		}
		if state != "sent" && sentAt == 0 {
			return 0, nil
		}
		subject, body := cfRecoveryMail(mail.AdminURL)
		return sendAdmins(db, mail, subject, body), nil
	}
	var claim sql.Result
	switch {
	case !have:
		claim, err = db.Exec(`INSERT INTO cloudflare_alert_mail(key,detail,state,attempts,sent_at,updated_at) VALUES(?,?,'sending',1,0,?) ON CONFLICT(key) DO NOTHING`,
			CFScopeAlertKey, detail, now)
	case rowDetail != detail:
		claim, err = db.Exec(`UPDATE cloudflare_alert_mail SET detail=?,state='sending',attempts=1,sent_at=0,updated_at=? WHERE key=? AND detail=?`,
			detail, now, CFScopeAlertKey, rowDetail)
	case state == "sent" && now-sentAt >= cfMailRepeat:
		claim, err = db.Exec(`UPDATE cloudflare_alert_mail SET state='sending',attempts=1,updated_at=? WHERE key=? AND state='sent' AND sent_at=?`,
			now, CFScopeAlertKey, sentAt)
	case (state == "failed" || (state == "sending" && now-updatedAt >= cfMailStuckSending)) && attempts < cfMailMaxAttempts:
		claim, err = db.Exec(`UPDATE cloudflare_alert_mail SET state='sending',attempts=attempts+1,updated_at=? WHERE key=? AND state=? AND attempts=?`,
			now, CFScopeAlertKey, state, attempts)
	case state == "failed" && attempts >= cfMailMaxAttempts && now-updatedAt >= cfMailRepeat:
		claim, err = db.Exec(`UPDATE cloudflare_alert_mail SET state='sending',attempts=1,updated_at=? WHERE key=? AND state='failed' AND attempts=?`,
			now, CFScopeAlertKey, attempts)
	default:
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if n, err := claim.RowsAffected(); err != nil || n != 1 {
		return 0, err
	}
	subject, body := cfAlertMailText(detail, mail.AdminURL)
	sent := sendAdmins(db, mail, subject, body)
	if sent > 0 {
		_, err = db.Exec(`UPDATE cloudflare_alert_mail SET state='sent',sent_at=?,updated_at=? WHERE key=?`, now, now, CFScopeAlertKey)
	} else {
		_, err = db.Exec(`UPDATE cloudflare_alert_mail SET state='failed',updated_at=? WHERE key=?`, now, CFScopeAlertKey)
	}
	return sent, err
}

// adminRecipients: enabled admin accounts with an address, then the
// extra recipients; de-duplicated, at most cfMailMaxRecipients.
func adminRecipients(db *sql.DB, extra []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(addr string) {
		addr = strings.TrimSpace(addr)
		key := strings.ToLower(addr)
		if len(out) >= cfMailMaxRecipients || addr == "" || len(addr) > 254 || !strings.Contains(addr, "@") ||
			strings.ContainsAny(addr, "\r\n ,;<>") || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, addr)
	}
	if rows, err := db.Query(`SELECT COALESCE(email,'') FROM accounts WHERE role='admin' AND COALESCE(disabled,0)=0 ORDER BY id`); err == nil {
		for rows.Next() {
			var e string
			if rows.Scan(&e) == nil {
				add(e)
			}
		}
		rows.Close()
	}
	for _, e := range extra {
		add(e)
	}
	return out
}

// AdminRecipients is adminRecipients for other admin mails (node task
// alerts, websiteapp).
func AdminRecipients(db *sql.DB, extra []string) []string { return adminRecipients(db, extra) }

func sendAdmins(db *sql.DB, mail CFMail, subject, body string) int {
	sent := 0
	for _, to := range adminRecipients(db, mail.Extra) {
		if mail.Send(to, subject, body) == nil {
			sent++
		}
	}
	return sent
}

func cfAlertMailText(detail, adminURL string) (subject, body string) {
	en, zh := cfprovider.DescribeAlert(detail)
	problem, _, _ := cfprovider.ParseAlertDetail(detail)
	subject = "OpenWises：Cloudflare 令牌告警 / OpenWises: Cloudflare token alert - " + problem
	body = "管理员你好，\n\n" + zh + "\n\n告警页面：" + adminURL + "\n告警代码：" + detail +
		"\n此告警在问题解决前每 24 小时提醒一次。\n\nOpenWises\n\n----\n\nHello administrator,\n\n" + en +
		"\n\nAlert page: " + adminURL + "\nAlert code: " + detail +
		"\nYou are reminded every 24 hours until it is resolved.\n\nOpenWises\n"
	return subject, body
}

func cfRecoveryMail(adminURL string) (subject, body string) {
	subject = "OpenWises：Cloudflare 令牌已恢复 / OpenWises: Cloudflare token check passes again"
	body = "管理员你好，\n\nCloudflare API 令牌检查已通过，告警已关闭。\n告警页面：" + adminURL +
		"\n\nOpenWises\n\n----\n\nHello administrator,\n\nThe Cloudflare API token check passes again; the alert is closed.\nAlert page: " + adminURL +
		"\n\nOpenWises\n"
	return subject, body
}
