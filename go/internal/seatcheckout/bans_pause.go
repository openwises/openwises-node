package seatcheckout

// bans_pause.go — billing pause during a sharer's 「待审核暂停」 (-14b,
// coordinator decision 2026-11-23): every live paid seat subscription on
// the sharer's nodes gets Stripe pause_collection[behavior]=void (the
// node-suspension machinery: seat_collection_pause + processPauses), so
// no charge is taken while the hold is open. seat_ban_pause remembers
// which seats the ban paused and when.
//   - 误判 (lift, coordinator 11-23): the buyer gets back exactly the paid
//     time that was unused when the pause started, counted from the lift:
//     new period_end = lift + (period_end at pause − pause start), floored
//     at 0; a grant delivery (re)activates the seat on the node, also one
//     that lapsed during the hold; Stripe trial_end = the new end (proration
//     none), so billing resumes after those days and invoices voided
//     during the hold are never charged.
//   - wind-down: collection resumes and the no-renewal step
//     (cancel_at_period_end) runs as before; outcome "ended".
//   - permanent: live seats are cancelled now without refund.
// The buyer is mailed once at the pause and once at the outcome
// (BanPauseMails, worker).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// BanPauseSchema is the additive DDL (appended to Schema).
var BanPauseSchema = []string{
	`CREATE TABLE IF NOT EXISTS seat_ban_pause(seat_ref TEXT PRIMARY KEY,owner_uid TEXT NOT NULL,subscription_id TEXT NOT NULL,instance_id TEXT NOT NULL,
    paused_at INTEGER NOT NULL,pause_end INTEGER NOT NULL DEFAULT 0,resumed_at INTEGER NOT NULL DEFAULT 0,extend_seconds INTEGER NOT NULL DEFAULT 0,new_end INTEGER NOT NULL DEFAULT 0,
    trial_state TEXT NOT NULL DEFAULT '',trial_attempts INTEGER NOT NULL DEFAULT 0,outcome TEXT NOT NULL DEFAULT '',
    pause_mailed INTEGER NOT NULL DEFAULT 0,outcome_mailed INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS seat_ban_pause_owner ON seat_ban_pause(owner_uid,resumed_at)`,
}

func init() { Schema = append(Schema, BanPauseSchema...) }

// Ban pause outcomes.
const (
	BanOutcomeCleared = "cleared"
	BanOutcomeEnded   = "ended"
)

// TrialExtender is implemented by clients that can move a subscription's
// next charge (trial_end, proration none).
type TrialExtender interface {
	ExtendTrial(ctx context.Context, key, id string, trialEnd int64, idem string) error
}

// ExtendTrial posts trial_end=<ts>&proration_behavior=none.
func (h HTTPClient) ExtendTrial(ctx context.Context, key, id string, trialEnd int64, idem string) error {
	if !subIDRe.MatchString(id) {
		return errors.New("stripe: invalid subscription id")
	}
	form := url.Values{"trial_end": {strconv.FormatInt(trialEnd, 10)}, "proration_behavior": {"none"}}
	status, kind, err := h.call(ctx, key, http.MethodPost, "/v1/subscriptions/"+id, form, idem)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("stripe status %d %s", status, kind)
	}
	return nil
}

func banAudit(ctx context.Context, c *sql.Conn, action string, now int64) error {
	_, err := c.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "platform", action, now)
	return err
}

// PauseOwnerCollection voids collection on every live paid seat of
// owner's nodes. It returns how many seats it paused.
func (s *Service) PauseOwnerCollection(ctx context.Context, owner string) (int, error) {
	n := 0
	err := s.Run(true, func(c *sql.Conn) error {
		now := s.Now()
		rows, err := c.QueryContext(ctx, `SELECT seat_ref,subscription_id,instance_id,period_end FROM seat_subscriptions WHERE instance_id IN `+ownerNodes+` AND `+liveSeat+` AND subscription_id<>''
AND seat_ref NOT IN (SELECT seat_ref FROM seat_ban_pause WHERE resumed_at=0)`, owner)
		if err != nil {
			return err
		}
		type sub struct {
			seat, id, instance string
			end                int64
		}
		var subs []sub
		for rows.Next() {
			var x sub
			if err := rows.Scan(&x.seat, &x.id, &x.instance, &x.end); err != nil {
				rows.Close()
				return err
			}
			subs = append(subs, x)
		}
		rows.Close()
		for _, x := range subs {
			if _, err := c.ExecContext(ctx, `INSERT INTO seat_ban_pause(seat_ref,owner_uid,subscription_id,instance_id,paused_at,pause_end,updated) VALUES(?,?,?,?,?,?,?)
ON CONFLICT(seat_ref) DO UPDATE SET owner_uid=excluded.owner_uid,paused_at=excluded.paused_at,pause_end=excluded.pause_end,resumed_at=0,extend_seconds=0,new_end=0,trial_state='',trial_attempts=0,
outcome='',pause_mailed=0,outcome_mailed=0,updated=excluded.updated`, x.seat, owner, x.id, x.instance, now, x.end, now); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, `DELETE FROM seat_collection_pause WHERE seat_ref=?`, x.seat); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, `INSERT INTO seat_collection_pause(seat_ref,subscription_id,instance_id,want,applied,attempts,error,updated) VALUES(?,?,?,'pause',0,0,'',?)`, x.seat, x.id, x.instance, now); err != nil {
				return err
			}
			if err := banAudit(ctx, c, "ban.collection_paused:"+x.seat+":owner="+owner, now); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if _, err := s.processPauses(ctx); err != nil {
		s.logf("seatcheckout: ban pause: %v", err)
	}
	return n, nil
}

// ResumeOwnerCollection ends the ban pause of owner's seats with outcome
// (cleared: the paid period grows by the paused time; ended: no
// extension, the no-renewal / cancel step follows). Seats of a node that
// is also suspended stay paused for the suspension.
func (s *Service) ResumeOwnerCollection(ctx context.Context, owner, outcome string) (int, error) {
	n := 0
	err := s.Run(true, func(c *sql.Conn) error {
		now := s.Now()
		rows, err := c.QueryContext(ctx, `SELECT b.seat_ref,b.instance_id,b.paused_at,b.pause_end FROM seat_ban_pause b
WHERE b.owner_uid=? AND b.resumed_at=0`, owner)
		if err != nil {
			return err
		}
		type row struct {
			seat, instance string
			pausedAt, end  int64 // end = period_end when the pause started
		}
		var list []row
		for rows.Next() {
			var x row
			if err := rows.Scan(&x.seat, &x.instance, &x.pausedAt, &x.end); err != nil {
				rows.Close()
				return err
			}
			list = append(list, x)
		}
		rows.Close()
		for _, x := range list {
			// The paid days still unused when the pause started, given back
			// from the lift (floored at 0); billing resumes after them
			// (trial_end). Invoices voided during the hold are never charged.
			remaining := x.end - x.pausedAt
			if remaining < 0 {
				remaining = 0
			}
			newEnd, trial := int64(0), ""
			if outcome == BanOutcomeCleared && remaining > 0 {
				newEnd, trial = now+remaining, "pending"
				// A seat whose period lapsed during the hold is active again;
				// the grant delivery reactivates it on the node.
				if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET status='active',period_end=?,updated=? WHERE seat_ref=? AND revoked_at=0 AND status<>'revoked'`, newEnd, now, x.seat); err != nil {
					return err
				}
				if err := queueDelivery(ctx, c, deriveRef("ban-extend", x.seat+":"+strconv.FormatInt(newEnd, 10)), x.seat, x.instance, KindGrant, "", newEnd, now); err != nil {
					return err
				}
			}
			if _, err := c.ExecContext(ctx, `UPDATE seat_ban_pause SET resumed_at=?,extend_seconds=?,new_end=?,trial_state=?,outcome=?,updated=? WHERE seat_ref=?`,
				now, map[bool]int64{true: remaining, false: 0}[newEnd > 0], newEnd, trial, outcome, now, x.seat); err != nil {
				return err
			}
			var suspended int
			_ = c.QueryRowContext(ctx, `SELECT count(*) FROM node_suspensions WHERE instance_id=?`, x.instance).Scan(&suspended)
			if suspended == 0 {
				if _, err := c.ExecContext(ctx, `UPDATE seat_collection_pause SET want='resume',applied=0,attempts=0,error='',updated=? WHERE seat_ref=? AND want='pause'`, now, x.seat); err != nil {
					return err
				}
			}
			if err := banAudit(ctx, c, fmt.Sprintf("ban.collection_resumed:%s:%s:new_end=%d", x.seat, outcome, newEnd), now); err != nil {
				return err
			}
			n++
		}
		if outcome == BanOutcomeCleared {
			// Lift after a wind-down: buyers told "will not renew" get the
			// "renewals back on" mail (renewals resume in ResumeOwnerRenewals).
			if _, err := c.ExecContext(ctx, `UPDATE seat_ban_pause SET outcome=?,outcome_mailed=0,updated=? WHERE owner_uid=? AND outcome=? AND resumed_at>0
AND seat_ref IN (SELECT seat_ref FROM seat_subscriptions WHERE `+liveSeat+`)`, BanOutcomeCleared, now, owner, BanOutcomeEnded); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if _, err := s.ProcessActions(ctx); err != nil {
		s.logf("seatcheckout: ban resume: %v", err)
	}
	s.processTrials(ctx)
	return n, nil
}

// processTrials makes the pending trial_end calls (retried by the
// worker through BanPauseMails' pass).
func (s *Service) processTrials(ctx context.Context) {
	key, ok := LoadKey(s.Root)
	ext, can := s.client().(TrialExtender)
	if !ok || !can {
		return
	}
	type job struct {
		seat, sub string
		end, n    int64
	}
	var jobs []job
	_ = s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, `SELECT seat_ref,subscription_id,new_end,trial_attempts FROM seat_ban_pause WHERE trial_state='pending' AND trial_attempts<? LIMIT 50`, MaxActionAttempts)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var j job
			if rows.Scan(&j.seat, &j.sub, &j.end, &j.n) == nil {
				jobs = append(jobs, j)
			}
		}
		return rows.Err()
	})
	for _, j := range jobs {
		err := ext.ExtendTrial(ctx, key, j.sub, j.end, fmt.Sprintf("ow-ban-extend-%s-%d", j.seat, j.end))
		_ = s.Run(true, func(c *sql.Conn) error {
			now := s.Now()
			if err != nil {
				_, e := c.ExecContext(ctx, `UPDATE seat_ban_pause SET trial_attempts=trial_attempts+1,updated=? WHERE seat_ref=?`, now, j.seat)
				return e
			}
			if _, e := c.ExecContext(ctx, `UPDATE seat_ban_pause SET trial_state='done',updated=? WHERE seat_ref=?`, now, j.seat); e != nil {
				return e
			}
			return banAudit(ctx, c, "ban.renewal_moved:"+j.seat+":"+strconv.FormatInt(j.end, 10), now)
		})
	}
}

// CancelOwnerSeats ends every live seat of owner's nodes now without a
// refund (permanent step). Seats with a refund still in progress or
// failed (立即终止) are left for the administrator.
func (s *Service) CancelOwnerSeats(ctx context.Context, owner string) (int, error) {
	n := 0
	err := s.Run(true, func(c *sql.Conn) error {
		now := s.Now()
		refs, err := s.seatRefs(ctx, c, `SELECT seat_ref FROM seat_subscriptions WHERE instance_id IN `+ownerNodes+` AND `+liveSeat+`
AND seat_ref NOT IN (SELECT seat_ref FROM seat_refunds WHERE status IN ('creating','uncertain','failed'))`, owner)
		if err != nil {
			return err
		}
		for _, ref := range refs {
			o, err := loadOrder(ctx, c, `order_ref=?`, ref)
			if err != nil || o == nil {
				if err != nil {
					return err
				}
				continue
			}
			if err := revokeSeat(ctx, c, o, now); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='' WHERE seat_ref=? AND subscription_id=''`, ref); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, `UPDATE seat_ban_pause SET resumed_at=CASE WHEN resumed_at=0 THEN ? ELSE resumed_at END,outcome=?,updated=? WHERE seat_ref=? AND outcome IN ('','ended')`, now, BanOutcomeEnded, now, ref); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, `DELETE FROM seat_collection_pause WHERE seat_ref=?`, ref); err != nil {
				return err
			}
			if err := banAudit(ctx, c, "ban.seat_cancelled:"+ref+":owner="+owner+":no_refund", now); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return n, err
	}
	if _, err := s.ProcessActions(ctx); err != nil {
		s.logf("seatcheckout: ban cancel: %v", err)
	}
	return n, nil
}

// BanPauseMail is one buyer mail due (kind "paused" | "cleared" | "ended").
type BanPauseMail struct {
	Seat, Customer, Kind string
	NewEnd               int64
}

// BanPauseMailsDue lists the buyer mails not sent yet (≤ 100).
func (s *Service) BanPauseMailsDue(ctx context.Context) ([]BanPauseMail, error) {
	var out []BanPauseMail
	err := s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, `SELECT b.seat_ref,COALESCE(m.customer_id,''),b.pause_mailed,b.outcome,b.outcome_mailed,b.new_end FROM seat_ban_pause b
LEFT JOIN seat_market m ON m.seat_ref=b.seat_ref WHERE b.pause_mailed=0 OR (b.outcome<>'' AND b.outcome_mailed=0) ORDER BY b.updated LIMIT 100`)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var seat, cust, outcome string
			var pm, om, end int64
			if err := rows.Scan(&seat, &cust, &pm, &outcome, &om, &end); err != nil {
				return err
			}
			if pm == 0 {
				out = append(out, BanPauseMail{seat, cust, "paused", 0})
			}
			if outcome != "" && om == 0 {
				out = append(out, BanPauseMail{seat, cust, outcome, end})
			}
		}
		return rows.Err()
	})
	if err == nil {
		s.processTrials(ctx)
	}
	return out, err
}

// MarkBanPauseMail records one mail as sent (or as not deliverable).
func (s *Service) MarkBanPauseMail(ctx context.Context, seat, kind string) error {
	col := "outcome_mailed"
	if kind == "paused" {
		col = "pause_mailed"
	}
	return s.Run(true, func(c *sql.Conn) error {
		now := s.Now()
		if _, err := c.ExecContext(ctx, `UPDATE seat_ban_pause SET `+col+`=1,updated=? WHERE seat_ref=?`, now, seat); err != nil {
			return err
		}
		return banAudit(ctx, c, "ban.buyer_mail:"+seat+":"+kind, now)
	})
}

// BanPauseMailText is the buyer mail (中文 then English, plain text,
// neutral: no reason given).
func BanPauseMailText(kind, link, endDay string) (string, string) {
	switch kind {
	case "paused":
		return "OpenWises：你的席位续费暂停 / Your seat renewal is paused",
			"你好，\n\n你订阅的一个节点正在接受平台审核。审核期间不会向你收费，你的席位照常可用。\n\n查看我的席位：" + link +
				"\n\nOpenWises\n\n----\n\nHello,\n\nA node you subscribe to is under a platform review. You will not be charged during the review, and your seat keeps working.\n\nMy seats: " + link + "\n\nOpenWises\n"
	case BanOutcomeCleared:
		extra, extraEn := "", ""
		if endDay != "" {
			extra, extraEn = "暂停时尚未用完的已付天数从今天起重新计算，新的到期日："+endDay+"。", " The paid days you had left when the pause began now count from today; your seat runs until "+endDay+"."
		}
		return "OpenWises：席位续费已恢复 / Your seat renewal is back on",
			"你好，\n\n平台审核已结束，续费恢复正常。" + extra + "\n\n查看我的席位：" + link +
				"\n\nOpenWises\n\n----\n\nHello,\n\nThe platform review is over and renewals continue as before." + extraEn + "\n\nMy seats: " + link + "\n\nOpenWises\n"
	}
	return "OpenWises：席位将不再续费 / Your seat will not renew",
		"你好，\n\n你订阅的节点已停止接受订阅，你的席位不会再续费，也不会再向你收费。详情见我的席位：" + link +
			"\n\nOpenWises\n\n----\n\nHello,\n\nThe node you subscribe to no longer takes subscriptions. Your seat will not renew and you will not be charged again. Details in My seats: " + link + "\n\nOpenWises\n"
}
