package seatcheckout

// lifecycle.go — seat expiry handling (owner decision 2026-11-12,
// 「按建议」).
//
//  1. Seats auto-renew (Stripe subscription). A failed renewal payment
//     (invoice.payment_failed on a seat that was paid before) starts a
//     GraceSeconds grace period while Stripe retries: the service keeps
//     working (a grace delivery moves the node's access end to the
//     grace end), and the buyer is told 「续费失败，请更新付款方式」 by
//     mail and on every status the desktop app and the pages read, with
//     a link to update the payment method (「我的席位」 → Stripe customer
//     portal, or the failed invoice's Stripe payment page).
//  2. Real expiry: the grace period ended without a paid invoice, or the
//     subscription ended (renewal cancelled, Stripe gave up). The node
//     stops API, chat, SSH and the IDE at its access end (it already
//     does at users.expires_at), locks the Linux account and keeps the
//     files RetentionSeconds (30 days). Reminder mails 「即将删除」 go out
//     on day RemindFirstDay (23) and RemindLastDay (29) after expiry; on
//     day 30 the node deletes the workspace (its own job) and the centre
//     cancels a Stripe subscription that is still open, so nothing is
//     charged for a deleted seat. A paid invoice within the 30 days
//     brings everything back (same key, same files): grant delivery.
//  3. Refund / lost dispute: revoked now (revokeSeat, unchanged); files
//     kept 30 days with the same reminders and deletion.
//
// Wire compatibility. The agent between centre and node accepts only
// the delivery kinds grant | revoke | cancel_renewal with a fixed key
// set, so a grace delivery travels as kind "grant" with price_minor 0
// (a real grant always carries the plan's price, which is > 0: free
// plans are not sold through the platform) and period_end = the grace
// end. seat_deliveries.kind stores it as KindGrace. A node that does
// not know the convention records a zero-amount platform order and
// extends the active user to the grace end, which is the intended
// effect.
//
// Status for apps (desktop API, 「我的席位」): Lifecycle below. States:
// pending (not paid yet) | active | grace | expired | revoked.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/nodepath"
	"openwises/platform/internal/nodeplace"
)

// Timing (seconds / days).
const (
	GraceSeconds     = 3 * 86400
	RetentionSeconds = 30 * 86400
	RemindFirstDay   = 23
	RemindLastDay    = 29
	// LapseSeconds (-15a): a seat whose renewal was stopped lapses this
	// long after its period end (Stripe's subscription.deleted may come
	// late); then the expiry flow below runs as for any ended seat.
	LapseSeconds = 2 * 3600
)

// CancelRemindDays (-15a): a seat whose renewal is stopped
// (cancel_at_period_end, "canceled_pending") gets one mail when 7, 3 and
// 1 days are left; nothing is held or changed by the reminder.
var CancelRemindDays = []int64{7, 3, 1}

// KindGrace is the stored kind of a grace delivery (sent as "grant"
// with price_minor 0, see the package note above).
const KindGrace = "grace"

// Lifecycle states.
const (
	LifePending = "pending"
	LifeActive  = "active"
	LifeGrace   = "grace"
	LifeExpired = "expired"
	LifeRevoked = "revoked"
)

// LifecycleSchema is the additive DDL (applied with Schema).
var LifecycleSchema = []string{
	// One row per seat that ever failed a renewal payment or whose
	// Stripe customer is known. grace_until 0 = no grace running.
	// pay_url is the failed invoice's Stripe payment page.
	`CREATE TABLE IF NOT EXISTS seat_lifecycle(seat_ref TEXT PRIMARY KEY,customer TEXT NOT NULL DEFAULT '',grace_until INTEGER NOT NULL DEFAULT 0,
    grace_invoice TEXT NOT NULL DEFAULT '',pay_url TEXT NOT NULL DEFAULT '',updated INTEGER NOT NULL)`,
	// Mails and the day-30 step, claimed before acting (at most once per
	// seat, kind and cause). state: sending | sent | failed | done |
	// skipped.
	`CREATE TABLE IF NOT EXISTS seat_notices(seat_ref TEXT NOT NULL,kind TEXT NOT NULL,cause TEXT NOT NULL,state TEXT NOT NULL,
    created INTEGER NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(seat_ref,kind,cause))`,
}

func init() { Schema = append(Schema, LifecycleSchema...) }

// Lifecycle is the expiry view of one seat.
type Lifecycle struct {
	State string
	// GraceUntil: end of the running grace period (state grace).
	GraceUntil int64
	// ExpiredAt: when access ended (states expired / revoked).
	ExpiredAt int64
	// DeleteAt: when the node deletes the workspace files and account
	// (ExpiredAt + RetentionSeconds).
	DeleteAt int64
	// FilesDeleted: DeleteAt has passed.
	FilesDeleted bool
}

// ComputeLifecycle derives the lifecycle from the stored seat fields.
// status is seat_subscriptions.status ("" = no subscription row yet).
func ComputeLifecycle(status string, periodEnd, cancelAtPeriodEnd, revokedAt, graceUntil, now int64) Lifecycle {
	var l Lifecycle
	ended := func(at int64) {
		l.ExpiredAt = at
		l.DeleteAt = at + RetentionSeconds
		l.FilesDeleted = now >= l.DeleteAt
	}
	switch status {
	case "", "incomplete":
		// Not paid yet (checkout open, first payment processing).
		l.State = LifePending
		return l
	case "incomplete_expired":
		// The first payment never completed: no service was given.
		l.State = LifeExpired
		return l
	case "revoked":
		l.State = LifeRevoked
		at := revokedAt
		if at == 0 {
			at = now
		}
		ended(at)
	case "past_due", "unpaid":
		g := graceUntil
		if g == 0 {
			g = periodEnd + GraceSeconds
		}
		if now < g {
			l.State, l.GraceUntil = LifeGrace, g
			return l
		}
		l.State = LifeExpired
		ended(g)
	case "canceled", "paused":
		end := max(periodEnd, graceUntil)
		if end > now {
			l.State = LifeActive
			if graceUntil > now && graceUntil >= periodEnd {
				l.State, l.GraceUntil = LifeGrace, graceUntil
			}
			return l
		}
		l.State = LifeExpired
		ended(end)
	default: // active, trialing
		l.State = LifeActive
		if periodEnd > 0 && periodEnd+LapseSeconds <= now && cancelAtPeriodEnd == 1 {
			// The renewal was stopped and the period is over (plus
			// LapseSeconds); Stripe's subscription.deleted may still be
			// on its way.
			l.State = LifeExpired
			ended(periodEnd)
		}
	}
	return l
}

// seatLifecycleRow reads one seat's lifecycle row (zero values when
// absent or the table is missing).
func seatLifecycleRow(ctx context.Context, c *sql.Conn, seat string) (customer string, grace int64, invoice, payURL string, err error) {
	err = c.QueryRowContext(ctx, `SELECT customer,grace_until,grace_invoice,pay_url FROM seat_lifecycle WHERE seat_ref=?`, seat).Scan(&customer, &grace, &invoice, &payURL)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return "", 0, "", "", nil
	}
	return
}

func ensureLifecycle(ctx context.Context, c *sql.Conn, seat string, now int64) error {
	_, err := c.ExecContext(ctx, `INSERT OR IGNORE INTO seat_lifecycle(seat_ref,updated) VALUES(?,?)`, seat, now)
	return err
}

var (
	customerIDRe = regexp.MustCompile(`^cus_[A-Za-z0-9]{6,250}$`)
	payURLRe     = regexp.MustCompile(`^https://(invoice|pay)\.stripe\.com/[A-Za-z0-9_./?=&%-]{1,1000}$`)
)

// recordCustomer stores the Stripe customer of a seat (for the
// customer portal link); invalid or empty ids are ignored.
func recordCustomer(ctx context.Context, c *sql.Conn, seat, customer string, now int64) error {
	if !customerIDRe.MatchString(customer) {
		return nil
	}
	if err := ensureLifecycle(ctx, c, seat, now); err != nil {
		return err
	}
	_, err := c.ExecContext(ctx, `UPDATE seat_lifecycle SET customer=?,updated=? WHERE seat_ref=? AND customer<>?`, customer, now, seat, customer)
	return err
}

// startGrace runs inside the invoice.payment_failed transaction: the
// first failure of a renewal starts the grace period (later retries of
// the same cycle do not extend it) and queues the grace delivery.
func startGrace(ctx context.Context, c *sql.Conn, o *Order, invoice, payURL string, now int64) (bool, error) {
	var status string
	var periodEnd int64
	err := c.QueryRowContext(ctx, `SELECT status,period_end FROM seat_subscriptions WHERE seat_ref=?`, o.Ref).Scan(&status, &periodEnd)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // never paid: no seat to keep alive
	}
	if err != nil {
		return false, err
	}
	if status == "revoked" || status == "canceled" || periodEnd == 0 {
		return false, nil
	}
	if !payURLRe.MatchString(payURL) {
		payURL = ""
	}
	if err := ensureLifecycle(ctx, c, o.Ref, now); err != nil {
		return false, err
	}
	var grace int64
	if err := c.QueryRowContext(ctx, `SELECT grace_until FROM seat_lifecycle WHERE seat_ref=?`, o.Ref).Scan(&grace); err != nil {
		return false, err
	}
	started := false
	if grace == 0 {
		// The grace period counts from the failure (or from the paid
		// period end when Stripe reports the failure early).
		grace = max(now, periodEnd) + GraceSeconds
		started = true
	}
	if _, err := c.ExecContext(ctx, `UPDATE seat_lifecycle SET grace_until=?,grace_invoice=?,pay_url=CASE WHEN ?<>'' THEN ? ELSE pay_url END,updated=? WHERE seat_ref=?`,
		grace, invoice, payURL, payURL, now, o.Ref); err != nil {
		return false, err
	}
	if started {
		if err := queueDelivery(ctx, c, deriveRef("grace", o.Ref+":"+strconv.FormatInt(grace, 10)), o.Ref, o.InstanceID, KindGrace, invoice, grace, now); err != nil {
			return false, err
		}
	}
	return started, nil
}

// endGrace clears a running grace period (a paid invoice).
func endGrace(ctx context.Context, c *sql.Conn, seat string, now int64) error {
	_, err := c.ExecContext(ctx, `UPDATE seat_lifecycle SET grace_until=0,grace_invoice='',pay_url='',updated=? WHERE seat_ref=? AND grace_until<>0`, now, seat)
	if err != nil && missingTable(err) {
		return nil
	}
	return err
}

// ---------------------------------------------------------------- mail

// Notice kinds (seat_notices.kind).
const (
	NoticeCancelPending = "cancel_pending"
	NoticePaymentFailed = "payment_failed"
	NoticeDeleteFirst   = "delete_d23"
	NoticeDeleteLast    = "delete_d29"
	NoticePurge         = "purge_d30"
)

// Contact returns the e-mail of a centre customer ("" = none).
type Contact func(customerID string) string

// Sender delivers one plain-text mail.
type Sender func(to, subject, body string) error

// LifecycleOptions configure one LifecyclePass.
type LifecycleOptions struct {
	// Send and Contact deliver the buyer mails; nil Send = no mail
	// (nothing is claimed, so the mails go out once mail works).
	Send    Sender
	Contact Contact
	// DryRun reports what the pass would do and changes nothing.
	DryRun bool
}

// LifecycleAction is one step a pass took (or would take).
type LifecycleAction struct {
	Seat, Kind, State string
}

// LifecycleResult summarises a pass.
type LifecycleResult struct {
	Actions []LifecycleAction
}

// Count returns how many actions of kind ended in state ("" = any).
func (r LifecycleResult) Count(kind, state string) int {
	n := 0
	for _, a := range r.Actions {
		if (kind == "" || a.Kind == kind) && (state == "" || a.State == state) {
			n++
		}
	}
	return n
}

type lifeSeat struct {
	ref, instance, customer, status, plan, sub, pending, reason string
	periodEnd, cape, revokedAt, grace                           int64
	lc                                                          Lifecycle
}

// MaxLifecycleMails bounds the mails of one pass.
const MaxLifecycleMails = 50

// LifecyclePass (worker ticker, after HealthPass) sends the buyer mails
// (payment failed, deletion reminders on day 23 and 29) of main-site
// seats and runs the centre's day-30 step for every seat: a Stripe
// subscription still open is cancelled now (nothing is charged for a
// deleted seat) and the step is audited. Every step is claimed in
// seat_notices first, so a repeated pass never mails or acts twice.
func (s *Service) LifecyclePass(ctx context.Context, opt LifecycleOptions) (LifecycleResult, error) {
	var res LifecycleResult
	now := s.Now()
	var seats []lifeSeat
	err := s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, `SELECT s.seat_ref,s.instance_id,COALESCE(m.customer_id,''),s.status,o.plan_name,s.subscription_id,s.pending_action,
s.period_end,s.cancel_at_period_end,s.revoked_at,COALESCE(l.grace_until,0),s.cancel_reason
FROM seat_subscriptions s JOIN seat_orders o ON o.order_ref=s.seat_ref LEFT JOIN seat_market m ON m.seat_ref=s.seat_ref
LEFT JOIN seat_lifecycle l ON l.seat_ref=s.seat_ref
WHERE s.status IN ('past_due','unpaid','canceled','paused','revoked','incomplete_expired') OR (s.cancel_at_period_end=1 AND s.period_end<=?)
OR (s.cancel_reason=? AND s.period_end>?)
OR (s.cancel_at_period_end=1 AND s.period_end>? AND s.period_end<=?)
ORDER BY s.seat_ref`, now, ReasonPricingChanged, now, now, now+CancelRemindDays[0]*86400)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x lifeSeat
			if err := rows.Scan(&x.ref, &x.instance, &x.customer, &x.status, &x.plan, &x.sub, &x.pending, &x.periodEnd, &x.cape, &x.revokedAt, &x.grace, &x.reason); err != nil {
				return err
			}
			x.lc = ComputeLifecycle(x.status, x.periodEnd, x.cape, x.revokedAt, x.grace, now)
			seats = append(seats, x)
		}
		return rows.Err()
	})
	if err != nil {
		return res, err
	}
	mails := 0
	queued := false
	for i := range seats {
		x := &seats[i]
		type step struct{ kind, cause string }
		var steps []step
		if x.reason == ReasonPricingChanged && x.lc.State == LifeActive {
			steps = append(steps, step{NoticePricingChanged, "buyer_pays_v1"})
		}
		if d := cancelRemindDay(x, now); d > 0 {
			steps = append(steps, step{NoticeCancelPending, strconv.FormatInt(x.periodEnd, 10) + ":" + strconv.FormatInt(d, 10)})
		}
		switch x.lc.State {
		case LifeGrace:
			steps = append(steps, step{NoticePaymentFailed, strconv.FormatInt(x.lc.GraceUntil, 10)})
		case LifeExpired, LifeRevoked:
			if x.lc.ExpiredAt == 0 {
				break
			}
			cause := strconv.FormatInt(x.lc.ExpiredAt, 10)
			day := (now - x.lc.ExpiredAt) / 86400
			switch {
			case x.lc.FilesDeleted:
				steps = append(steps, step{NoticePurge, cause})
			case day >= RemindLastDay:
				steps = append(steps, step{NoticeDeleteLast, cause})
			case day >= RemindFirstDay:
				steps = append(steps, step{NoticeDeleteFirst, cause})
			}
		}
		for _, st := range steps {
			if st.kind == NoticePurge {
				state, q, err := s.purgeStep(ctx, x, st.cause, now, opt.DryRun)
				if err != nil {
					return res, err
				}
				queued = queued || q
				if state != "" {
					res.Actions = append(res.Actions, LifecycleAction{x.ref, st.kind, state})
				}
				continue
			}
			if x.customer == "" || opt.Send == nil || opt.Contact == nil || mails >= MaxLifecycleMails {
				continue
			}
			to := opt.Contact(x.customer)
			if to == "" {
				continue
			}
			claimed, err := s.claimNotice(ctx, x.ref, st.kind, st.cause, now, opt.DryRun)
			if err != nil {
				return res, err
			}
			if !claimed {
				continue
			}
			if opt.DryRun {
				res.Actions = append(res.Actions, LifecycleAction{x.ref, st.kind, "would_send"})
				continue
			}
			mails++
			node := s.MailNodeOf(ctx, x.instance)
			lc := x.lc
			if st.kind == NoticePricingChanged {
				lc.ExpiredAt = x.periodEnd // the seat runs to the end of its paid period
			}
			if st.kind == NoticeCancelPending {
				lc.ExpiredAt = x.periodEnd
			}
			subject, body := LifecycleMail(st.kind, x.plan, node, lc, s.Origin)
			if st.kind == NoticeCancelPending && x.reason == ReasonCryptoOnePeriod {
				// -15y: a crypto seat never renews by itself; the
				// reminder links to the pay-again page.
				subject, body = CryptoRenewMail(x.plan, node, x.periodEnd, CryptoRenewURL(s.Origin, x.ref))
			}
			state := "sent"
			if err := opt.Send(to, subject, body); err != nil {
				state = "failed"
				s.logf("seatcheckout: lifecycle mail %s for %s failed", st.kind, x.ref)
			}
			if err := s.Run(true, func(c *sql.Conn) error {
				_, err := c.ExecContext(ctx, `UPDATE seat_notices SET state=?,updated=? WHERE seat_ref=? AND kind=? AND cause=?`, state, now, x.ref, st.kind, st.cause)
				return err
			}); err != nil {
				return res, err
			}
			res.Actions = append(res.Actions, LifecycleAction{x.ref, st.kind, state})
		}
	}
	if queued && !opt.DryRun {
		if _, err := s.ProcessActions(ctx); err != nil {
			s.logf("seatcheckout: lifecycle Stripe actions: %v", err)
		}
	}
	return res, nil
}

// cancelRemindDay is the reminder due for a seat whose renewal is
// stopped: the smallest of CancelRemindDays (7, 3, 1) whose moment has
// come, 0 when none is due. Only the latest one is sent: a seat that
// stopped renewing 2 days before its end gets the 3-day mail, then the
// 1-day mail. Pricing-change seats get their own mail instead.
func cancelRemindDay(x *lifeSeat, now int64) int64 {
	if x.cape != 1 || x.lc.State != LifeActive || x.periodEnd <= now || x.reason == ReasonPricingChanged {
		return 0
	}
	due := int64(0)
	for _, d := range CancelRemindDays {
		if now >= x.periodEnd-d*86400 {
			due = d
		}
	}
	return due
}

// claimNotice records (seat, kind, cause) as being sent; false when it
// already was (or, in a dry run, would have been).
func (s *Service) claimNotice(ctx context.Context, seat, kind, cause string, now int64, dry bool) (bool, error) {
	claimed := false
	err := s.Run(!dry, func(c *sql.Conn) error {
		var n int
		if err := c.QueryRowContext(ctx, `SELECT count(*) FROM seat_notices WHERE seat_ref=? AND kind=? AND cause=?`, seat, kind, cause).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		claimed = true
		if dry {
			return nil
		}
		_, err := c.ExecContext(ctx, `INSERT INTO seat_notices(seat_ref,kind,cause,state,created,updated) VALUES(?,?,?,'sending',?,?)`, seat, kind, cause, now, now)
		return err
	})
	return claimed, err
}

// purgeStep is the centre's day-30 step of one seat: audit once and
// cancel a Stripe subscription that is still open. It returns the
// recorded state ("" = already done) and whether a Stripe call was
// queued.
func (s *Service) purgeStep(ctx context.Context, x *lifeSeat, cause string, now int64, dry bool) (string, bool, error) {
	claimed, err := s.claimNotice(ctx, x.ref, NoticePurge, cause, now, dry)
	if err != nil || !claimed {
		return "", false, err
	}
	// A revoked seat had its subscription cancelled by the revoke.
	open := x.status != "canceled" && x.status != "revoked" && x.status != "incomplete_expired" && x.sub != "" && x.pending != "cancel_now"
	if dry {
		if open {
			return "would_cancel", false, nil
		}
		return "would_record", false, nil
	}
	err = s.Run(true, func(c *sql.Conn) error {
		if open {
			if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='cancel_now',cancel_reason=CASE WHEN cancel_reason='' THEN 'expired' ELSE cancel_reason END,
action_attempts=0,updated=? WHERE seat_ref=?`, now, x.ref); err != nil {
				return err
			}
		}
		if _, err := c.ExecContext(ctx, `UPDATE seat_notices SET state='done',updated=? WHERE seat_ref=? AND kind=? AND cause=?`, now, x.ref, NoticePurge, cause); err != nil {
			return err
		}
		owner := x.customer
		if owner == "" {
			owner = "seat"
		}
		_, err := c.ExecContext(ctx, `INSERT INTO auth_audit VALUES(?,?,?)`, owner, "seat.files_deleted_day30:"+x.ref, now)
		if err != nil && missingTable(err) {
			return nil
		}
		return err
	})
	if err != nil {
		return "", false, err
	}
	s.logf("seatcheckout: seat %s passed the 30-day retention (workspace deleted on the node)", x.ref)
	return "done", open, nil
}

// MailNode names a node in a buyer mail (-15x: never the host): Label
// 「#3 Hanoi」, and the number and slug of its page.
type MailNode struct {
	Label string
	No    int64
	Slug  string
}

// MailNodeOf is the mail name of instance's node ("" label when it is
// unknown). A known node without a number gets one now.
func (s *Service) MailNodeOf(ctx context.Context, instance string) MailNode {
	var out MailNode
	_ = s.Run(true, func(c *sql.Conn) error {
		ref, err := nodepath.ByInstance(ctx, c, instance, s.Now())
		if err == nil {
			out = MailNode{Label: NodeLabel(ref), No: ref.No, Slug: ref.Slug}
		}
		return nil
	})
	return out
}

// NodeLabel is the -18 public name in English, "VN Hanoi #3" (nodeplace;
// mails and receipts carry it in both languages), "No location #3"
// without a place, "" without a number.
func NodeLabel(ref nodepath.Ref) string {
	if ref.No <= 0 {
		return ""
	}
	return nodeplace.Label("en", RefPlace(ref), ref.No)
}

// RefPlace is the place of a node path reference (nodeplace).
func RefPlace(ref nodepath.Ref) nodeplace.Place {
	return nodeplace.FromListing(ref.Country, ref.City, ref.CityEn)
}

func firstNonBlank(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

// RenewURL is the main-site node page where the plan is bought again
// (-15x: /n/<no>-<slug>; "" without a number).
func RenewURL(origin string, no int64, slug string) string {
	if no <= 0 {
		return ""
	}
	return strings.TrimRight(origin, "/") + nodepath.Path(no, slug)
}

// RenewPath is the centre-relative node page of a seat: /n/<no>-<slug>,
// or (legacy node without a number) the old host page, "" without either.
func RenewPath(no int64, slug, domain string) string {
	if no > 0 {
		return nodepath.Path(no, slug)
	}
	if domain == "" {
		return ""
	}
	return "/network/node/" + url.PathEscape(strings.ToLower(domain))
}

func lifeDate(ts int64) string {
	if ts <= 0 {
		return "—"
	}
	return time.Unix(ts, 0).UTC().Format("2006-01-02 15:04") + " UTC"
}

// LifecycleMail renders one buyer mail (中文 then English, plain text).
func LifecycleMail(kind, plan string, node MailNode, lc Lifecycle, origin string) (string, string) {
	subs := strings.TrimRight(origin, "/") + SubscriptionsPath
	where := node.Label
	if where == "" {
		where = "OpenWises"
	}
	renew := RenewURL(origin, node.No, node.Slug)
	if renew == "" {
		renew = subs
	}
	switch kind {
	case NoticePricingChanged:
		return "你的订阅不再自动续费（价格规则已更新）/ Your subscription will not renew (new pricing)",
			fmt.Sprintf("你好：\n\n平台价格规则已更新：使用者现在支付席位价格 + 平台服务费 + 支付手续费，付款前分行列明。\n"+
				"你在 %s 的套餐「%s」按旧价格购买，因此不再自动续费，不会再扣款。席位照常可用到 %s。\n"+
				"到期后如需继续使用，可按新价格重新购买：%s\n\n"+
				"Hello,\n\nOur pricing has changed: buyers now pay the seat price + a service fee + the payment processing fee, each shown before paying.\n"+
				"Your plan \"%s\" on %s was bought at the old price, so it will not renew and you will not be charged again. Your seat keeps working until %s.\n"+
				"To keep using it after that, buy it again at the new price: %s\n",
				where, plan, lifeDate(lc.ExpiredAt), renew, plan, where, lifeDate(lc.ExpiredAt), renew)
	case NoticeCancelPending:
		return "你的席位即将到期（不再自动续费）/ Your seat ends soon (renewal stopped)",
			fmt.Sprintf("你好：\n\n你在 %s 的套餐「%s」已停止自动续费，将于 %s 到期，不会再扣款。\n"+
				"如需继续使用，请在到期前恢复续费：%s\n\n"+
				"Hello,\n\nYour plan \"%s\" on %s will not renew. It ends on %s and you will not be charged again.\n"+
				"To keep using it, turn renewal back on before then: %s\n",
				where, plan, lifeDate(lc.ExpiredAt), subs, plan, where, lifeDate(lc.ExpiredAt), subs)
	case NoticePaymentFailed:
		return "续费失败，请更新付款方式 / Renewal payment failed",
			fmt.Sprintf("你好：\n\n你在 %s 的套餐「%s」续费失败，请更新付款方式。\n服务会继续用到 %s，之后暂停。\n更新付款方式：%s\n\n"+
				"Hello,\n\nThe renewal payment for your plan \"%s\" on %s failed. Please update your payment method.\nYour service keeps working until %s, then it stops.\nUpdate payment: %s\n",
				where, plan, lifeDate(lc.GraceUntil), subs, plan, where, lifeDate(lc.GraceUntil), subs)
	default: // deletion reminders
		return "工作区文件即将删除 / Your workspace files will be deleted soon",
			fmt.Sprintf("你好：\n\n你在 %s 的套餐「%s」已于 %s 到期。\n工作区文件将在 %s 删除。\n续费即可恢复，席位和文件都不变：%s\n\n"+
				"Hello,\n\nYour plan \"%s\" on %s ended on %s.\nYour workspace files will be deleted on %s.\nRenew to get everything back with the same seat and files: %s\n",
				where, plan, lifeDate(lc.ExpiredAt), lifeDate(lc.DeleteAt), renew, plan, where, lifeDate(lc.ExpiredAt), lifeDate(lc.DeleteAt), renew)
	}
}

// CryptoRenewMail is the 7/3/1-day reminder of a seat paid in crypto
// (one period, no auto-renew): the link opens the pay-again page.
func CryptoRenewMail(plan string, node MailNode, end int64, renew string) (string, string) {
	// -15x: the node's label (「#3 Hanoi」), never its host.
	where := node.Label
	if where == "" {
		where = "OpenWises"
	}
	return "你的席位即将到期，请续费 / Your seat ends soon: renew it",
		fmt.Sprintf("你好：\n\n你在 %s 的套餐「%s」是用 Crypto 支付的，不会自动续费，将于 %s 到期。\n"+
			"如需继续使用，请在到期前续费：%s\n\n"+
			"Hello,\n\nYour plan \"%s\" on %s was paid in crypto and does not renew automatically. It ends on %s.\n"+
			"To keep using it, renew before then: %s\n",
			where, plan, lifeDate(end), renew, plan, where, lifeDate(end), renew)
}

// ---------------------------------------------------------------- payment link

// PortalClient is the optional Stripe customer-portal call (the real
// HTTPClient has it; test fakes may not).
type PortalClient interface {
	BillingPortalURL(ctx context.Context, key, customer, returnURL string) (string, error)
}

// BillingPortalURL creates a Stripe customer portal session.
func (h HTTPClient) BillingPortalURL(ctx context.Context, key, customer, returnURL string) (string, error) {
	if !customerIDRe.MatchString(customer) {
		return "", errors.New("stripe: invalid customer id")
	}
	return h.postURL(ctx, key, "/v1/billing_portal/sessions", url.Values{"customer": {customer}, "return_url": {returnURL}}, "https://billing.stripe.com/")
}

// ErrNoPaymentLink: no way to update the payment method from here.
var ErrNoPaymentLink = &Error{"payment_link_unavailable", "暂时无法打开付款页面，请查看 Stripe 发来的付款邮件，或稍后重试。",
	"The payment page cannot be opened right now; use the link in Stripe's payment e-mail or try again later."}

// PaymentLink returns where customer updates the payment method of
// seat: the Stripe customer portal when it can be opened, else the
// failed invoice's Stripe payment page.
func (s *Service) PaymentLink(ctx context.Context, customer, seat string) (string, error) {
	var stripeCustomer, payURL string
	err := s.Run(false, func(c *sql.Conn) error {
		var owner string
		err := c.QueryRowContext(ctx, `SELECT customer_id FROM seat_market WHERE seat_ref=?`, seat).Scan(&owner)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && owner != customer) {
			return ErrNoSeat
		}
		if err != nil {
			return err
		}
		stripeCustomer, _, _, payURL, err = seatLifecycleRow(ctx, c, seat)
		return err
	})
	if err != nil {
		return "", err
	}
	if key, ok := LoadKey(s.Root); ok && stripeCustomer != "" {
		if pc, ok := s.client().(PortalClient); ok {
			link, err := pc.BillingPortalURL(ctx, key, stripeCustomer, strings.TrimRight(s.Origin, "/")+SubscriptionsPath)
			if err == nil {
				return link, nil
			}
			s.logf("seatcheckout: customer portal for %s: %v", seat, err)
		}
	}
	if payURL != "" {
		return payURL, nil
	}
	return "", ErrNoPaymentLink
}

// postURL posts form and returns the "url" of the answer when it
// starts with prefix.
func (h HTTPClient) postURL(ctx context.Context, key, path string, form url.Values, prefix string) (string, error) {
	endpoint := h.Endpoint
	if endpoint == "" {
		endpoint = "https://api.stripe.com"
	}
	client := h.HTTP
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("stripe request: %w", scrub(err, key))
	}
	defer resp.Body.Close()
	var body struct {
		URL   string `json:"url"`
		Error *struct {
			Type string `json:"type"`
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := decodeLimited(resp, &body); err != nil {
		return "", errors.New("stripe: unreadable response")
	}
	if resp.StatusCode != http.StatusOK {
		kind := ""
		if body.Error != nil {
			kind = body.Error.Type + "/" + body.Error.Code
		}
		return "", fmt.Errorf("stripe status %d %s", resp.StatusCode, kind)
	}
	if !strings.HasPrefix(body.URL, prefix) {
		return "", errors.New("stripe: unexpected response")
	}
	return body.URL, nil
}

func decodeLimited(resp *http.Response, v any) error {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}
