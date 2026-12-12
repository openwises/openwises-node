package seatcheckout

// compensation.go — capacity-drop compensation (-15a, Kris + coordinator
// 11-23). When a sharer's Claude capacity per seat on a node drops by
// more than CompensationDropPct, every paying buyer of a Claude seat on
// that node gets an automatic EXTENSION of the same seat on the same
// node — never a refund, never another node, never paid by the
// platform. The sharer pays: seat price × extended time / period length
// is written to the sharer's owed ledger (payouts sharer_owed_entries,
// entry "comp:<id>"), which the next payouts offset (payouts settlePaid);
// with nothing to offset it stays as the sharer's debt (shown as 欠款 on
// the admin payout queue).
//
// What counts (coordinator 11-23, exactly):
//
//   - Usable capacity = Σ units of the node's reported Claude accounts
//     (cap upstream_state) in status ok, exhausted or canceled_pending,
//     4 seats per Max (ClaudeSeatsPerMax), 8 per Ultra (tier "ultra").
//     exhausted (week stop line or 5-hour window used up) is normal
//     consumption and counts as usable; so does canceled_pending until it
//     lapses. needs_login, lapsed and disabled are not usable; they count
//     as a drop only through the accrual below (a sign-out shorter than
//     CompensationMinSeconds is dropped).
//   - The sharer's own seat limit: when every enabled Claude plan of the
//     node has a 「最多售出席位」 (node_plans.max_seats_total), their sum
//     caps the usable capacity (a limit lowered by the sharer counts).
//   - Baseline = the highest capacity seen while no buyer was short; a
//     drop is capacity below the baseline: an account removed, moved from
//     Ultra to Max or another lower tier, signed out / turned off, or a
//     lowered seat limit. When capacity is enough for the sold seats the
//     baseline follows the capacity (a planned reduction with no buyer
//     short is accepted).
//   - It qualifies when capacity < 80 % of the baseline AND < 80 % of the
//     seats sold (live paid Claude seats + granted manual seats), and
//     accrues at (sold − capacity) / sold.
//   - Never: nodes with an admin owner override of the Claude seat limit
//     (node_claude_limit_override row, e.g. Hanoi 4) never accrue; nodes
//     without a fresh report (updated in the last CompensationFreshSeconds)
//     accrue nothing for that time; Codex seats are not compensated.
//
// Each worker pass (CompensationPass, after the lifecycle pass) accrues
// Δt × drop (Δt capped at one hour) while drop > 20 %. The accrued time
// is settled as one extension per seat when the drop ends or reaches one
// day; a drop that lasted under CompensationMinSeconds (1 h) is dropped
// (a short re-login is not compensated). Seats created after
// the drop started are not compensated for it. Per seat: period_end
// moves by the extension, a grant delivery carries the new end to the
// node, Stripe trial_end moves the next charge (proration none, retried
// like the ban pause), the sharer's owed entry is written, the step is
// audited ("seat.compensation:…") and the buyer and the sharer get one
// short mail each (zh + English; SendMail translates for accounts with a
// saved language).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"openwises/platform/internal/nodeconfig"
)

// Compensation switch and rules.
const (
	CompensationEnabled      = true
	CompensationDropPct      = 20
	CompensationMinSeconds   = 3600
	CompensationSettleAt     = 86400
	CompensationFreshSeconds = 30 * 60
	compensationMaxStep      = 3600
)

// CompensationSchema is the additive DDL (appended to Schema).
var CompensationSchema = []string{
	`CREATE TABLE IF NOT EXISTS seat_capacity_drops(instance_id TEXT NOT NULL,family TEXT NOT NULL,started INTEGER NOT NULL DEFAULT 0,
    last_check INTEGER NOT NULL DEFAULT 0,accrued INTEGER NOT NULL DEFAULT 0,sold INTEGER NOT NULL DEFAULT 0,available INTEGER NOT NULL DEFAULT 0,
    baseline INTEGER NOT NULL DEFAULT 0,updated INTEGER NOT NULL,PRIMARY KEY(instance_id,family))`,
	`CREATE TABLE IF NOT EXISTS seat_compensations(id TEXT PRIMARY KEY,seat_ref TEXT NOT NULL,instance_id TEXT NOT NULL,owner_uid TEXT NOT NULL,
    customer_id TEXT NOT NULL DEFAULT '',subscription_id TEXT NOT NULL DEFAULT '',extend_seconds INTEGER NOT NULL,old_end INTEGER NOT NULL,new_end INTEGER NOT NULL,
    amount_minor INTEGER NOT NULL DEFAULT 0,currency TEXT NOT NULL DEFAULT '',trial_state TEXT NOT NULL DEFAULT '',trial_attempts INTEGER NOT NULL DEFAULT 0,
    buyer_mailed INTEGER NOT NULL DEFAULT 0,sharer_mailed INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS seat_compensations_trial ON seat_compensations(trial_state)`,
}

func init() { Schema = append(Schema, CompensationSchema...) }

// CompensationFor reports whether sold seats on available capacity are a
// qualifying drop (strictly more than CompensationDropPct percent) and
// the share lost in percent.
func CompensationFor(sold, available int64) (bool, int64) {
	if sold <= 0 || available >= sold {
		return false, 0
	}
	if available < 0 {
		available = 0
	}
	return (sold-available)*100 > CompensationDropPct*sold, (sold - available) * 100 / sold
}

// periodSeconds is the length of a plan period.
func periodSeconds(period string) int64 {
	switch period {
	case "half_year":
		return 182 * 86400
	case "year":
		return 365 * 86400
	}
	return 30 * 86400
}

// CompensationAmount is what the sharer pays for ext seconds of a seat
// whose period costs base: base × ext / period (rounded down).
func CompensationAmount(base, ext int64, period string) int64 {
	if base <= 0 || ext <= 0 {
		return 0
	}
	return base * ext / periodSeconds(period)
}

// CompensationResult summarises one pass.
type CompensationResult struct {
	Seats, Mails int
}

type compSeat struct {
	ref, sub, owner, customer, period, instance string
	end, created, price                         int64
	currency                                    string
}

// capacityOf reads the node's Claude capacity: sold seats and usable
// seats (ok=false when the node has no fresh upstream report or has an
// owner override of its Claude seat limit).
func capacityOf(ctx context.Context, c *sql.Conn, instance string, now int64) (sold, available int64, ok bool, err error) {
	var override int
	if e := c.QueryRowContext(ctx, `SELECT count(*) FROM node_claude_limit_override WHERE instance_id=?`, instance).Scan(&override); e == nil && override > 0 {
		return 0, 0, false, nil
	}
	rows, err := c.QueryContext(ctx, `SELECT tier,status,updated FROM node_upstream_state WHERE instance_id=? AND family='claude'`, instance)
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return 0, 0, false, nil
		}
		return 0, 0, false, err
	}
	fresh := false
	for rows.Next() {
		var tier, status string
		var updated int64
		if err := rows.Scan(&tier, &status, &updated); err != nil {
			rows.Close()
			return 0, 0, false, err
		}
		fresh = fresh || updated >= now-CompensationFreshSeconds
		if UsableUpstream[status] {
			if tier == "ultra" {
				available += nodeconfig.ClaudeSeatsPerUltra
			} else {
				available += nodeconfig.ClaudeSeatsPerMax
			}
		}
	}
	rows.Close()
	if !fresh {
		return 0, 0, false, nil
	}
	if limit, capped := sharerSeatLimit(ctx, c, instance); capped && limit < available {
		available = limit
	}
	seats, err := claudeSeats(ctx, c, instance, now)
	if err != nil {
		return 0, 0, false, err
	}
	sold = int64(len(seats))
	var manual int64
	if e := c.QueryRowContext(ctx, `SELECT count(*) FROM seat_manual WHERE instance_id=? AND granted=1 AND seat_ref NOT IN (SELECT seat_ref FROM seat_subscriptions)`, instance).Scan(&manual); e == nil {
		sold += manual
	}
	return sold, available, true, nil
}

// UsableUpstream are the upstream statuses that count as usable capacity
// (exhausted = the week / 5-hour line reached = normal consumption).
var UsableUpstream = map[string]bool{"ok": true, "exhausted": true, "canceled_pending": true}

// sharerSeatLimit is the sum of the enabled Claude plans' seat caps when
// every one of them has a cap (capped=false otherwise).
func sharerSeatLimit(ctx context.Context, c *sql.Conn, instance string) (int64, bool) {
	rows, err := c.QueryContext(ctx, `SELECT ai_category,name,max_seats_total FROM node_plans WHERE instance_id=? AND enabled=1`, instance)
	if err != nil {
		return 0, false
	}
	defer rows.Close()
	var sum int64
	n := 0
	for rows.Next() {
		var cat, name string
		var m int64
		if rows.Scan(&cat, &name, &m) != nil || !nodeconfig.IsClaude(cat, name) {
			continue
		}
		if m <= 0 {
			return 0, false
		}
		sum += m
		n++
	}
	return sum, n > 0
}

// claudeSeats lists the node's live paid Claude seats.
func claudeSeats(ctx context.Context, c *sql.Conn, instance string, now int64) ([]compSeat, error) {
	rows, err := c.QueryContext(ctx, `SELECT s.seat_ref,s.subscription_id,s.owner_uid,COALESCE(m.customer_id,''),o.period,s.period_end,s.created,o.price_minor,o.currency,
COALESCE((SELECT p.ai_category FROM node_plans p WHERE p.instance_id=s.instance_id AND p.plan_id=o.plan_id AND o.plan_id>0 LIMIT 1),''),o.plan_name
FROM seat_subscriptions s JOIN seat_orders o ON o.order_ref=s.seat_ref LEFT JOIN seat_market m ON m.seat_ref=s.seat_ref
WHERE s.instance_id=? AND s.revoked_at=0 AND s.status IN ('active','trialing','past_due') AND s.period_end>? ORDER BY s.seat_ref`, instance, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []compSeat
	for rows.Next() {
		var x compSeat
		var cat, name string
		if err := rows.Scan(&x.ref, &x.sub, &x.owner, &x.customer, &x.period, &x.end, &x.created, &x.price, &x.currency, &cat, &name); err != nil {
			return nil, err
		}
		if nodeconfig.IsClaude(cat, name) {
			x.instance = instance
			out = append(out, x)
		}
	}
	return out, rows.Err()
}

// sharerBase is the sharer's share of one period of seat (the latest paid
// order's payout base in the settlement currency; the seat price in the
// order currency while the Stripe fee is not recorded yet).
func sharerBase(ctx context.Context, c *sql.Conn, x compSeat) (int64, string, string) {
	var inv, cur string
	var base int64
	err := c.QueryRowContext(ctx, `SELECT i.invoice_id,f.settle_currency,f.payout_base_minor FROM seat_invoices i JOIN platform_order_fees f ON f.order_id=i.invoice_id
WHERE i.seat_ref=? AND f.status='recorded' AND f.settle_currency<>'' ORDER BY i.paid_at DESC LIMIT 1`, x.ref).Scan(&inv, &cur, &base)
	if err == nil && base > 0 {
		return base, strings.ToLower(cur), inv
	}
	_ = c.QueryRowContext(ctx, `SELECT invoice_id FROM seat_invoices WHERE seat_ref=? ORDER BY paid_at DESC LIMIT 1`, x.ref).Scan(&inv)
	return x.price, strings.ToLower(x.currency), inv
}

// CompensationPass runs one accrual / settlement step for every node with
// live Claude seats, then the pending Stripe trial_end calls and the
// mails. Nothing runs while CompensationEnabled is false.
func (s *Service) CompensationPass(ctx context.Context, opt LifecycleOptions) (CompensationResult, error) {
	var res CompensationResult
	if !CompensationEnabled || opt.DryRun {
		return res, nil
	}
	now := s.Now()
	var nodes []string
	err := s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, `SELECT DISTINCT instance_id FROM seat_subscriptions WHERE revoked_at=0 AND status IN ('active','trialing','past_due') AND period_end>?
UNION SELECT instance_id FROM seat_capacity_drops WHERE accrued>0 OR started>0`, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				nodes = append(nodes, id)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return res, err
	}
	for _, inst := range nodes {
		n, err := s.compensateNode(ctx, inst, now)
		if err != nil {
			return res, err
		}
		res.Seats += n
	}
	s.processCompTrials(ctx)
	res.Mails = s.compensationMails(ctx, opt)
	return res, nil
}

// compensateNode accrues and, when due, settles one node.
func (s *Service) compensateNode(ctx context.Context, inst string, now int64) (int, error) {
	settled := 0
	err := s.Run(true, func(c *sql.Conn) error {
		sold, avail, known, err := capacityOf(ctx, c, inst, now)
		if err != nil {
			return err
		}
		var started, last, accrued, baseline int64
		err = c.QueryRowContext(ctx, `SELECT started,last_check,accrued,baseline FROM seat_capacity_drops WHERE instance_id=? AND family='claude'`, inst).Scan(&started, &last, &accrued, &baseline)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if !known {
			// Unknown or overridden: keep the episode, accrue nothing.
			if err == nil {
				_, e := c.ExecContext(ctx, `UPDATE seat_capacity_drops SET last_check=?,updated=? WHERE instance_id=? AND family='claude'`, now, now, inst)
				return e
			}
			return nil
		}
		short, _ := CompensationFor(sold, avail)
		if avail >= baseline || !short {
			baseline = avail
		}
		below, _ := CompensationFor(baseline, avail)
		drop := short && below
		if drop {
			if started == 0 {
				started, last = now, now
			}
			dt := min(max(now-last, 0), compensationMaxStep)
			accrued += dt * (sold - avail) / sold
		}
		// The 1 h minimum is on how long the drop lasted (a short sign-out
		// is not compensated), the extension is the accrued time.
		due := accrued >= CompensationSettleAt || !drop && accrued > 0 && started > 0 && now-started >= CompensationMinSeconds
		if due {
			n, err := s.settleNode(ctx, c, inst, started, accrued, sold, avail, now)
			if err != nil {
				return err
			}
			settled = n
			accrued = 0
			if drop {
				started = now
			}
		}
		if !drop {
			started, accrued = 0, 0
		}
		_, err = c.ExecContext(ctx, `INSERT INTO seat_capacity_drops(instance_id,family,started,last_check,accrued,sold,available,baseline,updated) VALUES(?,'claude',?,?,?,?,?,?,?)
 ON CONFLICT(instance_id,family) DO UPDATE SET started=excluded.started,last_check=excluded.last_check,accrued=excluded.accrued,sold=excluded.sold,available=excluded.available,baseline=excluded.baseline,updated=excluded.updated`,
			inst, started, now, accrued, sold, avail, baseline, now)
		return err
	})
	return settled, err
}

// settleNode extends every eligible seat of inst by ext seconds at the
// sharer's cost.
func (s *Service) settleNode(ctx context.Context, c *sql.Conn, inst string, started, ext, sold, avail, now int64) (int, error) {
	seats, err := claudeSeats(ctx, c, inst, now)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, x := range seats {
		if x.created > started || x.sub == "" {
			continue
		}
		id := deriveRef("comp", x.ref+":"+strconv.FormatInt(started, 10)+":"+strconv.FormatInt(now, 10))
		newEnd := x.end + ext
		base, cur, inv := sharerBase(ctx, c, x)
		amount := CompensationAmount(base, ext, x.period)
		res, err := c.ExecContext(ctx, `INSERT OR IGNORE INTO seat_compensations(id,seat_ref,instance_id,owner_uid,customer_id,subscription_id,extend_seconds,old_end,new_end,amount_minor,currency,trial_state,created,updated)
VALUES(?,?,?,?,?,?,?,?,?,?,?,'pending',?,?)`, id, x.ref, inst, x.owner, x.customer, x.sub, ext, x.end, newEnd, amount, cur, now, now)
		if err != nil {
			return n, err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			continue
		}
		if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET period_end=?,updated=? WHERE seat_ref=? AND revoked_at=0`, newEnd, now, x.ref); err != nil {
			return n, err
		}
		if err := queueDelivery(ctx, c, deriveRef("comp-extend", x.ref+":"+strconv.FormatInt(newEnd, 10)), x.ref, inst, KindGrant, "", newEnd, now); err != nil {
			return n, err
		}
		if amount > 0 {
			if _, err := c.ExecContext(ctx, `INSERT INTO sharer_owed_entries(entry_key,sharer_uid,currency,amount_minor,order_id,reason,created,updated) VALUES(?,?,?,?,?,?,?,?)`,
				"comp:"+id, x.owner, cur, amount, inv, "compensation", now, now); err != nil {
				return n, err
			}
		}
		if err := banAudit(ctx, c, fmt.Sprintf("seat.compensation:%s:%s:ext=%d:sold=%d:available=%d:owed=%s %d", x.ref, inst, ext, sold, avail, cur, amount), now); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// processCompTrials moves each compensated seat's next Stripe charge to
// its new end (trial_end, proration none), retried up to
// MaxActionAttempts.
func (s *Service) processCompTrials(ctx context.Context) {
	key, ok := LoadKey(s.Root)
	ext, can := s.client().(TrialExtender)
	if !ok || !can {
		return
	}
	type job struct {
		id, seat, sub string
		end           int64
	}
	var jobs []job
	_ = s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, `SELECT id,seat_ref,subscription_id,new_end FROM seat_compensations WHERE trial_state='pending' AND trial_attempts<? ORDER BY created LIMIT 50`, MaxActionAttempts)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var j job
			if rows.Scan(&j.id, &j.seat, &j.sub, &j.end) == nil {
				jobs = append(jobs, j)
			}
		}
		return rows.Err()
	})
	for _, j := range jobs {
		// The latest end of the seat wins (two compensations in a row).
		err := ext.ExtendTrial(ctx, key, j.sub, j.end, "ow-comp-extend-"+j.id)
		_ = s.Run(true, func(c *sql.Conn) error {
			now := s.Now()
			if err != nil {
				_, e := c.ExecContext(ctx, `UPDATE seat_compensations SET trial_attempts=trial_attempts+1,updated=? WHERE id=?`, now, j.id)
				return e
			}
			if _, e := c.ExecContext(ctx, `UPDATE seat_compensations SET trial_state='done',updated=? WHERE id=?`, now, j.id); e != nil {
				return e
			}
			return banAudit(ctx, c, "seat.compensation_renewal_moved:"+j.seat+":"+strconv.FormatInt(j.end, 10), now)
		})
	}
}

func compHours(ext int64) int64 { return (ext + 3599) / 3600 }

// CompensationBuyerMail is the buyer's one line (zh, then English).
func CompensationBuyerMail(host string, ext, newEnd int64) (string, string) {
	h := strconv.FormatInt(compHours(ext), 10)
	return "你的席位已自动延长 / Your seat was extended",
		fmt.Sprintf("你在 %s 的席位自动延长 %s 小时（节点可用容量下降超过 20%%，由分享者承担），新到期时间 %s。\n"+
			"Your seat on %s was extended by %s hours because the node's capacity dropped by more than 20%%, at the sharer's cost; it now ends on %s.\n",
			host, h, lifeDate(newEnd), host, h, lifeDate(newEnd))
}

// CompensationSharerMail is the sharer's one line (zh, then English).
func CompensationSharerMail(host string, seats int, ext int64, owed string) (string, string) {
	h := strconv.FormatInt(compHours(ext), 10)
	n := strconv.Itoa(seats)
	return "节点容量下降，席位已延长 / Node capacity dropped, seats extended",
		fmt.Sprintf("节点 %s 的可用容量下降超过 20%%：%s 个席位各延长 %s 小时，%s 从你的结算中扣除。\n"+
			"Capacity on %s dropped by more than 20%%: %s seats were extended by %s hours each; %s is deducted from your payouts.\n",
			host, n, h, owed, host, n, h, owed)
}

// compensationMails sends the buyer and sharer mails once each (claimed
// in seat_compensations before sending; nil Send = nothing claimed).
func (s *Service) compensationMails(ctx context.Context, opt LifecycleOptions) int {
	if opt.Send == nil || opt.Contact == nil {
		return 0
	}
	type row struct {
		id, seat, inst, owner, customer, cur string
		ext, end, amount, created            int64
	}
	var list []row
	_ = s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, `SELECT id,seat_ref,instance_id,owner_uid,customer_id,currency,extend_seconds,new_end,amount_minor,created FROM seat_compensations
WHERE buyer_mailed=0 OR sharer_mailed=0 ORDER BY created,id LIMIT 200`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r row
			if rows.Scan(&r.id, &r.seat, &r.inst, &r.owner, &r.customer, &r.cur, &r.ext, &r.end, &r.amount, &r.created) == nil {
				list = append(list, r)
			}
		}
		return rows.Err()
	})
	sent := 0
	claim := func(col, where string, args ...any) bool {
		ok := false
		_ = s.Run(true, func(c *sql.Conn) error {
			res, err := c.ExecContext(ctx, `UPDATE seat_compensations SET `+col+`=1 WHERE `+col+`=0 AND `+where, args...)
			if err == nil {
				k, _ := res.RowsAffected()
				ok = k > 0
			}
			return err
		})
		return ok
	}
	type group struct {
		inst, owner, cur string
		ext, created     int64
	}
	groups := map[group][]row{}
	for _, r := range list {
		to := ""
		if r.customer != "" {
			to = opt.Contact(r.customer)
		}
		if claim("buyer_mailed", "id=?", r.id) && to != "" {
			subject, body := CompensationBuyerMail(mailWhere(s.MailNodeOf(ctx, r.inst)), r.ext, r.end)
			if opt.Send(to, subject, body) == nil {
				sent++
			}
		}
		g := group{r.inst, r.owner, r.cur, r.ext, r.created}
		groups[g] = append(groups[g], r)
	}
	for g, rows := range groups {
		if !claim("sharer_mailed", "instance_id=? AND owner_uid=? AND created=? AND extend_seconds=?", g.inst, g.owner, g.created, g.ext) {
			continue
		}
		to := opt.Contact(g.owner)
		if to == "" {
			continue
		}
		var total int64
		for _, r := range rows {
			total += r.amount
		}
		subject, body := CompensationSharerMail(mailWhere(s.MailNodeOf(ctx, g.inst)), len(rows), g.ext, strings.ToUpper(g.cur)+" "+minorText(total))
		if opt.Send(to, subject, body) == nil {
			sent++
		}
	}
	return sent
}

// minorText is 12.34 for 1234.
func minorText(m int64) string {
	return fmt.Sprintf("%d.%02d", m/100, m%100)
}

// mailWhere is a node's name in a mail (-15x: 「#3 Hanoi」, never the host).
func mailWhere(n MailNode) string {
	if n.Label == "" {
		return "OpenWises"
	}
	return n.Label
}
