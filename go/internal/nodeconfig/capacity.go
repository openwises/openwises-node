package nodeconfig

// capacity.go — seat sale cap (owner 2026-11-11: "exactly 4 Claude seats
// on sale"). A plan may carry 「最多售出席位」 (node_plans.max_seats_total,
// 0 = no limit). The seats left for an offer are
//
//	max_seats_total − seats sold          (when a maximum is set)
//	upstream cap − active users           (when the node reported it)
//
// whichever is lower. Seats sold = the plan's paid, live platform seat
// subscriptions (seat_subscriptions: active / past_due / trialing, not
// revoked, period not over) times the plan's seats, plus the node-local
// active users of that plan the node reported (users who bought on the
// node itself; main-site and platform seats are not counted twice). The
// node's report arrives with its public offers (instanceoffers seats:
// used, cap, plans; instance_seat_reports) and is used while fresh
// (SeatReportFresh).
//
// Claude seat rule (owner 2026-11-12, every node): sellable Claude seats
// ≤ 4 × the node's Claude Max upstream accounts (ClaudeSeatsPerMax; the
// owner's own use is not counted). The node reports the count with its
// seats (claude_max); unknown = 1 account. A plan whose AI category or
// name mentions Claude takes that limit as its default 「最多售出席位」 and
// cannot be set higher (SavePlan); the node divides each family's upstream
// capacity by the plan's seat cap for the per-seat allowances (document
// "max_seats"). For such a plan the cap replaces the node's "upstream
// cap − active users" check, so the owner's own users do not reduce it.
//
// The node detail page shows 「剩余 N 席」 and hides 「购买」 once fewer
// seats are left than the plan sells; /seat-checkout refuses with
// 「已售罄」 (seatcheckout quote).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// MaxSeatsTotal bounds 「最多售出席位」.
const MaxSeatsTotal = 10000

// SeatReportFresh is how long a node's seat report counts (the agent
// resends an unchanged report every hour and a changed one at once).
const SeatReportFresh = 2 * 3600

// ErrMaxSeats is an invalid 「最多售出席位」.
var ErrMaxSeats = &Error{"invalid_max_seats", "最多售出席位请填 1 到 10000 之间的整数；留空表示不限。", "Enter the most seats to sell as a whole number from 1 to 10000; leave empty for no limit."}

// ClaudeSeatsPerMax is the Claude seats one Claude Max account may sell.
const ClaudeSeatsPerMax = 6

// ClaudeSeatsPerUltra is the Claude seats one Ultra account may sell
// (Kris 11-22; formerly Max 20x).
const ClaudeSeatsPerUltra = 8

// ClaudeLimitSchema holds per-node overrides of the Claude seat limit
// (Kris 11-22: Hanoi stays at 4 after its upgrade to Ultra).
const ClaudeLimitSchema = `CREATE TABLE IF NOT EXISTS node_claude_limit_override(instance_id TEXT PRIMARY KEY,seat_limit INTEGER NOT NULL,note TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL,created INTEGER NOT NULL)`

// ErrSeatRule refuses a Claude plan above the node's Claude seat limit.
var ErrSeatRule = &Error{"seat_rule", "每个节点最多卖 6 个 Claude 席位，最多售出席位不能超过这个节点的上限。", "Each node can sell at most 6 Claude seats; the most seats to sell cannot exceed this node's limit."}

// ErrPlanInUse refuses deleting a plan that still has subscribers.
var ErrPlanInUse = &Error{"plan_in_use", "这个套餐还有正在使用的订阅，只能下架；订阅全部结束后才能删除。", "This plan still has active subscriptions, so it can only be withdrawn; it can be deleted once they have all ended."}

func init() {
	extraErrors = append(extraErrors, ErrMaxSeats, ErrPlanInUse, ErrSeatRule, ErrSaleHold)
}

// planColumns were added to node_plans after the table was first
// written (Migrate adds any missing).
var planColumns = []string{"max_seats_total INTEGER NOT NULL DEFAULT 0"}

// Migrate adds missing node_plans columns (after Schema).
func Migrate(db interface {
	QueryRow(string, ...any) *sql.Row
	Exec(string, ...any) (sql.Result, error)
}) error {
	for _, col := range planColumns {
		name := strings.Fields(col)[0]
		var n int
		_ = db.QueryRow(`SELECT count(*) FROM pragma_table_info('node_plans') WHERE name=?`, name).Scan(&n)
		if n == 0 {
			if _, err := db.Exec(`ALTER TABLE node_plans ADD COLUMN ` + col); err != nil {
				return err
			}
		}
	}
	// node 1.0.24 seat activity (additive).
	for _, col := range []string{"last_active", "conv_24h", "activity_at"} {
		var n int
		_ = db.QueryRow(`SELECT count(*) FROM pragma_table_info('node_seat_usage') WHERE name=?`, col).Scan(&n)
		if n == 0 {
			if _, err := db.Exec(`ALTER TABLE node_seat_usage ADD COLUMN ` + col + ` INTEGER NOT NULL DEFAULT 0`); err != nil {
				return err
			}
		}
	}
	var us int
	_ = db.QueryRow(`SELECT count(*) FROM pragma_table_info('node_seat_usage') WHERE name='usage_state'`).Scan(&us)
	if us == 0 {
		if _, err := db.Exec(`ALTER TABLE node_seat_usage ADD COLUMN usage_state TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	var n int
	_ = db.QueryRow(`SELECT count(*) FROM pragma_table_info('node_config') WHERE name='sent_fp'`).Scan(&n)
	if n == 0 {
		if _, err := db.Exec(`ALTER TABLE node_config ADD COLUMN sent_fp TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	// -15a: Hanoi keeps its interim seat policy (seat_policy.go).
	if _, err := db.Exec(NodePolicySchema); err != nil {
		return err
	}
	return seedNodePolicy(db)
}

// Querier is the read surface (*sql.DB, *sql.Conn, *sql.Tx).
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// SeatReport is a node's reported seat counts: Used active users, Cap
// the seats its upstream accounts carry (0 = not known), Plans the
// node-local active users per node plan id.
type SeatReport struct {
	Used     int64            `json:"used"`
	Cap      int64            `json:"cap"`
	Verified bool             `json:"verified"`
	Plans    map[string]int64 `json:"plans"`
	// ClaudeMax is the node's signed-in Claude Max accounts (nil = not
	// reported); ClaudeUltra how many of those are Ultra (nil = none
	// reported: older nodes count Ultra as Max).
	ClaudeMax   *int64 `json:"claude_max,omitempty"`
	ClaudeUltra *int64 `json:"claude_ultra,omitempty"`
}

// ClaudeLimit is the node's Claude seat limit: 4 × its Claude Max
// accounts, 1 account when not reported.
func (r *SeatReport) ClaudeLimit() int64 {
	if r == nil || r.ClaudeMax == nil {
		return ClaudeSeatsPerMax
	}
	ultra := int64(0)
	if r.ClaudeUltra != nil && *r.ClaudeUltra > 0 && *r.ClaudeUltra <= *r.ClaudeMax {
		ultra = *r.ClaudeUltra
	}
	return ClaudeSeatsPerMax*(*r.ClaudeMax-ultra) + ClaudeSeatsPerUltra*ultra
}

// IsClaude reports whether a plan sells Claude (its AI category or name
// mentions Claude).
func IsClaude(category, name string) bool {
	return strings.Contains(strings.ToLower(category+" "+name), "claude")
}

// EffectiveMax is a plan's seat cap: its 「最多售出席位」, for a Claude plan
// at most (and by default) the node's Claude limit; 0 = none.
func EffectiveMax(max int64, claude bool, claudeLimit int64) int64 {
	if !claude {
		return max
	}
	if max <= 0 || max > claudeLimit {
		return claudeLimit
	}
	return max
}

// latestSeatReport is the newest seat report whatever its age (the
// account count changes rarely); nil when none.
func latestSeatReport(ctx context.Context, q Querier, instance string) *SeatReport {
	r, _ := LoadSeatReport(ctx, q, instance, 0)
	return r
}

// ClaudeLimit is instance's Claude seat limit (4 × Claude Max accounts).
func (s *Service) ClaudeLimit(instanceID string) int64 {
	var n int64
	if err := s.DB.QueryRow(`SELECT seat_limit FROM node_claude_limit_override WHERE instance_id=?`, instanceID).Scan(&n); err == nil && n > 0 {
		return n
	}
	return latestSeatReport(context.Background(), s.DB, instanceID).ClaudeLimit()
}

// Free is the upstream cap minus the active users (known=false without
// a cap).
func (r *SeatReport) Free() (int64, bool) {
	if r == nil || r.Cap <= 0 {
		return 0, false
	}
	if f := r.Cap - r.Used; f > 0 {
		return f, true
	}
	return 0, true
}

// Local is the node-local active users of node plan planID.
func (r *SeatReport) Local(planID int64) int64 {
	if r == nil || planID <= 0 {
		return 0
	}
	return r.Plans[strconv.FormatInt(planID, 10)]
}

// LoadSeatReport reads the instance's fresh seat report (nil when none
// or stale; now 0 = any age).
func LoadSeatReport(ctx context.Context, q Querier, instance string, now int64) (*SeatReport, error) {
	var raw string
	var at int64
	err := q.QueryRowContext(ctx, `SELECT seats,reported_at FROM instance_seat_reports WHERE instance_id=?`, instance).Scan(&raw, &at)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && (missingTable(err) || missingColumn(err))) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if raw == "" || (now > 0 && now-at > SeatReportFresh) {
		return nil, nil
	}
	var r SeatReport
	if json.Unmarshal([]byte(raw), &r) != nil {
		return nil, nil
	}
	return &r, nil
}

func missingColumn(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "no such column") || (strings.Contains(m, "column") && strings.Contains(m, "does not exist"))
}

// capacitySeatCond (2026-11-28, Kris 11-22: the owner's use is not
// counted) keeps, of the live seat subscriptions s, only the seats that
// take the node's sellable capacity: paid and manual seats of real
// buyers. A seat held by the node's owner (the seat's owner_uid or the
// node's current registration owner) or by a test account (smoke-…/e2e-…
// @example.com, directory.TestAccountEmail) neither shows publicly nor
// uses capacity. The holder is the manual grant's customer or the
// checkout buyer behind the seat's buyer_ref (market_buyers).
const capacitySeatCond = ` AND NOT EXISTS(SELECT 1 FROM accounts a WHERE a.id IN (
 (SELECT m.customer_id FROM seat_manual m WHERE m.seat_ref=s.seat_ref),
 (SELECT b.customer_id FROM market_buyers b WHERE b.buyer_ref=s.buyer_ref AND b.instance_id=s.instance_id))
 AND (a.id=s.owner_uid OR a.id=(SELECT r.owner_id FROM instance_registrations r WHERE r.instance_id=s.instance_id)
 OR lower(a.email) LIKE 'smoke-%@example.com' OR lower(a.email) LIKE 'e2e-%@example.com'))`

// liveSeatCond is a live platform seat: paid, not revoked, period not over.
const liveSeatCond = `s.revoked_at=0 AND s.status IN ('active','past_due','trialing') AND s.period_end>?`

// sumCapacitySeats runs a SUM(o.seats) query over live seats with the
// capacity rule; a store without the holder tables (accounts,
// seat_manual, market_buyers) falls back to every live seat.
func sumCapacitySeats(ctx context.Context, q Querier, where string, args ...any) (int64, error) {
	base := `SELECT SUM(o.seats) FROM seat_subscriptions s JOIN seat_orders o ON o.order_ref=s.seat_ref WHERE ` + where + ` AND ` + liveSeatCond
	var n sql.NullInt64
	err := q.QueryRowContext(ctx, base+capacitySeatCond, args...).Scan(&n)
	if err != nil && (missingTable(err) || missingColumn(err)) {
		n = sql.NullInt64{}
		err = q.QueryRowContext(ctx, base, args...).Scan(&n)
	}
	if err != nil {
		if missingTable(err) {
			return 0, nil
		}
		return 0, err
	}
	return n.Int64, nil
}

// PlatformSold is the seats of node plan planID sold through the
// platform and still live (paid, not revoked, period not over) that take
// capacity (capacitySeatCond: not the owner's own, not a test account's).
func PlatformSold(ctx context.Context, q Querier, instance string, planID, now int64) (int64, error) {
	if planID <= 0 {
		return 0, nil
	}
	return sumCapacitySeats(ctx, q, `s.instance_id=? AND o.plan_id=?`, instance, planID, now)
}

// CapacityUsed is the node's public 「已用」 figure: its live platform
// seats that take capacity (every plan, capacitySeatCond) plus the
// node-local buyers of its plans from the seat report. The owner and
// test accounts are never counted.
func CapacityUsed(ctx context.Context, q Querier, instance string, now int64) (int64, error) {
	n, err := sumCapacitySeats(ctx, q, `s.instance_id=?`, instance, now)
	if err != nil {
		return 0, err
	}
	rep, err := LoadSeatReport(ctx, q, instance, now)
	if err != nil {
		return 0, err
	}
	if rep != nil {
		for _, v := range rep.Plans {
			if v > 0 {
				n += v
			}
		}
	}
	return n, nil
}

// Availability is how many seats an offer has left.
type Availability struct {
	// Limited: a maximum or the node's upstream cap applies; Remaining
	// is meaningful only then.
	Limited   bool
	Remaining int64
	// Max is the plan's 「最多售出席位」 (0 = none), Sold the seats sold
	// against it, Held the seats open checkouts hold (sold + held ≤ max).
	Max, Sold, Held int64
	// ClaudeNode: the node-wide Claude limit applies (ClaudeLimit seats
	// across every Claude plan, ClaudeLeft of them still free; may be < 0
	// when existing seats exceed a lowered limit).
	ClaudeNode              bool
	ClaudeLimit, ClaudeLeft int64
}

// SoldOut reports whether fewer than seats are left.
func (a Availability) SoldOut(seats int64) bool { return a.Limited && a.Remaining < seats }

// Offer identifies one offer for OfferAvailability: node plan PlanID
// named Name (a plan created on the main site keeps plan_id 0 here until
// the node reports it, so it is found by name), its AI category and the
// seats one purchase sells.
type Offer struct {
	PlanID         int64
	Name, Category string
	Seats          int64
	// ExcludeBuyer leaves that buyer's own open checkout out of the held
	// seats (the buyer coming back to it reuses it).
	ExcludeBuyer string
}

// HoldTTL is how long an unpaid checkout holds its seats: the Stripe
// Checkout Session lifetime (seatcheckout.SessionTTL).
const HoldTTL = 1800

// HeldSeats is the seats of node plan planID held by checkouts that are
// still open (created, open or unclear, younger than HoldTTL; a paid,
// expired or cancelled one holds nothing), except excludeBuyer's own.
func HeldSeats(ctx context.Context, q Querier, instance string, planID, now int64, excludeBuyer string) (int64, error) {
	if planID <= 0 {
		return 0, nil
	}
	var n sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT SUM(seats) FROM seat_orders WHERE instance_id=? AND plan_id=? AND status IN ('creating','open','uncertain')
AND created>? AND buyer_ref<>?`, instance, planID, now-HoldTTL, excludeBuyer).Scan(&n)
	if err != nil {
		if missingTable(err) {
			return 0, nil
		}
		return 0, err
	}
	return n.Int64, nil
}

// OfferAvailability works out the seats left for one offer of instance.
func OfferAvailability(ctx context.Context, q Querier, instance string, o Offer, now int64) (Availability, error) {
	var a Availability
	var max int64
	var cat, name string
	err := q.QueryRowContext(ctx, `SELECT max_seats_total,ai_category,name FROM node_plans WHERE instance_id=? AND (plan_id=? OR (plan_id=0 AND name=?))
ORDER BY plan_id DESC LIMIT 1`, instance, o.PlanID, o.Name).Scan(&max, &cat, &name)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !missingTable(err) && !missingColumn(err) {
		return a, err
	}
	if err != nil {
		cat, name = o.Category, o.Name
	}
	rep, err := LoadSeatReport(ctx, q, instance, now)
	if err != nil {
		return a, err
	}
	planID, seats := o.PlanID, o.Seats
	if seats < 1 {
		seats = 1
	}
	claude := IsClaude(cat, name)
	claudeLimit := int64(0)
	if claude {
		claudeLimit = latestSeatReport(ctx, q, instance).ClaudeLimit()
		max = EffectiveMax(max, true, claudeLimit)
	}
	if max > 0 {
		sold, err := PlatformSold(ctx, q, instance, planID, now)
		if err != nil {
			return a, err
		}
		sold += rep.Local(planID) * seats
		held, err := HeldSeats(ctx, q, instance, planID, now, o.ExcludeBuyer)
		if err != nil {
			return a, err
		}
		a.Limited, a.Max, a.Sold, a.Held, a.Remaining = true, max, sold, held, max-sold-held
	}
	// Node-wide Claude rule (Kris 2026-11-21): every Claude plan of the
	// node shares one limit (4 × Claude Max accounts). Existing seats stay;
	// only new sales and grants stop once the node is full.
	if claude {
		use, err := ClaudeNodeUse(ctx, q, instance, now, o.ExcludeBuyer)
		if err != nil {
			return a, err
		}
		left := claudeLimit - use.Sold - use.Held
		a.ClaudeNode, a.ClaudeLimit, a.ClaudeLeft = true, claudeLimit, left
		if !a.Limited || left < a.Remaining {
			a.Limited, a.Remaining = true, left
		}
	}
	if free, ok := rep.Free(); ok && !claude && (!a.Limited || free < a.Remaining) {
		a.Limited, a.Remaining = true, free
	}
	if a.Remaining < 0 {
		a.Remaining = 0
	}
	return a, nil
}

// PlanUse is a plan's live subscriptions: Platform seat subscriptions
// and node-local users (Known=false when the node has not reported).
type PlanUse struct {
	Platform, Local int64
	// Pending is the hand-assigned seats still waiting for the node to
	// publish the plan (seat_manual_pending, go-centre-104).
	Pending int64
	Known   bool
}

// InUse reports whether anyone still uses the plan.
func (u PlanUse) InUse() bool { return u.Platform+u.Local+u.Pending > 0 }

// nodePlanID is the node's plan id of p: its own, else the id of the
// public offer with the same name.
func nodePlanID(ctx context.Context, q Querier, instance string, p Plan) int64 {
	if p.PlanID > 0 {
		return p.PlanID
	}
	var raw string
	if q.QueryRowContext(ctx, `SELECT offers FROM instance_public_offers WHERE instance_id=?`, instance).Scan(&raw) != nil {
		return 0
	}
	var offers []struct {
		PlanID int64  `json:"plan_id"`
		Name   string `json:"name"`
	}
	if json.Unmarshal([]byte(raw), &offers) != nil {
		return 0
	}
	for _, o := range offers {
		if o.Name == p.Name {
			return o.PlanID
		}
	}
	return 0
}

// planUse counts p's live subscriptions.
func planUse(ctx context.Context, q Querier, instance string, p Plan, now int64) (PlanUse, error) {
	var u PlanUse
	var pend sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM seat_manual_pending WHERE instance_id=? AND plan_name=? AND state='waiting'`, instance, p.Name).Scan(&pend); err != nil && !missingTable(err) {
		return u, err
	}
	u.Pending = pend.Int64
	id := nodePlanID(ctx, q, instance, p)
	if id <= 0 {
		return u, nil
	}
	var n sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM seat_subscriptions s JOIN seat_orders o ON o.order_ref=s.seat_ref
WHERE s.instance_id=? AND o.plan_id=? AND s.revoked_at=0 AND s.status NOT IN ('canceled','incomplete_expired') AND (s.period_end=0 OR s.period_end>?)`,
		instance, id, now).Scan(&n)
	if err != nil && !missingTable(err) {
		return u, err
	}
	u.Platform = n.Int64
	rep, err := LoadSeatReport(ctx, q, instance, now)
	if err != nil {
		return u, err
	}
	if rep != nil {
		u.Known, u.Local = true, rep.Local(id)
	}
	return u, nil
}

// PlanUses returns the live subscriptions of each of the owner's plans
// (by ref).
func (s *Service) PlanUses(owner, instanceID string, plans []Plan) (map[string]PlanUse, error) {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return nil, err
	}
	out := map[string]PlanUse{}
	ctx, now := context.Background(), s.now()
	for _, p := range plans {
		u, err := planUse(ctx, s.DB, instanceID, p, now)
		if err != nil {
			return nil, err
		}
		out[p.Ref] = u
	}
	return out, nil
}

// PlanSold returns the seats sold against each capped plan (by ref; plans
// without a cap are left out) and the cap in force.
func (s *Service) PlanSold(instanceID string, plans []Plan) (sold, caps map[string]int64) {
	sold, caps = map[string]int64{}, map[string]int64{}
	ctx, now := context.Background(), s.now()
	for _, p := range plans {
		id := nodePlanID(ctx, s.DB, instanceID, p)
		a, err := OfferAvailability(ctx, s.DB, instanceID, Offer{PlanID: id, Name: p.Name, Category: p.AICategory, Seats: p.Seats}, now)
		if err == nil && a.Max > 0 {
			sold[p.Ref], caps[p.Ref] = a.Sold, a.Max
		}
	}
	return sold, caps
}

// DeletePlan removes a plan nobody uses any more; the node removes it
// (plan and offer) at the next sync, since a managed plan missing from
// the document has been deleted. A plan still in use is refused with
// ErrPlanInUse (it can only be withdrawn).
func (s *Service) DeletePlan(owner, instanceID, ref string) error {
	return s.deletePlan(owner, instanceID, ref, false)
}

// DeletePlanAfterEnding is DeletePlan right after the owner ended the
// plan's hand-assigned seats (「结束这些席位并删除」, centre 90): only the
// centre's live subscriptions count, since the node's own seat report
// still lists the seats just ended until its next report.
func (s *Service) DeletePlanAfterEnding(owner, instanceID, ref string) error {
	return s.deletePlan(owner, instanceID, ref, true)
}

func (s *Service) deletePlan(owner, instanceID, ref string, platformOnly bool) error {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return err
	}
	if !ValidPlanRef(ref) {
		return ErrNoPlan
	}
	now := s.now()
	return s.tx(func(tx *sql.Tx) error {
		plans, err := loadPlans(tx, instanceID)
		if err != nil {
			return err
		}
		var p *Plan
		for i := range plans {
			if plans[i].Ref == ref {
				p = &plans[i]
			}
		}
		if p == nil {
			return ErrNoPlan
		}
		u, err := planUse(context.Background(), tx, instanceID, *p, now)
		if err != nil {
			return err
		}
		if u.InUse() && !(platformOnly && u.Platform == 0 && u.Pending == 0) {
			return ErrPlanInUse
		}
		if _, err := tx.Exec(`DELETE FROM node_plans WHERE ref=? AND instance_id=?`, ref, instanceID); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO auth_audit VALUES(?,?,?)`, owner, "node.plan_deleted:"+ref, now); err != nil && !missingTable(err) {
			return err
		}
		return bump(tx, instanceID, now)
	})
}

// ViewerBuyer is the signed-in customer's buyer ref on instance ("" when
// none yet): their own open checkout then does not count against them.
func ViewerBuyer(ctx context.Context, q Querier, customerID, instance string) string {
	if customerID == "" {
		return ""
	}
	var ref string
	if err := q.QueryRowContext(ctx, `SELECT buyer_ref FROM market_buyers WHERE customer_id=? AND instance_id=?`, customerID, instance).Scan(&ref); err != nil {
		return ""
	}
	return ref
}

// OpenCheckout is buyer's own Stripe checkout for offerID on instance
// that is still open (its URL; "" when none).
func OpenCheckout(ctx context.Context, q Querier, instance string, offerID int64, buyer string, now int64) string {
	if buyer == "" {
		return ""
	}
	var u string
	if err := q.QueryRowContext(ctx, `SELECT checkout_url FROM seat_orders WHERE instance_id=? AND offer_id=? AND buyer_ref=? AND status='open'
AND checkout_url<>'' AND created>? ORDER BY created DESC LIMIT 1`, instance, offerID, buyer, now-HoldTTL+300).Scan(&u); err != nil {
		return ""
	}
	return u
}

// ClaudeUse is the Claude seats of a node across all its Claude plans.
type ClaudeUse struct {
	Sold, Held int64
	// ByPlan is the seats sold per Claude node plan id.
	ByPlan map[int64]int64
}

// claudePlanIDs is the node plan ids (with seats per purchase) of every
// Claude plan of instance: main-site managed plans (node_plans) and the
// plans the node reports in its public offers.
func claudePlanIDs(ctx context.Context, q Querier, instance string) (map[int64]int64, error) {
	out := map[int64]int64{}
	var rows *sql.Rows
	var err error
	if lister, ok := q.(interface {
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	}); ok {
		rows, err = lister.QueryContext(ctx, `SELECT plan_id,ai_category,name,seats FROM node_plans WHERE instance_id=? AND plan_id>0`, instance)
		if err != nil && !missingTable(err) && !missingColumn(err) {
			return nil, err
		}
	}
	if err == nil && rows != nil {
		for rows.Next() {
			var id, seats int64
			var cat, name string
			if e := rows.Scan(&id, &cat, &name, &seats); e != nil {
				rows.Close()
				return nil, e
			}
			if IsClaude(cat, name) {
				out[id] = max(seats, 1)
			}
		}
		rows.Close()
	}
	var raw string
	err = q.QueryRowContext(ctx, `SELECT offers FROM instance_public_offers WHERE instance_id=?`, instance).Scan(&raw)
	if err == nil {
		var offers []struct {
			PlanID     int64  `json:"plan_id"`
			Name       string `json:"name"`
			AICategory string `json:"ai_category"`
			Seats      int64  `json:"seats"`
		}
		if json.Unmarshal([]byte(raw), &offers) == nil {
			for _, o := range offers {
				if o.PlanID > 0 && IsClaude(o.AICategory, o.Name) {
					if _, ok := out[o.PlanID]; !ok {
						out[o.PlanID] = max(o.Seats, 1)
					}
				}
			}
		}
	} else if !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
		return nil, err
	}
	return out, nil
}

// ClaudeNodeUse is the live Claude seats (platform + node-local users) and
// the seats open checkouts hold across every Claude plan of instance.
func ClaudeNodeUse(ctx context.Context, q Querier, instance string, now int64, excludeBuyer string) (ClaudeUse, error) {
	u := ClaudeUse{ByPlan: map[int64]int64{}}
	ids, err := claudePlanIDs(ctx, q, instance)
	if err != nil {
		return u, err
	}
	rep, err := LoadSeatReport(ctx, q, instance, now)
	if err != nil {
		return u, err
	}
	for id, seats := range ids {
		sold, err := PlatformSold(ctx, q, instance, id, now)
		if err != nil {
			return u, err
		}
		sold += rep.Local(id) * seats
		held, err := HeldSeats(ctx, q, instance, id, now, excludeBuyer)
		if err != nil {
			return u, err
		}
		u.ByPlan[id] = sold
		u.Sold += sold
		u.Held += held
	}
	return u, nil
}

// ClaudeRuleError is the plan editor's refusal with the node-wide numbers.
func ClaudeRuleError(limit, others, allowed int64) *Error {
	if allowed < 0 {
		allowed = 0
	}
	l, o, a := strconv.FormatInt(limit, 10), strconv.FormatInt(others, 10), strconv.FormatInt(allowed, 10)
	return &Error{ErrSeatRule.Code,
		"这个节点最多可卖 " + l + " 个 Claude 席位（所有 Claude 套餐合计）。其他 Claude 套餐已占用 " + o + " 个，这个套餐最多还能设 " + a + " 个。",
		"This node can sell at most " + l + " Claude seats (all Claude plans together). Other Claude plans take " + o + ", so this plan can have at most " + a + "."}
}

// ErrSaleHold: a pilot node (installed in Desktop test mode or under a
// per-account pilot) cannot put plans on sale until an administrator
// allows it (nodeinstall/salehold.go).
var ErrSaleHold = &Error{"sale_hold", "这个节点在测试中，管理员允许上架之前不能开售套餐。", "This node is in testing. Its plans can go on sale once an administrator allows it."}

func (s *Service) saleHeld(instanceID string) bool {
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM node_sale_hold WHERE instance_id=? AND released_at=0`, instanceID).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

// DeleteSharePlan removes the assign-only plan named name (a 「新建份额」
// share, centre 90) once no seat runs on it any more: the seat page calls
// it when the shares last row was deleted. The nodes own seat report is
// not consulted (it still lists the seat that just ended until its next
// report). Nothing happens for a plan on sale or a share still in use.
func (s *Service) DeleteSharePlan(owner, instanceID, name string) (bool, error) {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return false, err
	}
	now, done := s.now(), false
	err := s.tx(func(tx *sql.Tx) error {
		plans, err := loadPlans(tx, instanceID)
		if err != nil {
			return err
		}
		var p *Plan
		for i := range plans {
			if strings.EqualFold(strings.TrimSpace(plans[i].Name), strings.TrimSpace(name)) && plans[i].AssignOnly() {
				p = &plans[i]
			}
		}
		if p == nil || !s.autoShare(tx, instanceID, p.Name) {
			return nil
		}
		u, err := planUse(context.Background(), tx, instanceID, *p, now)
		if err != nil {
			return err
		}
		if u.Platform > 0 {
			return nil
		}
		if _, err := tx.Exec(`DELETE FROM node_plan_auto WHERE instance_id=? AND name=?`, instanceID, strings.ToLower(strings.TrimSpace(p.Name))); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM node_plans WHERE ref=? AND instance_id=?`, p.Ref, instanceID); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO auth_audit VALUES(?,?,?)`, owner, "node.share_plan_deleted:"+p.Ref, now); err != nil && !missingTable(err) {
			return err
		}
		done = true
		return bump(tx, instanceID, now)
	})
	return done, err
}
