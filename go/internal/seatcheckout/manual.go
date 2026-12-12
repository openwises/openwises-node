package seatcheckout

// manual.go — manually assigned seats (owner 2026-11-14: 「平台管理员/分享者
// 需要可以手动分配席位给使用者（也就是可以脱离平台支付）」).
//
// The platform admin (/admin/manual-seats, any node) or the node's owner
// (/account/nodes/seats, own nodes only) gives an existing OpenWises
// account a seat on one of the node's plans for a fixed time, without
// any Stripe charge. Such a seat is an ordinary main-site seat
// (seat_orders mode "manual", seat_subscriptions, seat_market), so it
//
//   - counts against the plan's seat cap and the 4 × Claude Max rule
//     (nodeconfig.PlatformSold counts every live seat_subscriptions row);
//     a grant is refused with ErrManualFull when the cap is full;
//   - reaches the node as a market seat: the node provisions the seat's
//     own workspace user exactly as for a paid seat, and that user is a
//     buyer for the owner-reserve split (market_seats);
//   - never renews: cancel_at_period_end = 1 from the start, no Stripe
//     subscription, so the health pass and Stripe actions skip it;
//   - ends at its end date: the node stops it at its access end and the
//     lifecycle pass handles the 30-day retention like a lapsed paid seat.
//
// Wire. A manual grant is a "grant" delivery with price_minor 0 whose
// "market" object carries "manual":true. Older nodes would read price 0
// as a grace period (and reject it for a new seat), so manual seats'
// deliveries go only to polls whose market announcement says
// "manual":true (instance web from the manual-seat node release); for
// any other poll they wait, as main-site seats wait for market-capable
// polls.
//
// Extend: a new grant delivery up to the new end (the node keeps
// expiry = max(current, end)). Revoke: the #39 revoke delivery (the seat
// ends now and is never granted again).
//
// Every grant, extend and revoke is written to auth_audit
// ("seat.manual_grant|manual_extend|manual_revoke:<seat>") with the
// actor, and to seat_manual_log with the note.
//
// TODO(platform fee): manual seats carry no payment, so no platform fee
// is charged and nothing enters the payout ledger. If the owner later
// wants a fee on manually assigned seats, charge it here (per grant
// month) — deliberately not built (owner 2026-11-14).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"openwises/platform/internal/adminop"
	"openwises/platform/internal/bans"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/instanceoffers"
	"openwises/platform/internal/nodeconfig"
)

// ModeManual is seat_orders.mode of a manually assigned seat.
const ModeManual = "manual"

// ManualMaxSeconds bounds a manual seat's end (the node accepts a grant
// end at most 400 days ahead).
const ManualMaxSeconds = 366 * 86400

// ManualNoteMax is the longest note (runes).
const ManualNoteMax = 300

// ManualSchema is the additive DDL (applied with Schema).
var ManualSchema = []string{
	// One row per manual seat. start_at: access starts (the first grant
	// is queued then); granted: the first grant was queued.
	`CREATE TABLE IF NOT EXISTS seat_manual(seat_ref TEXT PRIMARY KEY,customer_id TEXT NOT NULL,instance_id TEXT NOT NULL,
    actor TEXT NOT NULL,note TEXT NOT NULL DEFAULT '',start_at INTEGER NOT NULL,granted INTEGER NOT NULL DEFAULT 0,
    created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS seat_manual_instance ON seat_manual(instance_id,created)`,
	`CREATE TABLE IF NOT EXISTS seat_manual_log(id TEXT PRIMARY KEY,seat_ref TEXT NOT NULL,action TEXT NOT NULL,actor TEXT NOT NULL,
    end_at INTEGER NOT NULL DEFAULT 0,note TEXT NOT NULL DEFAULT '',at INTEGER NOT NULL)`,
}

func init() { Schema = append(Schema, ManualSchema...) }

// Manual refusals.
var (
	ErrManualDenied     = &Error{"manual_denied", "无权执行此操作。", "You cannot perform this operation."}
	ErrManualUnverified = &Error{"manual_unverified", "该邮箱尚未完成验证，验证后才能分配席位。对方登录时会收到新的验证邮件。", "This e-mail is not verified yet; a seat can be assigned only after verification. The user gets a new verification e-mail when they sign in."}
	ErrNoAccount        = &Error{"no_account", "该邮箱还没有注册 OpenWises 账号", "This e-mail has no OpenWises account yet"}
	ErrManualPlan       = &Error{"manual_plan", "找不到这个套餐，请从列表里选择。", "Plan not found; choose one from the list."}
	ErrManualNode       = &Error{"manual_node", "找不到这个节点，或它不是你的节点。", "Node not found, or it is not your node."}
	ErrManualDates      = &Error{"manual_dates", "请填写有效的开始和结束日期：结束晚于今天和开始日期，最长一年。", "Enter valid dates: the end must be after today and the start, at most one year ahead."}
	ErrManualFull       = &Error{"manual_full", "这个套餐的席位已满（每个 Claude Max 账号最多 4 个席位、每个 Ultra 账号最多 8 个），不能再分配。", "This plan's seats are full (at most 4 seats per Claude Max account and 8 per Ultra account); no seat can be assigned."}
	ErrManualNote       = &Error{"manual_note", "备注最多 300 个字。", "The note can be at most 300 characters."}
	ErrManualEnded      = &Error{"manual_ended", "这个席位已收回，不能再延长。", "This seat was revoked and cannot be extended."}
	ErrManualExtend     = &Error{"manual_extend", "新的结束日期要晚于当前结束日期，最长一年。", "The new end date must be after the current one, at most one year ahead."}
	ErrManualUnknown    = &Error{"manual_unknown", "找不到这个手动分配的席位。", "Manually assigned seat not found."}
)

// ManualErrors lists the manual refusals (pages map codes back to text).
var ManualErrors = []*Error{ErrRestricted, ErrManualDenied, ErrNoAccount, ErrManualPlan, ErrManualNode, ErrManualDates, ErrManualFull, ErrManualNote, ErrManualEnded,
	ErrManualExtend, ErrManualUnknown, ErrSoldOut}

// ManualErrorByCode returns the refusal with code (nil when unknown).
func ManualErrorByCode(code string) *Error {
	for _, e := range ManualErrors {
		if e.Code == code {
			return e
		}
	}
	return nil
}

// ManualGrant is one grant request. Owner != "" restricts it to that
// owner's nodes (the sharer area); "" = platform admin.
type ManualGrant struct {
	InstanceID string
	OfferID    int64
	Email      string
	Start, End int64
	Note       string
	Actor      string
	Owner      string
	// OverLimit is the platform administrator's reason to grant beyond the
	// node's Claude limit (「超出上限（原因）」); audited. Owners cannot.
	OverLimit string
	// Ref is the seat ref to use ("" = a new one); a waiting assignment
	// keeps its ref when it activates (manual_pending.go).
	Ref string
}

// ManualSeat is one manual seat as the admin and owner pages list it.
type ManualSeat struct {
	SeatRef, InstanceID, CustomerID, Email, PlanName, Actor, Note, Status string
	Seats, Start, End, Created, RevokedAt                                 int64
	Delivered                                                             bool
}

// Active reports whether the seat is running or about to start.
func (m *ManualSeat) Active(now int64) bool { return m.Status != "revoked" && m.End > now }

// ManualPlan is one plan a seat can be assigned on.
type ManualPlan struct {
	OfferID          int64
	Name, AICategory string
	NameEn           string // the English plan name (Name is the Chinese one)
	Seats            int64
	Enabled          bool
	PlanID           int64
	// Seat facts for the admin picker (best effort; Limited false = no cap known).
	Limited              bool
	Remaining, Max, Sold int64
}

// ManualMonthsEnd is start + months calendar months (UTC).
func ManualMonthsEnd(start int64, months int) int64 {
	return time.Unix(start, 0).In(ManualZone).AddDate(0, months, 0).Unix()
}

// ManualZone is the one calendar of manual-seat dates (UTC+8, the same as
// every seat date the buyer sees): a date typed or shown as 2026-12-20
// means midnight of that day in UTC+8.
var ManualZone = time.FixedZone("UTC+8", 8*3600)

// ParseManualDate parses "2006-01-02" as UTC+8 midnight (0 when invalid).
func ParseManualDate(v string) int64 {
	t, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(v), ManualZone)
	if err != nil {
		return 0
	}
	return t.Unix()
}

func snapshotOffers(ctx context.Context, c *sql.Conn, instance string) (string, []instanceoffers.Offer, error) {
	var owner, raw string
	err := c.QueryRowContext(ctx, `SELECT owner_id,offers FROM instance_public_offers WHERE instance_id=?`, instance).Scan(&owner, &raw)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	var offers []instanceoffers.Offer
	if json.Unmarshal([]byte(raw), &offers) != nil {
		return owner, nil, nil
	}
	return owner, offers, nil
}

// nodeOwner is the instance's binding owner ("" when none).
func nodeOwner(ctx context.Context, c *sql.Conn, instance string) (string, error) {
	var owner string
	err := c.QueryRowContext(ctx, `SELECT owner_id FROM license_authority_bindings WHERE instance_id=?`, instance).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return "", nil
	}
	return owner, err
}

// resolveNode accepts a node id or its public hostname and returns the
// instance id (the input when no hostname matches).
func resolveNode(ctx context.Context, c *sql.Conn, v string) string {
	v = strings.TrimSpace(v)
	h := bareNodeLabel(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(v), "https://"), "http://"), "/"))
	if hostnameRe.MatchString(h) {
		var id string
		if c.QueryRowContext(ctx, `SELECT instance_id FROM instance_connector_delivery WHERE lower(hostname)=? LIMIT 1`, h).Scan(&id) == nil && id != "" {
			return id
		}
	}
	return v
}

// resolve runs resolveNode in its own read transaction (on PostgreSQL a
// failed lookup must not abort the caller's transaction).
func (s *Service) resolve(node string) string { return s.resolveFor(node, "") }

// resolveFor also accepts a city or country/region name when exactly one
// node (of owner, when set) matches it.
func (s *Service) resolveFor(node, owner string) string {
	id := strings.TrimSpace(node)
	_ = s.Run(false, func(c *sql.Conn) error {
		id = resolveNode(context.Background(), c, node)
		var known int
		if c.QueryRowContext(context.Background(), `SELECT count(*) FROM license_authority_bindings WHERE instance_id=?`, id).Scan(&known) != nil || known == 0 {
			if nodes, err := manualNodes(context.Background(), c, owner, s.Now()); err == nil {
				if m := MatchManualNodes(nodes, node); len(m) == 1 {
					id = m[0].InstanceID
				}
			}
		}
		return nil
	})
	return id
}

func checkNode(ctx context.Context, c *sql.Conn, instance, owner string, now int64) error {
	if !instanceIDRe.MatchString(instance) {
		return ErrManualNode
	}
	var bound, status string
	var end int64
	err := c.QueryRowContext(ctx, `SELECT owner_id,status,entitlement_end FROM license_authority_bindings WHERE instance_id=?`, instance).Scan(&bound, &status, &end)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrManualNode
	}
	if err != nil {
		return err
	}
	if bound == "" || status != "active" || end <= now || (owner != "" && bound != owner) {
		return ErrManualNode
	}
	// -14b: no new or extended manual seats on a banned sharer's node.
	if bans.SharerRestricted(ctx, c, bound) != nil {
		return ErrRestricted
	}
	return nil
}

// ManualPlans lists the plans of node (id or hostname; owner != "": must
// own it) and returns its instance id.
func (s *Service) ManualPlans(node, owner string) (string, []ManualPlan, error) {
	var out []ManualPlan
	instance := s.resolveFor(node, owner)
	err := s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		if err := checkNode(ctx, c, instance, owner, s.Now()); err != nil {
			return err
		}
		_, offers, err := snapshotOffers(ctx, c, instance)
		if err != nil {
			return err
		}
		for _, o := range offers {
			out = append(out, ManualPlan{OfferID: o.ID, Name: PlanName(o, "zh"), NameEn: PlanName(o, "en"), AICategory: o.AICategory, Seats: o.Seats, Enabled: o.Enabled, PlanID: o.PlanID})
		}
		return nil
	})
	if err == nil {
		now := s.Now()
		for i := range out {
			_ = s.Run(false, func(c *sql.Conn) error {
				planAvailability(context.Background(), c, instance, &out[i], out[i].PlanID, now)
				return nil
			})
		}
	}
	return instance, out, err
}

func manualAudit(ctx context.Context, c *sql.Conn, actor, action, seat string, end int64, note string, now int64) error {
	if _, err := c.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor, "seat."+action+":"+seat, now); err != nil {
		return err
	}
	_, err := c.ExecContext(ctx, `INSERT INTO seat_manual_log(id,seat_ref,action,actor,end_at,note,at) VALUES(?,?,?,?,?,?,?)`, newRef(), seat, action, actor, end, note, now)
	return err
}

func manualGrantRef(seat string, end int64) string {
	return deriveRef("manual-grant", seat+":"+itoa64(end))
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }

// WithManualAdminContext returns a per-invocation copy; the shared service is never mutated.
func (s *Service) WithManualAdminContext(ctx context.Context) *Service {
	clone := *s
	clone.manualAdminContext = ctx
	return &clone
}

func (s *Service) authorizeManual(actor, owner string) error {
	if owner != "" {
		if strings.ContainsAny(owner, "\r\n\x00") {
			return ErrManualDenied
		}
		if actor == "owner:"+owner || s.operatorAllowed(actor) {
			return nil
		}
		return ErrManualDenied
	}
	if !strings.HasPrefix(actor, "admin:") || s.ManualAdminAuthorize == nil {
		return ErrManualDenied
	}
	if err := s.ManualAdminAuthorize(s.manualAdminContext, strings.TrimPrefix(actor, "admin:")); err != nil {
		return ErrManualDenied
	}
	return nil
}

// OperatorActorPrefix starts the audited actor of an ow-adminop grant.
const OperatorActorPrefix = "operator:"

// operatorAllowed: an ow-adminop operator acting under a node owner's
// rules ("operator:<name>", go-centre-89). Only inside the trusted channel
// invocation that carries that operator with a reason, or when the worker
// activates a waiting row the operator saved.
func (s *Service) operatorAllowed(actor string) bool {
	name, ok := strings.CutPrefix(actor, OperatorActorPrefix)
	if !ok || name == "" {
		return false
	}
	if s.manualResume {
		return true
	}
	if s.manualOperator == "" || s.ManualAdminAuthorize == nil {
		return false
	}
	n, reason, ok := adminop.Parse(s.manualOperator)
	if !ok || n != name || strings.TrimSpace(reason) == "" {
		return false
	}
	return s.ManualAdminAuthorize(s.manualAdminContext, s.manualOperator) == nil
}

func manualAccount(ctx context.Context, c *sql.Conn, id string) error {
	var verified, disabled int64
	if err := c.QueryRowContext(ctx, `SELECT verified,disabled FROM accounts WHERE id=?`, id).Scan(&verified, &disabled); err != nil {
		return ErrNoAccount
	}
	if disabled != 0 {
		return ErrNoAccount
	}
	if verified != 1 {
		return ErrManualUnverified
	}
	return nil
}
func manualNote(note string) bool {
	return utf8.ValidString(note) && utf8.RuneCountInString(note) <= ManualNoteMax && !strings.ContainsAny(note, "\x00")
}

// GrantManual assigns a seat and returns its seat ref.
func (s *Service) GrantManual(g ManualGrant) (string, error) {
	g.Email = strings.ToLower(strings.TrimSpace(g.Email))
	g.Note = strings.TrimSpace(g.Note)
	if !manualNote(g.Note) {
		return "", ErrManualNote
	}
	if g.Email == "" || len(g.Email) > 254 || !strings.Contains(g.Email, "@") {
		return "", ErrNoAccount
	}
	if err := s.authorizeManual(g.Actor, g.Owner); err != nil {
		return "", err
	}
	now := s.Now()
	if g.Start <= 0 || g.End <= g.Start || g.End <= now || g.End > now+ManualMaxSeconds {
		return "", ErrManualDates
	}
	ref := newRef()
	if g.Ref != "" {
		if !ValidOrderRef(g.Ref) {
			return "", ErrManualUnknown
		}
		ref = g.Ref
	}
	g.InstanceID = s.resolve(g.InstanceID)
	err := s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		if err := checkNode(ctx, c, g.InstanceID, g.Owner, now); err != nil {
			return err
		}
		if g.Owner != "" {
			if err := manualAccount(ctx, c, g.Owner); err != nil {
				return ErrManualDenied
			}
		}
		// Serialise seat assignment per node (as start does).
		if _, err := c.ExecContext(ctx, `UPDATE instance_public_offers SET reported_at=reported_at WHERE instance_id=?`, g.InstanceID); err != nil && !missingTable(err) {
			return err
		}
		var customer string
		err := c.QueryRowContext(ctx, `SELECT id FROM accounts WHERE lower(email)=?`, g.Email).Scan(&customer)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoAccount
		}
		if err != nil {
			return err
		}
		if err := manualAccount(ctx, c, customer); err != nil {
			return err
		}
		owner, offers, err := snapshotOffers(ctx, c, g.InstanceID)
		if err != nil {
			return err
		}
		var offer *instanceoffers.Offer
		for i := range offers {
			if offers[i].ID == g.OfferID {
				offer = &offers[i]
			}
		}
		bound, err := nodeOwner(ctx, c, g.InstanceID)
		if err != nil {
			return err
		}
		if err := manualAccount(ctx, c, bound); err != nil {
			return ErrManualNode
		}
		if offer == nil || owner == "" || owner != bound || offer.Seats < 1 || offer.PlanID < 0 || !instanceoffers.ValidCurrency(offer.Currency) {
			return ErrManualPlan
		}
		av, err := nodeconfig.OfferAvailability(ctx, c, g.InstanceID, nodeconfig.Offer{PlanID: offer.PlanID, Name: offer.Name, Category: offer.AICategory, Seats: offer.Seats}, now)
		if err != nil {
			return err
		}
		over := false
		if av.SoldOut(max(offer.Seats, 1)) {
			// Only the node-wide Claude limit may be exceeded, only by a
			// platform administrator, only with a written reason.
			if g.Owner != "" || strings.TrimSpace(g.OverLimit) == "" || !av.ClaudeNode {
				return ErrManualFull
			}
			over = true
		}
		buyer, err := marketBuyerRef(ctx, c, customer, g.InstanceID, now)
		if err != nil {
			return err
		}
		cur := offer.Currency
		if !instanceoffers.ValidCurrency(cur) {
			cur = "USD"
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO seat_orders(order_ref,instance_id,offer_id,plan_id,plan_name,seats,period,owner_uid,buyer_ref,
price_minor,currency,mode,status,paid_at,created,updated) VALUES(?,?,?,?,?,?,?,?,?,0,?,?,?,?,?,?)`,
			ref, g.InstanceID, offer.ID, offer.PlanID, offer.Name, max(offer.Seats, 1), offer.Period, owner, buyer, cur, ModeManual, StatusPaid, now, now, now); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO seat_subscriptions(seat_ref,subscription_id,instance_id,owner_uid,buyer_ref,offer_id,status,period_end,
cancel_at_period_end,cancel_reason,created,updated) VALUES(?,'',?,?,?,?,'active',?,1,?,?,?)`, ref, g.InstanceID, owner, buyer, offer.ID, g.End, ModeManual, now, now); err != nil {
			return err
		}
		if err := insertMarketSeat(ctx, c, ref, customer, g.InstanceID, buyer, now); err != nil {
			return err
		}
		granted := int64(0)
		if g.Start <= now {
			granted = 1
			if err := queueDelivery(ctx, c, manualGrantRef(ref, g.End), ref, g.InstanceID, KindGrant, "", g.End, now); err != nil {
				return err
			}
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO seat_manual(seat_ref,customer_id,instance_id,actor,note,start_at,granted,created,updated) VALUES(?,?,?,?,?,?,?,?,?)`,
			ref, customer, g.InstanceID, g.Actor, g.Note, g.Start, granted, now, now); err != nil {
			return err
		}
		if over {
			if err := manualAudit(ctx, c, g.Actor, "manual_over_limit", ref, g.End, strings.TrimSpace(g.OverLimit), now); err != nil {
				return err
			}
		}
		return manualAudit(ctx, c, g.Actor, "manual_grant", ref, g.End, g.Note, now)
	})
	if err != nil {
		return "", err
	}
	return ref, nil
}

// manualSeat loads a manual seat for a change (owner != "": must own
// its node).
func manualSeat(ctx context.Context, c *sql.Conn, seat, owner string) (*Order, string, int64, int64, int64, error) {
	if !ValidOrderRef(seat) {
		return nil, "", 0, 0, 0, ErrManualUnknown
	}
	var instance, mode string
	var start, granted int64
	err := c.QueryRowContext(ctx, `SELECT x.instance_id,x.start_at,x.granted,o.mode FROM seat_manual x JOIN seat_orders o ON o.order_ref=x.seat_ref WHERE x.seat_ref=?`, seat).Scan(&instance, &start, &granted, &mode)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", 0, 0, 0, ErrManualUnknown
	}
	if err != nil {
		return nil, "", 0, 0, 0, err
	}
	if owner != "" {
		if bound, err := nodeOwner(ctx, c, instance); err != nil {
			return nil, "", 0, 0, 0, err
		} else if bound != owner {
			return nil, "", 0, 0, 0, ErrManualUnknown
		}
	}
	o, err := loadOrder(ctx, c, `order_ref=?`, seat)
	if err != nil || o == nil {
		if err == nil {
			err = ErrManualUnknown
		}
		return nil, "", 0, 0, 0, err
	}
	if o.InstanceID != instance || mode != ModeManual || o.Status != StatusPaid || o.PriceMinor != 0 || o.PaidMinor != 0 || o.PaidCurrency != "" || o.SessionID != "" || o.PaymentIntent != "" {
		return nil, "", 0, 0, 0, ErrManualUnknown
	}
	var status, subscription, subInstance, subOwner, subBuyer string
	var end int64
	if err := c.QueryRowContext(ctx, `SELECT status,period_end,subscription_id,instance_id,owner_uid,buyer_ref FROM seat_subscriptions WHERE seat_ref=?`, seat).Scan(&status, &end, &subscription, &subInstance, &subOwner, &subBuyer); err != nil {
		return nil, "", 0, 0, 0, err
	}
	if subscription != "" || subInstance != o.InstanceID || subOwner != o.OwnerUID || subBuyer != o.BuyerRef {
		return nil, "", 0, 0, 0, ErrManualUnknown
	}
	return o, status, end, start, granted, nil
}

// ExtendManual moves a manual seat's end to end (later than now and the
// current end, at most a year ahead). An expired seat inside its 30-day
// retention comes back (the node revives the same user).
func (s *Service) ExtendManual(seat string, end int64, actor, owner, note string) error {
	if err := s.authorizeManual(actor, owner); err != nil {
		return err
	}
	note = strings.TrimSpace(note)
	if !manualNote(note) {
		return ErrManualNote
	}
	return s.Run(true, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		o, status, cur, start, granted, err := manualSeat(ctx, c, seat, owner)
		if err != nil {
			return err
		}
		if status == "revoked" || cur+RetentionSeconds <= now {
			return ErrManualEnded
		}
		if err := checkNode(ctx, c, o.InstanceID, owner, now); err != nil {
			return err
		}
		if owner != "" {
			if err := manualAccount(ctx, c, owner); err != nil {
				return ErrManualDenied
			}
		}
		var customer string
		if err := c.QueryRowContext(ctx, `SELECT customer_id FROM seat_manual WHERE seat_ref=?`, seat).Scan(&customer); err != nil {
			return err
		}
		if err := manualAccount(ctx, c, customer); err != nil {
			return err
		}
		bound, err := nodeOwner(ctx, c, o.InstanceID)
		if err != nil {
			return err
		}
		if bound != o.OwnerUID {
			return ErrManualNode
		}
		if cur <= now || status != "active" {
			if _, err := c.ExecContext(ctx, `UPDATE instance_public_offers SET reported_at=reported_at WHERE instance_id=?`, o.InstanceID); err != nil {
				return err
			}
			offerOwner, offers, err := snapshotOffers(ctx, c, o.InstanceID)
			if err != nil {
				return err
			}
			var selected *instanceoffers.Offer
			for i := range offers {
				if offers[i].ID == o.OfferID && offers[i].PlanID == o.PlanID && offers[i].Name == o.PlanName && offers[i].Seats == o.Seats {
					selected = &offers[i]
				}
			}
			if selected == nil || offerOwner != bound {
				return ErrManualPlan
			}
			av, err := nodeconfig.OfferAvailability(ctx, c, o.InstanceID, nodeconfig.Offer{PlanID: o.PlanID, Name: o.PlanName, Category: selected.AICategory, Seats: o.Seats}, now)
			if err != nil {
				return err
			}
			if av.SoldOut(o.Seats) {
				return ErrManualFull
			}
		}
		if end <= cur || end <= now || end > now+ManualMaxSeconds {
			return ErrManualExtend
		}
		if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET status='active',period_end=?,pending_action='',updated=? WHERE seat_ref=?`, end, now, seat); err != nil {
			return err
		}
		if granted == 1 || start <= now {
			if err := queueDelivery(ctx, c, manualGrantRef(seat, end), seat, o.InstanceID, KindGrant, "", end, now); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, `UPDATE seat_manual SET granted=1,updated=? WHERE seat_ref=?`, now, seat); err != nil {
				return err
			}
		}
		return manualAudit(ctx, c, actor, "manual_extend", seat, end, note, now)
	})
}

// RevokeManual ends a manual seat now (the #39 revoke delivery).
func (s *Service) RevokeManual(seat, actor, owner, note string) error {
	if err := s.authorizeManual(actor, owner); err != nil {
		return err
	}
	note = strings.TrimSpace(note)
	if !manualNote(note) {
		return ErrManualNote
	}
	return s.Run(true, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		o, status, _, _, _, err := manualSeat(ctx, c, seat, owner)
		if err != nil {
			return err
		}
		if status == "revoked" {
			return nil
		}
		if owner != "" {
			if err := manualAccount(ctx, c, owner); err != nil {
				return ErrManualDenied
			}
		}
		if err := revokeSeat(ctx, c, o, now); err != nil {
			return err
		}
		// No Stripe subscription: nothing for ProcessActions to do.
		if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='' WHERE seat_ref=?`, seat); err != nil {
			return err
		}
		return manualAudit(ctx, c, actor, "manual_revoke", seat, 0, note, now)
	})
}

// ManualSeats lists manual seats, newest first: of instance when set, of
// owner's nodes when owner is set, else all (<= 500).
func (s *Service) ManualSeats(instance, owner string) ([]ManualSeat, error) {
	return s.ManualSeatsPage(instance, owner, 0, 500)
}

const ManualPageSize = 20

func (s *Service) ManualSeatsPage(instance, owner string, offset, limit int) ([]ManualSeat, error) {
	if offset < 0 || offset > 1000000 || limit < 1 || limit > 500 {
		return nil, ErrManualUnknown
	}
	var out []ManualSeat
	err := s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		q := `SELECT x.seat_ref,x.instance_id,x.customer_id,COALESCE(a.email,''),o.plan_name,o.seats,x.actor,x.note,s.status,x.start_at,s.period_end,
x.created,s.revoked_at,(SELECT count(*) FROM seat_deliveries d WHERE d.seat_ref=x.seat_ref AND d.kind='grant' AND d.acked_at>0)
FROM seat_manual x JOIN seat_orders o ON o.order_ref=x.seat_ref JOIN seat_subscriptions s ON s.seat_ref=x.seat_ref
LEFT JOIN accounts a ON a.id=x.customer_id WHERE 1=1`
		var args []any
		if instance != "" {
			q += ` AND x.instance_id=?`
			args = append(args, instance)
		}
		if owner != "" {
			q += ` AND x.instance_id IN (SELECT instance_id FROM license_authority_bindings WHERE owner_id=?)`
			args = append(args, owner)
		}
		rows, err := c.QueryContext(ctx, q+` ORDER BY x.created DESC,x.seat_ref LIMIT ? OFFSET ?`, append(args, limit, offset)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m ManualSeat
			var delivered int64
			if err := rows.Scan(&m.SeatRef, &m.InstanceID, &m.CustomerID, &m.Email, &m.PlanName, &m.Seats, &m.Actor, &m.Note, &m.Status,
				&m.Start, &m.End, &m.Created, &m.RevokedAt, &delivered); err != nil {
				return err
			}
			m.Delivered = delivered > 0
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

// ManualPass queues the first grant of manual seats whose start date has
// come (worker ticker). It returns how many it queued.
func (s *Service) ManualPass(ctx context.Context) (int, error) {
	// Waiting assignments whose plan the node has published since
	// (manual_pending.go; the offers report hook usually got there first).
	if k, err := s.ActivatePendingManual(ctx, ""); err != nil {
		s.logf("seatcheckout: pending manual seats: %v", err)
	} else if k > 0 {
		s.logf("seatcheckout: pending manual seats active: %d", k)
	}
	n := 0
	err := s.Run(true, func(c *sql.Conn) error {
		now := s.Now()
		rows, err := c.QueryContext(ctx, `SELECT x.seat_ref,x.instance_id,s.period_end FROM seat_manual x
 JOIN seat_subscriptions s ON s.seat_ref=x.seat_ref JOIN seat_orders o ON o.order_ref=x.seat_ref
 JOIN accounts a ON a.id=x.customer_id JOIN accounts own ON own.id=o.owner_uid
 JOIN license_authority_bindings b ON b.instance_id=x.instance_id
WHERE x.granted=0 AND x.start_at<=? AND s.status='active' AND s.period_end>?
 AND o.mode='manual' AND o.price_minor=0 AND o.session_id='' AND o.payment_intent='' AND o.instance_id=x.instance_id
 AND s.instance_id=x.instance_id AND s.owner_uid=o.owner_uid AND s.buyer_ref=o.buyer_ref AND s.subscription_id=''
 AND a.verified=1 AND a.disabled=0 AND own.verified=1 AND own.disabled=0
 AND b.owner_id=o.owner_uid AND b.status='active' AND b.entitlement_end>?
 ORDER BY x.start_at,x.seat_ref LIMIT 200`, now, now, now)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		type due struct {
			seat, instance string
			end            int64
		}
		var list []due
		for rows.Next() {
			var d due
			if err := rows.Scan(&d.seat, &d.instance, &d.end); err != nil {
				rows.Close()
				return err
			}
			list = append(list, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, d := range list {
			var customer, owner string
			if err := c.QueryRowContext(ctx, `SELECT x.customer_id,o.owner_uid FROM seat_manual x JOIN seat_orders o ON o.order_ref=x.seat_ref WHERE x.seat_ref=? AND o.mode='manual' AND o.price_minor=0 AND o.session_id='' AND o.payment_intent=''`, d.seat).Scan(&customer, &owner); err != nil {
				return err
			}
			var eligible int
			if err := c.QueryRowContext(ctx, `SELECT count(*) FROM accounts a JOIN license_authority_bindings b ON b.instance_id=? WHERE a.id=? AND a.verified=1 AND a.disabled=0 AND b.owner_id=? AND b.status='active' AND b.entitlement_end>?`, d.instance, customer, owner, now).Scan(&eligible); err != nil {
				return err
			}
			if eligible != 1 {
				continue
			}
			if err := queueDelivery(ctx, c, manualGrantRef(d.seat, d.end), d.seat, d.instance, KindGrant, "", d.end, now); err != nil {
				return err
			}
			if _, err := c.ExecContext(ctx, `UPDATE seat_manual SET granted=1,updated=? WHERE seat_ref=?`, now, d.seat); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}
