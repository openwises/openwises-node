package seatcheckout

// gift.go — the sharer's gift seat (Kris 2026-11-29).
//
// A node owner gives one seat on one of the node's plans to another
// OpenWises account, free: no payment, no fee. Strictly at most one gift
// per node at a time (pending or running). The recipient must accept
// (e-mail + in-app notice); only then is the seat provisioned, exactly as
// a manual seat by the owner (GrantManual, actor owner:<id>), so it counts
// toward the plan's seat cap and the node-wide Claude limit (已售 n/N, no
// oversell). The owner can revoke it at any time (RevokeManual). The
// owner's own use is never a gift (the owner cannot gift to themself).
//
// seat_gifts keeps the gift's life: pending -> active (accepted) or
// declined / withdrawn (owner, before acceptance); active -> revoked
// (owner) or simply ends at its end date. Badges look a seat up with
// GiftSeats.

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"openwises/platform/internal/nodeconfig"
)

// Gift statuses.
const (
	GiftPending   = "pending"
	GiftActive    = "active"
	GiftDeclined  = "declined"
	GiftWithdrawn = "withdrawn"
	GiftRevoked   = "revoked"
)

// GiftDurations are the offered lengths in days; 0 = 长期 (long term, the
// longest a manual seat may run: GiftLongDays).
var GiftDurations = []int64{7, 30, 0}

// GiftLongDays is the length of a 长期 gift (a manual seat ends at most
// ManualMaxSeconds ahead).
const GiftLongDays = 365

// GiftNote is the seat_manual note of a gift seat.
const GiftNote = "gift"

// GiftSchema is the additive DDL (applied with Schema).
var GiftSchema = []string{
	`CREATE TABLE IF NOT EXISTS seat_gifts(id TEXT PRIMARY KEY,instance_id TEXT NOT NULL,owner_id TEXT NOT NULL,recipient_id TEXT NOT NULL,
    offer_id INTEGER NOT NULL,days INTEGER NOT NULL,status TEXT NOT NULL,seat_ref TEXT NOT NULL DEFAULT '',created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS seat_gifts_instance ON seat_gifts(instance_id,status)`,
	`CREATE INDEX IF NOT EXISTS seat_gifts_recipient ON seat_gifts(recipient_id,status)`,
}

func init() { Schema = append(Schema, GiftSchema...) }

// Gift refusals.
var (
	ErrGiftLimit    = &Error{"gift_limit", "这个节点已经有一个赠送席位（每个节点同时最多 1 个）。收回或等它结束后才能再赠送。", "This node already has a gift seat (at most 1 per node at a time). Revoke it or wait until it ends before giving another."}
	ErrGiftSelf     = &Error{"gift_self", "不能把席位赠送给自己。", "You cannot give a seat to yourself."}
	ErrGiftDuration = &Error{"gift_duration", "请选择赠送时长：7 天、30 天或长期。", "Choose how long: 7 days, 30 days or long term."}
	ErrGiftUnknown  = &Error{"gift_unknown", "找不到这个赠送，或它已经处理过。", "Gift not found, or it was already handled."}
)

func init() {
	ManualErrors = append(ManualErrors, ErrGiftLimit, ErrGiftSelf, ErrGiftDuration, ErrGiftUnknown)
}

// Gift is one gift as the owner, recipient and admin pages list it.
type Gift struct {
	ID, InstanceID, OwnerID, RecipientID, RecipientEmail, OwnerEmail, Status, SeatRef, PlanName string
	OfferID, Days, Created, Updated, End                                                        int64
}

// Long reports a 长期 gift.
func (g *Gift) Long() bool { return g.Days == 0 }

func validGiftDays(d int64) bool {
	for _, x := range GiftDurations {
		if x == d {
			return true
		}
	}
	return false
}

func giftEnd(days, now int64) int64 {
	if days == 0 {
		days = GiftLongDays
	}
	return now + days*86400
}

// liveGift returns the node's pending or running gift id ("" = none). A
// gift counts while pending, or while active and its seat has not ended.
func liveGift(ctx context.Context, c *sql.Conn, instance string, now int64) (string, error) {
	rows, err := c.QueryContext(ctx, `SELECT g.id,g.status,g.seat_ref,COALESCE(s.period_end,0),COALESCE(s.status,'') FROM seat_gifts g
 LEFT JOIN seat_subscriptions s ON s.seat_ref=g.seat_ref WHERE g.instance_id=? AND g.status IN ('pending','active')`, instance)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var id, st, seat, sst string
		var end int64
		if err := rows.Scan(&id, &st, &seat, &end, &sst); err != nil {
			return "", err
		}
		if st == GiftPending || (end > now && sst != "revoked" && sst != "canceled") {
			return id, nil
		}
	}
	return "", rows.Err()
}

// CreateGift records a pending gift from owner on instance to the account
// with email; it returns the gift id and the recipient's account id.
func (s *Service) CreateGift(owner, instance string, offerID int64, email string, days int64) (string, string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !validGiftDays(days) {
		return "", "", ErrGiftDuration
	}
	if email == "" || len(email) > 254 || !strings.Contains(email, "@") {
		return "", "", ErrNoAccount
	}
	if owner == "" || strings.ContainsAny(owner, "\r\n\x00") {
		return "", "", ErrManualDenied
	}
	instance = s.resolveFor(instance, owner)
	id := newRef()
	var recipient string
	err := s.Run(true, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		if err := checkNode(ctx, c, instance, owner, now); err != nil {
			return err
		}
		if err := manualAccount(ctx, c, owner); err != nil {
			return ErrManualDenied
		}
		// Serialise per node (as GrantManual does).
		if _, err := c.ExecContext(ctx, `UPDATE instance_public_offers SET reported_at=reported_at WHERE instance_id=?`, instance); err != nil && !missingTable(err) {
			return err
		}
		err := c.QueryRowContext(ctx, `SELECT id FROM accounts WHERE lower(email)=?`, email).Scan(&recipient)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoAccount
		}
		if err != nil {
			return err
		}
		if recipient == owner {
			return ErrGiftSelf
		}
		if err := manualAccount(ctx, c, recipient); err != nil {
			return err
		}
		if live, err := liveGift(ctx, c, instance, now); err != nil {
			return err
		} else if live != "" {
			return ErrGiftLimit
		}
		if err := giftRoom(ctx, c, instance, offerID, now); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO seat_gifts(id,instance_id,owner_id,recipient_id,offer_id,days,status,seat_ref,created,updated) VALUES(?,?,?,?,?,?,?,'',?,?)`,
			id, instance, owner, recipient, offerID, days, GiftPending, now, now); err != nil {
			return err
		}
		_, err = c.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "owner:"+owner, "seat.gift_create:"+id, now)
		return err
	})
	if err != nil {
		return "", "", err
	}
	return id, recipient, nil
}

// giftRoom refuses a gift on a plan that is not offered or has no room.
func giftRoom(ctx context.Context, c *sql.Conn, instance string, offerID, now int64) error {
	_, offers, err := snapshotOffers(ctx, c, instance)
	if err != nil {
		return err
	}
	for _, o := range offers {
		if o.ID != offerID {
			continue
		}
		if o.Seats < 1 || o.PlanID < 0 {
			return ErrManualPlan
		}
		av, err := nodeconfig.OfferAvailability(ctx, c, instance, nodeconfig.Offer{PlanID: o.PlanID, Name: o.Name, Category: o.AICategory, Seats: o.Seats}, now)
		if err != nil {
			return err
		}
		if av.SoldOut(max(o.Seats, 1)) {
			return ErrManualFull
		}
		return nil
	}
	return ErrManualPlan
}

func (s *Service) giftRow(ctx context.Context, c *sql.Conn, id string) (*Gift, error) {
	g := &Gift{}
	err := c.QueryRowContext(ctx, `SELECT id,instance_id,owner_id,recipient_id,offer_id,days,status,seat_ref,created,updated FROM seat_gifts WHERE id=?`, id).
		Scan(&g.ID, &g.InstanceID, &g.OwnerID, &g.RecipientID, &g.OfferID, &g.Days, &g.Status, &g.SeatRef, &g.Created, &g.Updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrGiftUnknown
	}
	return g, err
}

// AcceptGift provisions the pending gift id for its recipient uid and
// returns the gift (with SeatRef set).
func (s *Service) AcceptGift(id, uid string) (*Gift, error) {
	var g *Gift
	var email string
	err := s.Run(false, func(c *sql.Conn) error {
		var err error
		if g, err = s.giftRow(context.Background(), c, id); err != nil {
			return err
		}
		if g.RecipientID != uid || g.Status != GiftPending {
			return ErrGiftUnknown
		}
		return c.QueryRowContext(context.Background(), `SELECT email FROM accounts WHERE id=?`, uid).Scan(&email)
	})
	if err != nil {
		return nil, err
	}
	now := s.Now()
	seat, err := s.GrantManual(ManualGrant{InstanceID: g.InstanceID, OfferID: g.OfferID, Email: email, Start: now, End: giftEnd(g.Days, now),
		Note: GiftNote, Actor: "owner:" + g.OwnerID, Owner: g.OwnerID})
	if err != nil {
		return nil, err
	}
	err = s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		res, err := c.ExecContext(ctx, `UPDATE seat_gifts SET status=?,seat_ref=?,updated=? WHERE id=? AND status=?`, GiftActive, seat, now, id, GiftPending)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrGiftUnknown
		}
		_, err = c.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "user:"+uid, "seat.gift_accept:"+id+":"+seat, now)
		return err
	})
	if err != nil {
		// The seat exists but the gift row could not be marked: take the
		// seat back so nothing runs outside the one-gift rule.
		_ = s.RevokeManual(seat, "owner:"+g.OwnerID, g.OwnerID, "gift accept failed")
		return nil, err
	}
	g.Status, g.SeatRef = GiftActive, seat
	return g, nil
}

// DeclineGift ends a pending gift for its recipient.
func (s *Service) DeclineGift(id, uid string) (*Gift, error) {
	return s.closeGift(id, func(g *Gift) bool { return g.RecipientID == uid && g.Status == GiftPending }, GiftDeclined, "user:"+uid, "gift_decline")
}

// RevokeGift is the owner taking a gift back: a pending gift is withdrawn,
// a running one revoked (its seat stops on the node).
func (s *Service) RevokeGift(owner, id string) (*Gift, error) {
	var g *Gift
	err := s.Run(false, func(c *sql.Conn) error {
		var err error
		g, err = s.giftRow(context.Background(), c, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	if g.OwnerID != owner || (g.Status != GiftPending && g.Status != GiftActive) {
		return nil, ErrGiftUnknown
	}
	if g.Status == GiftPending {
		return s.closeGift(id, func(x *Gift) bool { return x.OwnerID == owner && x.Status == GiftPending }, GiftWithdrawn, "owner:"+owner, "gift_withdraw")
	}
	if err := s.RevokeManual(g.SeatRef, "owner:"+owner, owner, "gift revoked"); err != nil {
		return nil, err
	}
	return s.closeGift(id, func(x *Gift) bool { return x.OwnerID == owner && x.Status == GiftActive }, GiftRevoked, "owner:"+owner, "gift_revoke")
}

func (s *Service) closeGift(id string, ok func(*Gift) bool, status, actor, action string) (*Gift, error) {
	var g *Gift
	err := s.Run(true, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		var err error
		if g, err = s.giftRow(ctx, c, id); err != nil {
			return err
		}
		if !ok(g) {
			return ErrGiftUnknown
		}
		if _, err := c.ExecContext(ctx, `UPDATE seat_gifts SET status=?,updated=? WHERE id=?`, status, now, id); err != nil {
			return err
		}
		_, err = c.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, actor, "seat."+action+":"+id, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	g.Status = status
	return g, nil
}

// Gifts lists gifts, newest first: of instance when set, sent by owner
// when set, received by recipient when set (each filter optional, <= 200).
func (s *Service) Gifts(instance, owner, recipient string) ([]Gift, error) {
	q := `SELECT g.id,g.instance_id,g.owner_id,g.recipient_id,g.offer_id,g.days,g.status,g.seat_ref,g.created,g.updated,
 COALESCE(r.email,''),COALESCE(o.email,''),COALESCE(s.period_end,0),COALESCE(so.plan_name,'')
 FROM seat_gifts g LEFT JOIN accounts r ON r.id=g.recipient_id LEFT JOIN accounts o ON o.id=g.owner_id
 LEFT JOIN seat_subscriptions s ON s.seat_ref=g.seat_ref LEFT JOIN seat_orders so ON so.order_ref=g.seat_ref WHERE 1=1`
	var args []any
	if instance != "" {
		q += ` AND g.instance_id=?`
		args = append(args, instance)
	}
	if owner != "" {
		q += ` AND g.owner_id=?`
		args = append(args, owner)
	}
	if recipient != "" {
		q += ` AND g.recipient_id=?`
		args = append(args, recipient)
	}
	q += ` ORDER BY g.created DESC LIMIT 200`
	var out []Gift
	err := s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(context.Background(), q, args...)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g Gift
			if err := rows.Scan(&g.ID, &g.InstanceID, &g.OwnerID, &g.RecipientID, &g.OfferID, &g.Days, &g.Status, &g.SeatRef, &g.Created, &g.Updated,
				&g.RecipientEmail, &g.OwnerEmail, &g.End, &g.PlanName); err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// GiftSeats is the set of seat refs that are gift seats (any status), for
// the 「赠送席位」 badge.
func (s *Service) GiftSeats(refs []string) map[string]bool {
	out := map[string]bool{}
	if len(refs) == 0 {
		return out
	}
	_ = s.Run(false, func(c *sql.Conn) error {
		q := `SELECT seat_ref FROM seat_gifts WHERE seat_ref IN (?` + strings.Repeat(",?", len(refs)-1) + `)`
		args := make([]any, len(refs))
		for i, r := range refs {
			args[i] = r
		}
		rows, err := c.QueryContext(context.Background(), q, args...)
		if err != nil {
			return nil
		}
		defer rows.Close()
		for rows.Next() {
			var r string
			if rows.Scan(&r) == nil && r != "" {
				out[r] = true
			}
		}
		return nil
	})
	return out
}

// InstanceDomain is the node's public domain ("" when unknown), for labels.
func (s *Service) InstanceDomain(instance string) string {
	var d string
	_ = s.Run(false, func(c *sql.Conn) error {
		d, _ = instanceDomain(context.Background(), c, instance)
		return nil
	})
	return d
}
