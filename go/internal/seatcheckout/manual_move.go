package seatcheckout

import (
	"context"
	"database/sql"
	"strings"
)

// ManualMove (c92a seatadmin.move / change_plan) re-issues a manual seat
// to another user, node and/or plan. Email "" keeps the user, InstanceID ""
// keeps the node. The period end carries over unchanged (no proration).
type ManualMove struct {
	Seat, Email, InstanceID string
	OfferID                 int64
	Actor, Owner, Note      string
}

// MoveManual issues the new seat first (nothing changes when that is
// refused), then revokes the old one (the node drops the old seat and key
// and receives the new grant), and audits seat.manual_move:<old>. It
// returns the new seat ref.
func (s *Service) MoveManual(m ManualMove) (string, error) {
	if err := s.authorizeManual(m.Actor, m.Owner); err != nil {
		return "", err
	}
	m.Note = strings.TrimSpace(m.Note)
	if !manualNote(m.Note) {
		return "", ErrManualNote
	}
	var email, instance, customer string
	var end int64
	err := s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		o, status, cur, _, _, err := manualSeat(ctx, c, m.Seat, m.Owner)
		if err != nil {
			return err
		}
		if status == "revoked" || cur <= s.Now() {
			return ErrManualEnded
		}
		end, instance = cur, o.InstanceID
		return c.QueryRowContext(ctx, `SELECT a.email,a.id FROM seat_manual x JOIN accounts a ON a.id=x.customer_id WHERE x.seat_ref=?`, m.Seat).Scan(&email, &customer)
	})
	if err != nil {
		return "", err
	}
	if m.Email != "" {
		email = m.Email
	}
	if m.InstanceID != "" {
		instance = m.InstanceID
	}
	note := "moved from " + m.Seat
	if m.Note != "" {
		note += ": " + m.Note
	}
	ref, err := s.GrantManual(ManualGrant{InstanceID: instance, OfferID: m.OfferID, Email: email, Start: s.Now(), End: end, Note: note, Actor: m.Actor, Owner: m.Owner})
	if err != nil {
		return "", err
	}
	if err := s.RevokeManual(m.Seat, m.Actor, m.Owner, "moved to "+ref); err != nil {
		_ = s.RevokeManual(ref, m.Actor, m.Owner, "move rolled back")
		return "", err
	}
	err = s.Run(true, func(c *sql.Conn) error {
		return manualAudit(context.Background(), c, m.Actor, "manual_move", m.Seat, end, ref+" "+m.Note, s.Now())
	})
	if err != nil {
		return "", err
	}
	return ref, nil
}
