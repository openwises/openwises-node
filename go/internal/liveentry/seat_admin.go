package liveentry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/portal"
	"openwises/platform/internal/seatcheckout"
)

// seatAdmin is the customer-side owner of issue #45 seat payments: orders,
// subscriptions and disputes lists, and the administrator's stop-renewal.
// Refunds stay on the existing /admin/payouts refund flow.
type seatAdmin struct{ accounts *portal.Accounts }

const seatAdminPage = 100

var seatAdminViews = map[string]struct {
	query string
	cols  int
}{
	"orders":        {`SELECT o.order_ref,o.instance_id,COALESCE((SELECT a.email FROM market_buyers m JOIN accounts a ON a.id=m.customer_id WHERE m.buyer_ref=o.buyer_ref LIMIT 1),''),CASE WHEN o.pay_method='crypto' THEN 'Crypto · '||o.plan_name ELSE o.plan_name END,o.seats,o.period,o.price_minor,o.currency,o.status,o.refund_status,o.created FROM seat_orders o WHERE (?='' OR o.status=?) ORDER BY o.created DESC,o.order_ref LIMIT ? OFFSET ?`, 11},
	"subscriptions": {`SELECT s.seat_ref,s.instance_id,COALESCE((SELECT a.email FROM market_buyers m JOIN accounts a ON a.id=m.customer_id WHERE m.buyer_ref=s.buyer_ref LIMIT 1),''),s.status,s.period_end,s.cancel_at_period_end,s.pending_action,s.action_error,s.revoked_at,s.created FROM seat_subscriptions s WHERE NOT EXISTS (SELECT 1 FROM seat_archive z WHERE z.seat_ref=s.seat_ref) AND (?='' OR s.status=?) ORDER BY s.created DESC,s.seat_ref LIMIT ? OFFSET ?`, 10},
	"disputes":      {`SELECT i.invoice_id,i.seat_ref,COALESCE(s.instance_id,''),i.amount_minor,i.currency,i.refund_status,i.paid_at,i.created FROM seat_invoices i LEFT JOIN seat_subscriptions s ON s.seat_ref=i.seat_ref WHERE i.refund_status IN ('disputed','lost','refunded','partial') AND (?='' OR i.refund_status=?) ORDER BY i.created DESC,i.invoice_id LIMIT ? OFFSET ?`, 8},
}

func seatAdminText(v string, max int) bool {
	return utf8.ValidString(v) && len(v) <= max && !strings.ContainsAny(v, "\x00\r\n")
}

func (s seatAdmin) Perform(ctx context.Context, op string, payload map[string]any, actor string) (map[string]any, error) {
	invalid := fmt.Errorf("%w: Invalid seat management request", adminpages.ErrValue)
	if actor == "" || !seatAdminText(actor, 128) {
		return nil, invalid
	}
	if _, err := s.accounts.DB().ExecContext(ctx, seatArchiveSchema); err != nil {
		return nil, adminpages.RuntimeErr("Seat management unavailable")
	}
	switch op {
	case "move":
		// c92a paid seat, same buyer, other node (seatcheckout/paid_move.go).
		seat, ok1 := payload["seat_ref"].(string)
		inst, ok2 := payload["instance"].(string)
		offer, ok3 := payload["offer"].(float64)
		if i, ok := payload["offer"].(int64); ok {
			offer, ok3 = float64(i), true
		}
		if len(payload) != 3 || !ok1 || !ok2 || !ok3 || seat == "" || !seatAdminText(seat, 128) || inst == "" || !seatAdminText(inst, 128) || offer < 1 {
			return nil, invalid
		}
		ref, err := s.accounts.SeatCheckout(nil).MovePaidSeat(seat, inst, int64(offer), "admin-plane:"+actor)
		var e *seatcheckout.Error
		switch {
		case errors.As(err, &e):
			return map[string]any{"seat_ref": seat, "state": "refused"}, nil
		case err != nil:
			return nil, adminpages.RuntimeErr("Seat management unavailable")
		}
		return map[string]any{"seat_ref": seat, "state": "moved", "new_seat": ref}, nil
	case "reassign":
		// c92a 「结束付费席位并改为手动分配给新用户」 (portal/seat_reassign.go).
		seat, ok1 := payload["seat_ref"].(string)
		email, ok2 := payload["email"].(string)
		endNow, ok3 := payload["end_now"].(bool)
		stepUp, ok4 := payload["step_up_at"].(float64)
		if i, ok := payload["step_up_at"].(int64); ok {
			stepUp, ok4 = float64(i), true
		}
		if len(payload) != 4 || !ok1 || !ok2 || !ok3 || !ok4 || seat == "" || !seatAdminText(seat, 128) || email == "" || len(email) > 254 {
			return nil, invalid
		}
		ref, err := s.accounts.SeatReassign(ctx, seat, email, endNow, int64(stepUp), actor)
		if err != nil {
			var e *seatcheckout.Error
			switch {
			case errors.As(err, &e):
				return map[string]any{"seat_ref": seat, "state": "refused", "code": e.Code}, nil
			case errors.Is(err, portal.ErrReassignStepUp):
				return map[string]any{"seat_ref": seat, "state": "step_up_required"}, nil
			case errors.Is(err, portal.ErrReassignSeat):
				return map[string]any{"seat_ref": seat, "state": "not_paid"}, nil
			}
			return nil, adminpages.RuntimeErr("Seat management unavailable")
		}
		return map[string]any{"seat_ref": seat, "state": "reassigned", "new_seat": ref}, nil
	case "archive":
		seat, ok := payload["seat_ref"].(string)
		if len(payload) != 1 || !ok || seat == "" || !seatAdminText(seat, 128) {
			return nil, invalid
		}
		return s.archive(ctx, seat, actor)
	case "list":
		view, ok1 := payload["view"].(string)
		status, ok2 := payload["status"].(string)
		offset, ok3 := payload["offset"].(int64)
		if f, ok := payload["offset"].(float64); ok {
			offset, ok3 = int64(f), true
		}
		if i, ok := payload["offset"].(int); ok {
			offset, ok3 = int64(i), true
		}
		v, known := seatAdminViews[view]
		if len(payload) != 3 || !ok1 || !ok2 || !ok3 || !known || offset < 0 || offset > 100000 || !seatAdminText(status, 40) {
			return nil, invalid
		}
		rows, err := s.accounts.DB().QueryContext(ctx, v.query, status, status, seatAdminPage+1, offset)
		if err != nil {
			return nil, adminpages.RuntimeErr("Seat management unavailable")
		}
		defer rows.Close()
		out := []any{}
		for rows.Next() {
			vals := make([]any, v.cols)
			ptrs := make([]any, v.cols)
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if rows.Scan(ptrs...) != nil {
				return nil, adminpages.RuntimeErr("Seat management unavailable")
			}
			item := make([]any, v.cols)
			for i, x := range vals {
				switch t := x.(type) {
				case []byte:
					item[i] = trimCell(string(t))
				case string:
					item[i] = trimCell(t)
				case int64:
					item[i] = t
				case int32:
					item[i] = int64(t)
				default:
					item[i] = ""
				}
			}
			out = append(out, item)
		}
		more := len(out) > seatAdminPage
		if more {
			out = out[:seatAdminPage]
		}
		return map[string]any{"view": view, "status": status, "offset": offset, "more": more, "rows": out}, nil
	case "end_now":
		seat, ok := payload["seat_ref"].(string)
		if len(payload) != 1 || !ok || seat == "" || !seatAdminText(seat, 128) {
			return nil, invalid
		}
		state, err := s.accounts.SeatCheckout(nil).AdminEndNow(ctx, seat, "admin-plane:"+actor, "")
		if err != nil {
			return nil, adminpages.RuntimeErr("Seat management unavailable")
		}
		return map[string]any{"seat_ref": seat, "state": state}, nil
	case "cancel":
		seat, ok := payload["seat_ref"].(string)
		if len(payload) != 1 || !ok || seat == "" || !seatAdminText(seat, 128) {
			return nil, invalid
		}
		queued, err := s.accounts.SeatCheckout(nil).AdminCancelRenewal(seat)
		state := "queued"
		switch {
		case errors.Is(err, seatcheckout.ErrNoSeat):
			state = "not_found"
		case err != nil:
			return nil, adminpages.RuntimeErr("Seat management unavailable")
		case !queued:
			state = "already"
		}
		if _, err := s.accounts.DB().ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "admin-plane:"+actor, "seat.cancel_renewal:"+seat+":"+state, s.accounts.Now()); err != nil {
			return nil, adminpages.RuntimeErr("Seat management unavailable")
		}
		return map[string]any{"seat_ref": seat, "state": state}, nil
	}
	return nil, invalid
}

func trimCell(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.ToValidUTF8(s, "")
}

// seatArchiveSchema (c92a): 归档 hides an ended seat from the admin lists;
// the seat, order and invoice rows stay (finance and audit data).
const seatArchiveSchema = `CREATE TABLE IF NOT EXISTS seat_archive(seat_ref TEXT PRIMARY KEY,actor TEXT NOT NULL,at INTEGER NOT NULL)`

// archive refuses a seat that has not ended ("active"; the page offers
// 「先结束再归档」) and audits every archive in the same transaction.
func (s seatAdmin) archive(ctx context.Context, seat, actor string) (map[string]any, error) {
	unavailable := adminpages.RuntimeErr("Seat management unavailable")
	tx, err := s.accounts.DB().BeginTx(ctx, nil)
	if err != nil {
		return nil, unavailable
	}
	defer tx.Rollback()
	var status string
	var revoked int64
	err = tx.QueryRowContext(ctx, `SELECT status,COALESCE(revoked_at,0) FROM seat_subscriptions WHERE seat_ref=?`, seat).Scan(&status, &revoked)
	state := ""
	switch {
	case errors.Is(err, sql.ErrNoRows):
		state = "not_found"
	case err != nil:
		return nil, unavailable
	case revoked <= 0 && status != "canceled" && status != "revoked" && status != "ended" && status != "expired":
		state = "active"
	}
	if state != "" {
		return map[string]any{"seat_ref": seat, "state": state}, nil
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO seat_archive(seat_ref,actor,at) VALUES(?,?,?) ON CONFLICT DO NOTHING`, seat, "admin-plane:"+actor, s.accounts.Now())
	if err != nil {
		return nil, unavailable
	}
	state = "already"
	if n, _ := res.RowsAffected(); n == 1 {
		state = "archived"
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, "admin-plane:"+actor, "seat.archive:"+seat, s.accounts.Now()); err != nil {
			return nil, unavailable
		}
	}
	if tx.Commit() != nil {
		return nil, unavailable
	}
	return map[string]any{"seat_ref": seat, "state": state}, nil
}
