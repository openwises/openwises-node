package affiliate

// Narrow capabilities for the independent administrator's UID-authenticated channel.
// They do not expose credentials or construct a second affiliate ledger.
import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

func (s *Service) UsesAccountsDB(db *sql.DB) bool {
	return s != nil && s.a != nil && db != nil && s.a.DB() == db
}

// PayPalConfigured reports credential presence only, never provider readiness.
func (s *Service) PayPalConfigured() bool { _, ok := paypalConfig(); return s != nil && ok }

// AuditManagementAction records intent before any external action. A failure
// prevents submission. It never claims that a provider accepted or paid money;
// the canonical payout/submission ledgers retain those facts.
func (s *Service) AuditManagementAction(ctx context.Context, actor, action string, id int64) error {
	known := action == "commission_reconcile" || action == "payout_submit" || action == "payout_mark_paid" || action == "payout_reject" || action == "payout_reconcile"
	if s == nil || !known || !adminPlain(actor, 128, false) || id < 0 || (action != "commission_reconcile" && id == 0) {
		return &Error{Msg: "Invalid management audit"}
	}
	return s.tx(ctx, true, func(c *sql.Conn) error {
		_, err := c.ExecContext(ctx, "INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)", "admin-plane:"+actor, "affiliate.intent."+action+":"+strconv.FormatInt(id, 10), s.a.Now())
		return err
	})
}

// ReviewCommissionAs retains the existing review state rules and commits actor
// attribution with the change. It never accrues a new commission or pays money.
func (s *Service) ReviewCommissionAs(ctx context.Context, id int64, action, note, actor string) error {
	if s == nil || id < 1 || (action != "approve" && action != "reject") || !adminPlain(actor, 128, false) || !adminPlain(note, 500, true) {
		return &Error{Msg: "Invalid commission review."}
	}
	return s.tx(ctx, true, func(c *sql.Conn) error {
		m, err := scanCommission(c.QueryRowContext(ctx, "SELECT "+commissionCols+" FROM affiliate_commissions WHERE id=?", id))
		if errors.Is(err, sql.ErrNoRows) {
			return &Error{Msg: "Unknown commission."}
		}
		if err != nil {
			return err
		}
		var result sql.Result
		if action == "approve" && m.Status == "pending" {
			ok, e := s.commissionSourceValid(ctx, c, m)
			if e != nil {
				return e
			}
			if !ok {
				return &Error{Msg: "Commission payment source requires reconciliation."}
			}
			result, err = c.ExecContext(ctx, "UPDATE affiliate_commissions SET status='approved',approved_at=? WHERE id=? AND status='pending'", s.a.Now(), id)
		} else if action == "reject" && (m.Status == "pending" || m.Status == "approved") && m.PayoutRequestID == nil {
			if note == "" {
				note = "Rejected by admin"
			}
			result, err = c.ExecContext(ctx, "UPDATE affiliate_commissions SET status='reversed',note=? WHERE id=? AND status IN ('pending','approved') AND payout_request_id IS NULL", note, id)
		} else {
			return &Error{Msg: "Commission cannot be changed in its current state."}
		}
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return &Error{Msg: "Commission changed; refresh before reviewing."}
		}
		_, err = c.ExecContext(ctx, "INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)", "admin-plane:"+actor, "affiliate.commission."+action+":"+strconv.FormatInt(id, 10), s.a.Now())
		return err
	})
}

func adminPlain(v string, maximum int, empty bool) bool {
	if (!empty && v == "") || !utf8.ValidString(v) || utf8.RuneCountInString(v) > maximum || strings.TrimSpace(v) != v {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
