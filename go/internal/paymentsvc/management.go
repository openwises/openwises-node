package paymentsvc

import (
	"database/sql"
	"encoding/json"
)

type ManagedOrder struct {
	ID, OwnerID, OfferID, ProductRef, PlanName, Currency, Kind, Provider, State string
	Amount, Created, Updated                                                    int64
	Delivered                                                                   bool
	ReviewReason, ReviewState                                                   string
}
type ManagedOffer struct {
	Offer
	Revision string
}
type ManagementSnapshot struct {
	Providers         map[string]PublicStatus
	ProviderRevisions map[string]string
	Orders            []ManagedOrder
	Total, Offset     int64
	Offers            []ManagedOffer
	OfferTotal        int64
}
type OfferPage struct {
	Offers        []ManagedOffer
	Total, Offset int64
}
type Receipt struct {
	ID, Provider, Currency, State string
	Amount, PeriodEnd, Created    int64
}
type RefundAttempt struct {
	ID, ReceiptID, Currency, State string
	Amount, Created, Updated       int64
}
type OrderDetail struct {
	Order                     ManagedOrder
	Receipts                  []Receipt
	Refunds                   []RefundAttempt
	ReceiptTotal, RefundTotal int64
	// ReviewToken binds the exact current receipt/refund/review set, including
	// changes occurring in the same second. Use the detail, not list, for forms.
	ReviewToken string
}
type ReviewInput struct {
	OrderID, ExpectedState, ExpectedReason, ExpectedToken, Decision string
	// Optional provider object selectors are verified by fresh GETs; they grant
	// no authority and are never merchant credentials or arbitrary URLs.
	ProviderReference, EvidenceReference string
	ExpectedUpdated                      int64
	Confirmed                            bool
}

func managedOrder(m map[string]any) ManagedOrder {
	o := orderFrom(m)
	return ManagedOrder{o.ID, o.OwnerID, o.OfferID, o.ProductRef, o.PlanName, o.Currency, o.Kind, o.Provider, o.State, o.Amount, o.Created, o.Updated, o.Delivered, text(m, "review_reason"), text(m, "review_state")}
}

const managedOrderQuery = `SELECT o.id,o.owner_id,o.offer_id,o.product_ref,o.plan_name,o.currency,o.kind,o.provider,o.state,o.amount,o.created,o.updated,EXISTS(SELECT 1 FROM central_payment_facts f JOIN central_payment_deliveries d ON d.fact_id=f.id WHERE f.order_id=o.id) AS delivered,COALESCE(r.reason,'') AS review_reason,COALESCE(r.state,'') AS review_state FROM central_payment_orders o LEFT JOIN central_payment_reviews r ON r.order_id=o.id`

func bounded(v any) error {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > 60000 {
		return paymentError("Payment management response is unavailable")
	}
	return nil
}
func validOffset(offset int) bool { return offset >= 0 && offset <= 1000000 && offset%25 == 0 }
func validState(state string) bool {
	switch state {
	case "", "all", "creating", "checkout", "uncertain", "verified", "paid_review", "manual_review", "refund_pending", "refunded", "disputed_lost", "canceled_admin", "canceled":
		return true
	}
	return false
}
func (s *PersistentService) Management(actor, state string, offset int) (ManagementSnapshot, error) {
	out := ManagementSnapshot{Providers: map[string]PublicStatus{}, ProviderRevisions: map[string]string{}, Orders: []ManagedOrder{}, Offers: []ManagedOffer{}, Offset: int64(offset)}
	if e := s.admin(actor); e != nil {
		return out, e
	}
	if !validOffset(offset) || !validState(state) {
		return out, paymentError("Invalid payment management query")
	}
	e := s.tx(true, func(tx *sql.Tx) error {
		for _, p := range Providers {
			c, e := s.config(tx, p)
			if e != nil {
				return e
			}
			out.Providers[p] = PublicStatus{c.Enabled, c.Test, c.APIKey != "", c.WebhookSecret != "", c.ConnectedAccount != "", c.StripeMode, c.MerchantProfile != ""}
			out.ProviderRevisions[p], e = s.configRevision(tx, p)
			if e != nil {
				return e
			}
		}
		where := ""
		args := []any{}
		if state != "" && state != "all" {
			where = " WHERE o.state=?"
			args = append(args, state)
		}
		if e := tx.QueryRow(`SELECT count(*) FROM central_payment_orders o`+where, args...).Scan(&out.Total); e != nil {
			return ErrStorage
		}
		args = append(args, int64(25), int64(offset))
		rr, e := rows(tx, managedOrderQuery+where+` ORDER BY o.created DESC,o.id DESC LIMIT ? OFFSET ?`, args...)
		if e != nil {
			return e
		}
		for _, r := range rr {
			out.Orders = append(out.Orders, managedOrder(r))
		}
		if e = tx.QueryRow(`SELECT count(*) FROM central_payment_offers`).Scan(&out.OfferTotal); e != nil {
			return ErrStorage
		}
		oo, e := rows(tx, `SELECT * FROM central_payment_offers ORDER BY id LIMIT 25`)
		if e != nil {
			return e
		}
		for _, r := range oo {
			o := offerFrom(r)
			rev, e := hash(r)
			if e != nil {
				return ErrStorage
			}
			out.Offers = append(out.Offers, ManagedOffer{o, rev})
		}
		return bounded(out)
	})
	return out, e
}
func (s *PersistentService) ManagementOffers(actor string, offset int) (OfferPage, error) {
	out := OfferPage{Offers: []ManagedOffer{}, Offset: int64(offset)}
	if e := s.admin(actor); e != nil {
		return out, e
	}
	if !validOffset(offset) {
		return out, paymentError("Invalid payment management query")
	}
	e := s.tx(true, func(tx *sql.Tx) error {
		if e := tx.QueryRow(`SELECT count(*) FROM central_payment_offers`).Scan(&out.Total); e != nil {
			return ErrStorage
		}
		rr, e := rows(tx, `SELECT * FROM central_payment_offers ORDER BY id LIMIT 25 OFFSET ?`, int64(offset))
		if e != nil {
			return e
		}
		for _, r := range rr {
			rev, e := hash(r)
			if e != nil {
				return ErrStorage
			}
			out.Offers = append(out.Offers, ManagedOffer{offerFrom(r), rev})
		}
		return bounded(out)
	})
	return out, e
}

func (s *PersistentService) ManagementOrder(actor, orderID string) (OrderDetail, error) {
	out := OrderDetail{Receipts: []Receipt{}, Refunds: []RefundAttempt{}}
	if e := s.admin(actor); e != nil {
		return out, e
	}
	if !idPattern.MatchString(orderID) {
		return out, paymentError("Unknown order")
	}
	e := s.tx(true, func(tx *sql.Tx) error {
		o, e := row(tx, managedOrderQuery+` WHERE o.id=?`, orderID)
		if e != nil {
			return e
		}
		if o == nil {
			return paymentError("Unknown order")
		}
		out.Order = managedOrder(o)
		if e = tx.QueryRow(`SELECT count(*) FROM central_payment_receipts WHERE order_id=?`, orderID).Scan(&out.ReceiptTotal); e != nil {
			return ErrStorage
		}
		if e = tx.QueryRow(`SELECT count(*) FROM central_payment_refund_attempts WHERE order_id=?`, orderID).Scan(&out.RefundTotal); e != nil {
			return ErrStorage
		}
		rr, e := rows(tx, `SELECT receipt_id,provider,amount,currency,period_end,state,created FROM central_payment_receipts WHERE order_id=? ORDER BY created DESC,receipt_id LIMIT 25`, orderID)
		if e != nil {
			return e
		}
		for _, r := range rr {
			amount, _ := number(r, "amount")
			period, _ := number(r, "period_end")
			created, _ := number(r, "created")
			out.Receipts = append(out.Receipts, Receipt{text(r, "receipt_id"), text(r, "provider"), text(r, "currency"), text(r, "state"), amount, period, created})
		}
		ff, e := rows(tx, `SELECT id,receipt_id,amount,currency,state,created,updated FROM central_payment_refund_attempts WHERE order_id=? ORDER BY created DESC,id LIMIT 25`, orderID)
		if e != nil {
			return e
		}
		for _, r := range ff {
			amount, _ := number(r, "amount")
			created, _ := number(r, "created")
			updated, _ := number(r, "updated")
			out.Refunds = append(out.Refunds, RefundAttempt{text(r, "id"), text(r, "receipt_id"), text(r, "currency"), text(r, "state"), amount, created, updated})
		}
		out.ReviewToken, e = s.reviewToken(tx, orderID)
		if e != nil {
			return e
		}
		return bounded(out)
	})
	return out, e
}
func (s *PersistentService) reviewToken(tx *sql.Tx, orderID string) (string, error) {
	o, e := row(tx, `SELECT id,state,updated FROM central_payment_orders WHERE id=?`, orderID)
	if e != nil || o == nil {
		return "", paymentError("Unknown order")
	}
	r, e := row(tx, `SELECT reason,state,updated FROM central_payment_reviews WHERE order_id=?`, orderID)
	if e != nil {
		return "", e
	}
	// The token includes every row used for an operator decision. A bounded
	// rejection is safer than approving a truncated high-cardinality history.
	rr, e := rows(tx, `SELECT provider,receipt_id,amount,currency,period_end,state,created FROM central_payment_receipts WHERE order_id=? ORDER BY provider,receipt_id LIMIT 1001`, orderID)
	if e != nil {
		return "", e
	}
	ff, e := rows(tx, `SELECT id,receipt_id,amount,currency,state,updated FROM central_payment_refund_attempts WHERE order_id=? ORDER BY id LIMIT 1001`, orderID)
	if e != nil {
		return "", e
	}
	if len(rr) > 1000 || len(ff) > 1000 {
		return "", paymentError("Payment history requires operator review")
	}
	return hash(map[string]any{"order": o, "review": r, "receipts": rr, "refunds": ff})
}

// OfferRevision uses the exact original eleven-field immutable offer contract.
func OfferRevision(o Offer) (string, error) {
	n := int64(0)
	if o.Enabled {
		n = 1
	}
	return hash(map[string]any{"id": o.ID, "product_ref": o.ProductRef, "name": o.Name, "amount": o.Amount, "currency": o.Currency, "kind": o.Kind, "interval": o.Interval, "days": o.Days, "max_instances": o.MaxInstances, "enabled": n, "interval_count": o.IntervalCount})
}
