package seatcheckout

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/bans"
	"openwises/platform/internal/instanceoffers"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/payouts"
)

// plan_change.go — centre 93 (Kris 12-06, option A, "same as popular
// apps"): one paid seat per buyer per node; the buyer changes plan
// instead of buying again (「升级 / 换套餐」).
//
//   - Upgrade (the new total per period is not lower): the Stripe
//     subscription items get the new amounts with
//     proration_behavior=always_invoice (unused time credited, the
//     difference charged now) and payment_behavior=pending_if_incomplete
//     (nothing changes at Stripe until that invoice is paid). The billing
//     anchor (period end) stays. Paid at once: the seat takes the new plan
//     right away (seat_orders + one grant delivery, same seat ref). An
//     invoice that needs action (3DS) leaves the change pending_payment
//     with its hosted invoice link; invoice.paid applies it.
//   - Downgrade: the items get the new amounts with proration_behavior=none
//     (no charge, no credit); the seat keeps its plan until the renewal
//     invoice, which applies the change (status scheduled, 撤销 puts the
//     old amounts back).
//   - Fees: every line is prorated by Stripe, so the service fee and the
//     payment fee lines apply to the charged difference; the ledger splits
//     the paid difference by the prorated line differences (changeInput).
//     Fees stay non-refundable.
//
// The Stripe metadata keeps the offer the seat was bought with;
// metaMatches accepts every offer the seat changed away from.

// PlanChangeSchema: one row per change request.
var PlanChangeSchema = []string{
	`CREATE TABLE IF NOT EXISTS seat_plan_changes(change_id TEXT PRIMARY KEY,seat_ref TEXT NOT NULL,customer_id TEXT NOT NULL,
    direction TEXT NOT NULL,from_offer INTEGER NOT NULL,to_offer INTEGER NOT NULL,to_plan_id INTEGER NOT NULL,to_plan_name TEXT NOT NULL,
    to_seats INTEGER NOT NULL,to_price INTEGER NOT NULL,to_service_fee INTEGER NOT NULL,to_processing INTEGER NOT NULL,to_total INTEGER NOT NULL,
    to_bps INTEGER NOT NULL,diff_seat INTEGER NOT NULL DEFAULT 0,diff_service_fee INTEGER NOT NULL DEFAULT 0,diff_processing INTEGER NOT NULL DEFAULT 0,
    invoice_id TEXT NOT NULL DEFAULT '',hosted_url TEXT NOT NULL DEFAULT '',amount_due INTEGER NOT NULL DEFAULT 0,status TEXT NOT NULL,
    effective_at INTEGER NOT NULL DEFAULT 0,error TEXT NOT NULL DEFAULT '',created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS seat_plan_changes_seat ON seat_plan_changes(seat_ref,status)`,
}

func init() { Schema = append(Schema, PlanChangeSchema...) }

// Change statuses.
const (
	ChangeCalling   = "calling"         // Stripe call in flight
	ChangePending   = "pending_payment" // upgrade invoice needs the buyer (3DS)
	ChangeScheduled = "scheduled"       // downgrade at the renewal
	ChangeApplied   = "applied"
	ChangeCancelled = "cancelled"
	ChangeFailed    = "failed"
)

// Errors of the plan change.
var (
	ErrChangeUnavailable = &Error{"change_unavailable", "这个席位现在不能换套餐（未在自动续费、已到期，或不是在本站付款的席位）。", "This seat cannot change plan now (not renewing, ended, or not paid on this site)."}
	ErrChangeSame        = &Error{"change_same_plan", "这就是你现在的套餐。", "This is your current plan."}
	ErrChangePeriod      = &Error{"change_period", "只能换到同一续费周期、同一币种的套餐。", "You can only change to a plan with the same renewal period and currency."}
	ErrChangePending     = &Error{"change_pending", "你已有一个未完成的换套餐，请先完成或撤销。", "A plan change is already waiting; finish or undo it first."}
	ErrChangeNodeOld     = &Error{"change_node_update", "这个节点更新后才能换套餐，请稍后再来。", "Plan changes open on this node after its next update; check back later."}
	ErrChangeStripe      = &Error{"change_failed", "换套餐暂时无法完成，未扣款，请稍后重试。", "The plan change could not be made; you were not charged. Try again later."}
)

// SubItem is one Stripe subscription item.
type SubItem struct {
	ID, Product string
	Amount      int64
}

// SubItemChange is one item of a subscription update: ID "" adds an item.
type SubItemChange struct {
	ID, Product string
	Amount      int64
}

// SubUpdate is a subscription price change.
type SubUpdate struct {
	Items    []SubItemChange
	Currency string // lower case
	Interval string // offer period
	// Proration: "always_invoice" (upgrade) or "none" (downgrade / undo).
	Proration string
	// Idem is the idempotency key (the change id + step).
	Idem string
}

// SubUpdateResult is what the update left.
type SubUpdateResult struct {
	InvoiceID, InvoiceStatus, HostedURL string
	AmountDue                           int64
	// Pending: Stripe holds the change until the invoice is paid.
	Pending bool
}

// PlanChanger is the Stripe surface of the plan change (HTTPClient has it).
type PlanChanger interface {
	SubscriptionItems(ctx context.Context, key, id string) ([]SubItem, error)
	UpdateSubscriptionItems(ctx context.Context, key, id string, u SubUpdate) (SubUpdateResult, error)
}

// Form encodes u as the Stripe API form (exported for tests).
func (u SubUpdate) Form() url.Values {
	f := url.Values{}
	f.Set("proration_behavior", u.Proration)
	if u.Proration == "always_invoice" {
		f.Set("payment_behavior", "pending_if_incomplete")
	}
	f.Add("expand[]", "latest_invoice")
	interval, count := instanceoffers.PeriodRecurring(u.Interval)
	for i, it := range u.Items {
		k := "items[" + strconv.Itoa(i) + "]"
		if it.ID != "" {
			f.Set(k+"[id]", it.ID)
		}
		f.Set(k+"[price_data][currency]", u.Currency)
		f.Set(k+"[price_data][product]", it.Product)
		f.Set(k+"[price_data][unit_amount]", strconv.FormatInt(it.Amount, 10))
		f.Set(k+"[price_data][recurring][interval]", interval)
		f.Set(k+"[price_data][recurring][interval_count]", strconv.FormatInt(count, 10))
	}
	return f
}

// callJSON is call with the decoded body.
func (h HTTPClient) callJSON(ctx context.Context, key, method, path string, form url.Values, idem string, out any) error {
	endpoint := h.Endpoint
	if endpoint == "" {
		endpoint = "https://api.stripe.com"
	}
	client := h.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("stripe request: %w", scrub(err, key))
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error *struct{ Type, Code string } `json:"error"`
		}
		_ = dec.Decode(&e)
		kind := ""
		if e.Error != nil {
			kind = e.Error.Type + "/" + e.Error.Code
		}
		return fmt.Errorf("stripe status %d %s", resp.StatusCode, kind)
	}
	return dec.Decode(out)
}

// SubscriptionItems reads the items of subscription id.
func (h HTTPClient) SubscriptionItems(ctx context.Context, key, id string) ([]SubItem, error) {
	if !subIDRe.MatchString(id) {
		return nil, errors.New("stripe: invalid subscription id")
	}
	var body struct {
		Items struct {
			Data []struct {
				ID    string `json:"id"`
				Price struct {
					Product    json.RawMessage `json:"product"`
					UnitAmount int64           `json:"unit_amount"`
				} `json:"price"`
				Quantity int64 `json:"quantity"`
			} `json:"data"`
		} `json:"items"`
	}
	if err := h.callJSON(ctx, key, http.MethodGet, "/v1/subscriptions/"+id, nil, "", &body); err != nil {
		return nil, err
	}
	var out []SubItem
	for _, it := range body.Items.Data {
		if !strings.HasPrefix(it.ID, "si_") || it.Quantity > 1 {
			return nil, errors.New("stripe: unexpected subscription item")
		}
		out = append(out, SubItem{ID: it.ID, Product: refID(it.Price.Product), Amount: it.Price.UnitAmount})
	}
	return out, nil
}

// UpdateSubscriptionItems posts the new item prices.
func (h HTTPClient) UpdateSubscriptionItems(ctx context.Context, key, id string, u SubUpdate) (SubUpdateResult, error) {
	if !subIDRe.MatchString(id) {
		return SubUpdateResult{}, errors.New("stripe: invalid subscription id")
	}
	var body struct {
		PendingUpdate json.RawMessage `json:"pending_update"`
		LatestInvoice struct {
			ID               string `json:"id"`
			Status           string `json:"status"`
			HostedInvoiceURL string `json:"hosted_invoice_url"`
			AmountDue        int64  `json:"amount_due"`
		} `json:"latest_invoice"`
	}
	if err := h.callJSON(ctx, key, http.MethodPost, "/v1/subscriptions/"+id, u.Form(), u.Idem, &body); err != nil {
		return SubUpdateResult{}, err
	}
	p := strings.TrimSpace(string(body.PendingUpdate))
	return SubUpdateResult{InvoiceID: body.LatestInvoice.ID, InvoiceStatus: body.LatestInvoice.Status, HostedURL: body.LatestInvoice.HostedInvoiceURL,
		AmountDue: body.LatestInvoice.AmountDue, Pending: p != "" && p != "null"}, nil
}

// PlanChange is one change as the pages show it.
type PlanChange struct {
	ID, SeatRef, Direction, Status, ToPlanName, HostedURL string
	FromOffer, ToOffer, ToTotal, AmountDue, EffectiveAt   int64
}

// PlanOption is one plan the seat can change to.
type PlanOption struct {
	Offer instanceoffers.Offer
	Price payouts.BuyerPrice
	// Up: charged now (the prorated difference, estimate EstimateNow);
	// else it takes effect at the renewal.
	Up          bool
	EstimateNow int64
	Current     bool
	SoldOut     bool
}

// ChangeView is the 「升级 / 换套餐」 page of one seat.
type ChangeView struct {
	SeatRef, InstanceID, Currency, Period, PlanName string
	OfferID, TotalMinor, PeriodEnd                  int64
	Options                                         []PlanOption
	Pending                                         *PlanChange
}

// seatForChange is the buyer's own seat that may change plan.
type seatForChange struct {
	o         *Order
	sub       string
	periodEnd int64
	customer  string
}

func loadSeatForChange(ctx context.Context, c *sql.Conn, customer, seat string, now int64) (*seatForChange, error) {
	var buyer, instance string
	err := c.QueryRowContext(ctx, `SELECT buyer_ref,instance_id FROM seat_market WHERE seat_ref=? AND customer_id=?`, seat, customer).Scan(&buyer, &instance)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSeat
	}
	if err != nil {
		return nil, err
	}
	o, err := loadOrder(ctx, c, `order_ref=?`, seat)
	if err != nil {
		return nil, err
	}
	if o == nil {
		return nil, ErrNoSeat
	}
	var sub, status, pending string
	var end, cancel, revoked int64
	err = c.QueryRowContext(ctx, `SELECT subscription_id,status,period_end,cancel_at_period_end,pending_action,revoked_at FROM seat_subscriptions WHERE seat_ref=?`, seat).Scan(
		&sub, &status, &end, &cancel, &pending, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrChangeUnavailable
	}
	if err != nil {
		return nil, err
	}
	if sub == "" || status != "active" || cancel != 0 || pending != "" || revoked != 0 || end <= now ||
		o.PricingModel != payouts.ModelBuyerPays || o.PayMethod != "" {
		return nil, ErrChangeUnavailable
	}
	var mode string
	if err := c.QueryRowContext(ctx, `SELECT mode FROM seat_orders WHERE order_ref=?`, seat).Scan(&mode); err != nil {
		return nil, err
	}
	if mode != Mode {
		return nil, ErrChangeUnavailable
	}
	if !nodeconfig.NodeVersionAtLeast(ctx, c, instance, nodeconfig.PlanChangeNodeVersion) {
		return nil, ErrChangeNodeOld
	}
	return &seatForChange{o: o, sub: sub, periodEnd: end, customer: customer}, nil
}

func openChange(ctx context.Context, c *sql.Conn, seat string) (*PlanChange, error) {
	var x PlanChange
	err := c.QueryRowContext(ctx, `SELECT change_id,seat_ref,direction,status,to_plan_name,hosted_url,from_offer,to_offer,to_total,amount_due,effective_at
FROM seat_plan_changes WHERE seat_ref=? AND status IN (?,?,?) ORDER BY created DESC LIMIT 1`, seat, ChangeCalling, ChangePending, ChangeScheduled).Scan(
		&x.ID, &x.SeatRef, &x.Direction, &x.Status, &x.ToPlanName, &x.HostedURL, &x.FromOffer, &x.ToOffer, &x.ToTotal, &x.AmountDue, &x.EffectiveAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil && missingTable(err) {
		return nil, nil
	}
	return &x, err
}

// OpenChanges is customer's waiting change per seat (pages).
func (s *Service) OpenChanges(customer string) map[string]*PlanChange {
	out := map[string]*PlanChange{}
	_ = s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(context.Background(), `SELECT seat_ref FROM seat_plan_changes WHERE customer_id=? AND status IN (?,?,?)`,
			customer, ChangeCalling, ChangePending, ChangeScheduled)
		if err != nil {
			return nil
		}
		var seats []string
		for rows.Next() {
			var x string
			if rows.Scan(&x) == nil {
				seats = append(seats, x)
			}
		}
		rows.Close()
		for _, seat := range seats {
			if x, err := openChange(context.Background(), c, seat); err == nil && x != nil {
				out[seat] = x
			}
		}
		return nil
	})
	return out
}

// PaidSeatOn is customer's live paid seat on instance ("" when none).
func (s *Service) PaidSeatOn(customer, instance string) string {
	var ref string
	_ = s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(context.Background(), `SELECT m.seat_ref FROM seat_market m JOIN seat_subscriptions s ON s.seat_ref=m.seat_ref
JOIN seat_orders o ON o.order_ref=m.seat_ref WHERE m.customer_id=? AND m.instance_id=? AND o.mode<>? AND s.revoked_at=0
AND s.status IN ('active','past_due','trialing','incomplete') AND s.period_end>? ORDER BY m.created DESC LIMIT 1`, customer, instance, ModeManual, s.Now()).Scan(&ref)
	})
	return ref
}

// prorate is the remaining share of the period at now (0..1).
func prorate(o *Order, periodEnd, now int64) float64 {
	length := instanceoffers.PeriodDays(o.Period) * 86400
	if length <= 0 {
		return 0
	}
	f := float64(periodEnd-now) / float64(length)
	return min(max(f, 0), 1)
}

func roundMinor(x float64) int64 {
	if x < 0 {
		return -int64(-x + 0.5)
	}
	return int64(x + 0.5)
}

// ChangeOptions is the change page of customer's seat.
func (s *Service) ChangeOptions(customer, seat, lang string) (*ChangeView, error) {
	var v *ChangeView
	err := s.Run(false, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		x, err := loadSeatForChange(ctx, c, customer, seat, now)
		if err != nil {
			return err
		}
		o := x.o
		v = &ChangeView{SeatRef: seat, InstanceID: o.InstanceID, Currency: o.Currency, Period: o.Period, PlanName: o.PlanName,
			OfferID: o.OfferID, TotalMinor: o.TotalMinor, PeriodEnd: x.periodEnd}
		if v.Pending, err = openChange(ctx, c, seat); err != nil {
			return err
		}
		var raw string
		if err := c.QueryRowContext(ctx, `SELECT offers FROM instance_public_offers WHERE instance_id=?`, o.InstanceID).Scan(&raw); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		var offers []instanceoffers.Offer
		if json.Unmarshal([]byte(raw), &offers) != nil {
			return nil
		}
		bps, err := payouts.ServiceFeeBPSConn(ctx, c)
		if err != nil {
			return err
		}
		f := prorate(o, x.periodEnd, now)
		for _, of := range offers {
			if of.PriceMinor <= 0 || of.Period != o.Period || !strings.EqualFold(of.Currency, o.Currency) {
				continue
			}
			cur := of.ID == o.OfferID
			if !cur && !of.Enabled && !of.SoldOut {
				continue
			}
			p, err := payouts.PriceForRate(of.Currency, of.PriceMinor, bps)
			if err != nil {
				continue
			}
			opt := PlanOption{Offer: of, Price: p, Current: cur, SoldOut: of.SoldOut && !of.Enabled, Up: p.TotalMinor >= o.TotalMinor}
			if cur {
				opt.Price.TotalMinor = o.TotalMinor
			} else if opt.Up {
				opt.EstimateNow = roundMinor(f * float64(p.TotalMinor-o.TotalMinor))
			}
			v.Options = append(v.Options, opt)
		}
		return nil
	})
	return v, err
}

// ChangeResult tells the page what happened.
type ChangeResult struct {
	Direction, Status, HostedURL string
	AmountDue, EffectiveAt       int64
}

// ChangePlan moves customer's seat to offer (upgrade now, downgrade at
// the renewal).
func (s *Service) ChangePlan(ctx context.Context, customer, seat string, offer int64) (*ChangeResult, error) {
	key, ok := LoadKey(s.Root)
	pc, can := s.client().(PlanChanger)
	if !ok || !can {
		return nil, ErrNotAvailable
	}
	var x *seatForChange
	var q *Quote
	var id string
	var oldLines [3]int64
	var newPrice payouts.BuyerPrice
	var diff [3]int64
	up := false
	err := s.Run(true, func(c *sql.Conn) error {
		now := s.Now()
		var err error
		if x, err = loadSeatForChange(ctx, c, customer, seat, now); err != nil {
			return err
		}
		o := x.o
		if owner, _ := nodeOwner(ctx, c, o.InstanceID); bans.SharerRestricted(ctx, c, owner) != nil {
			return ErrNotForSale
		}
		if p, err := openChange(ctx, c, seat); err != nil {
			return err
		} else if p != nil {
			return ErrChangePending
		}
		if offer == o.OfferID {
			return ErrChangeSame
		}
		if q, err = quoteFor(ctx, c, Request{InstanceID: o.InstanceID, OfferID: offer, BuyerRef: o.BuyerRef}, now, o.BuyerRef); err != nil {
			return err
		}
		if q.OwnerUID != o.OwnerUID {
			return ErrChangeUnavailable
		}
		if q.Offer.Period != o.Period || !strings.EqualFold(q.Offer.Currency, o.Currency) {
			return ErrChangePeriod
		}
		if q.Offer.PriceMinor == 0 {
			return ErrFree
		}
		newPrice = q.Price
		oldLines = [3]int64{o.PriceMinor, o.ServiceFeeMinor, o.ProcessingMinor}
		newLines := [3]int64{newPrice.SeatMinor, newPrice.ServiceFeeMinor, newPrice.ProcessingMinor}
		up = newPrice.TotalMinor >= o.TotalMinor
		if up {
			f := prorate(o, x.periodEnd, now)
			for i := range diff {
				diff[i] = roundMinor(f * float64(newLines[i]-oldLines[i]))
			}
		}
		id = "chg_" + randHex(16)
		dir, eff := "down", x.periodEnd
		if up {
			dir, eff = "up", now
		}
		_, err = c.ExecContext(ctx, `INSERT INTO seat_plan_changes(change_id,seat_ref,customer_id,direction,from_offer,to_offer,to_plan_id,to_plan_name,to_seats,
to_price,to_service_fee,to_processing,to_total,to_bps,diff_seat,diff_service_fee,diff_processing,status,effective_at,created,updated)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, seat, customer, dir, o.OfferID, offer, q.Offer.PlanID, q.Offer.Name, q.Offer.Seats,
			newPrice.SeatMinor, newPrice.ServiceFeeMinor, newPrice.ProcessingMinor, newPrice.TotalMinor, newPrice.ServiceFeeBPS,
			diff[0], diff[1], diff[2], ChangeCalling, eff, now, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	fail := func(cause error) (*ChangeResult, error) {
		s.logf("seatcheckout: plan change %s on seat %s failed: %v", id, seat, cause)
		_ = s.Run(true, func(c *sql.Conn) error {
			_, err := c.ExecContext(ctx, `UPDATE seat_plan_changes SET status=?,error=?,updated=? WHERE change_id=? AND status=?`,
				ChangeFailed, truncateRunes(cause.Error(), 300), s.Now(), id, ChangeCalling)
			return err
		})
		return nil, ErrChangeStripe
	}
	items, err := pc.SubscriptionItems(ctx, key, x.sub)
	if err != nil {
		return fail(err)
	}
	changes, err := itemChanges(items, oldLines, [3]int64{newPrice.SeatMinor, newPrice.ServiceFeeMinor, newPrice.ProcessingMinor})
	if err != nil {
		return fail(err)
	}
	proration := "none"
	if up {
		proration = "always_invoice"
	}
	res, err := pc.UpdateSubscriptionItems(ctx, key, x.sub, SubUpdate{Items: changes, Currency: strings.ToLower(x.o.Currency), Interval: x.o.Period,
		Proration: proration, Idem: id})
	if err != nil {
		return fail(err)
	}
	out := &ChangeResult{Direction: "down", Status: ChangeScheduled, EffectiveAt: x.periodEnd}
	err = s.Run(true, func(c *sql.Conn) error {
		now := s.Now()
		if !up {
			_, err := c.ExecContext(ctx, `UPDATE seat_plan_changes SET status=?,updated=? WHERE change_id=? AND status=?`, ChangeScheduled, now, id, ChangeCalling)
			return err
		}
		out.Direction, out.AmountDue, out.EffectiveAt = "up", res.AmountDue, now
		paid := !res.Pending && (res.InvoiceStatus == "paid" || res.AmountDue == 0)
		if !paid {
			out.Status, out.HostedURL = ChangePending, res.HostedURL
			_, err := c.ExecContext(ctx, `UPDATE seat_plan_changes SET status=?,invoice_id=?,hosted_url=?,amount_due=?,updated=? WHERE change_id=? AND status=?`,
				ChangePending, res.InvoiceID, res.HostedURL, res.AmountDue, now, id, ChangeCalling)
			return err
		}
		out.Status = ChangeApplied
		if _, err := c.ExecContext(ctx, `UPDATE seat_plan_changes SET invoice_id=?,amount_due=?,updated=? WHERE change_id=? AND invoice_id=''`,
			res.InvoiceID, res.AmountDue, now, id); err != nil {
			return err
		}
		return applyChange(ctx, c, id, now)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// itemChanges maps the subscription items to the seat / service fee /
// payment fee lines by their current amounts (the checkout created them
// in that order, leaving out zero lines) and gives each its new amount.
// A line that was zero gets a new item on the seat product; a line that
// becomes zero keeps its item at 0 (pending updates cannot delete).
func itemChanges(items []SubItem, old, next [3]int64) ([]SubItemChange, error) {
	used := make([]bool, len(items))
	var out []SubItemChange
	product := ""
	for role := 0; role < 3; role++ {
		found := -1
		if old[role] > 0 {
			for i, it := range items {
				if !used[i] && it.Amount == old[role] {
					found = i
					break
				}
			}
			if found < 0 {
				return nil, errors.New("subscription items do not match the order")
			}
			used[found] = true
			if product == "" {
				product = items[found].Product
			}
			out = append(out, SubItemChange{ID: items[found].ID, Product: items[found].Product, Amount: next[role]})
			continue
		}
		if next[role] > 0 {
			out = append(out, SubItemChange{Amount: next[role]})
		}
	}
	for i := range used {
		if !used[i] && items[i].Amount != 0 {
			return nil, errors.New("subscription has an unknown item")
		}
	}
	if product == "" || !strings.HasPrefix(product, "prod_") {
		return nil, errors.New("subscription items carry no product")
	}
	for i := range out {
		if out[i].Product == "" {
			out[i].Product = product
		}
	}
	return out, nil
}

// applyChange makes change id the seat's plan: the order lines, the
// subscription offer and one grant delivery (same seat ref) carrying the
// new plan up to the paid period end. Idempotent on the change status.
func applyChange(ctx context.Context, c *sql.Conn, id string, now int64) error {
	var seat, status string
	var offer, planID, seats, price, fee, proc, total, bps int64
	var name string
	err := c.QueryRowContext(ctx, `SELECT seat_ref,status,to_offer,to_plan_id,to_plan_name,to_seats,to_price,to_service_fee,to_processing,to_total,to_bps
FROM seat_plan_changes WHERE change_id=?`, id).Scan(&seat, &status, &offer, &planID, &name, &seats, &price, &fee, &proc, &total, &bps)
	if err != nil {
		return err
	}
	if status == ChangeApplied || status == ChangeCancelled || status == ChangeFailed {
		return nil
	}
	if _, err := c.ExecContext(ctx, `UPDATE seat_orders SET offer_id=?,plan_id=?,plan_name=?,seats=?,price_minor=?,service_fee_minor=?,processing_fee_minor=?,
total_minor=?,service_fee_bps=?,updated=? WHERE order_ref=?`, offer, planID, name, seats, price, fee, proc, total, bps, now, seat); err != nil {
		return err
	}
	if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET offer_id=?,updated=? WHERE seat_ref=?`, offer, now, seat); err != nil {
		return err
	}
	if _, err := c.ExecContext(ctx, `UPDATE seat_plan_changes SET status=?,effective_at=?,updated=? WHERE change_id=?`, ChangeApplied, now, now, id); err != nil {
		return err
	}
	var instance string
	var end int64
	if err := c.QueryRowContext(ctx, `SELECT instance_id,period_end FROM seat_subscriptions WHERE seat_ref=?`, seat).Scan(&instance, &end); err != nil {
		return err
	}
	return queueDelivery(ctx, c, deriveRef("plan-change", id), seat, instance, KindGrant, "", end, now)
}

// pastOffers are the offers seat changed away from (its Stripe metadata
// keeps the first one).
func pastOffers(ctx context.Context, c *sql.Conn, seat string) []int64 {
	rows, err := c.QueryContext(ctx, `SELECT from_offer FROM seat_plan_changes WHERE seat_ref=? AND status=?`, seat, ChangeApplied)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var x int64
		if rows.Scan(&x) == nil {
			out = append(out, x)
		}
	}
	return out
}

// changeForInvoice is the upgrade an update invoice pays: by invoice id,
// else the seat's newest upgrade still waiting (the webhook can beat the
// Stripe response).
func changeForInvoice(ctx context.Context, c *sql.Conn, seat, invoice string) (string, error) {
	var id string
	err := c.QueryRowContext(ctx, `SELECT change_id FROM seat_plan_changes WHERE seat_ref=? AND direction='up'
AND (invoice_id=? OR (invoice_id='' AND status IN (?,?))) ORDER BY created DESC LIMIT 1`, seat, invoice, ChangeCalling, ChangePending).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return "", nil
	}
	return id, err
}

// changeInput is the ledger entry of a paid upgrade difference: the paid
// amount split by the prorated line differences (seat → the sharer,
// service fee, payment fee), never more than paid.
func changeInput(ctx context.Context, c *sql.Conn, o *Order, id, invoice, cur string, paid, now int64) (payouts.OrderInput, bool) {
	var ds, df, dp, bps int64
	if err := c.QueryRowContext(ctx, `SELECT diff_seat,diff_service_fee,diff_processing,to_bps FROM seat_plan_changes WHERE change_id=?`, id).Scan(&ds, &df, &dp, &bps); err != nil {
		return payouts.OrderInput{}, false
	}
	ds, df, dp = max(ds, 0), max(df, 0), max(dp, 0)
	sum := ds + df + dp
	if sum <= 0 || paid <= 0 || o.PricingModel != payouts.ModelBuyerPays || !strings.EqualFold(cur, o.Currency) {
		return payouts.OrderInput{}, false
	}
	in := payouts.OrderInput{OrderID: invoice, BuyerRef: o.BuyerRef, SharerUID: o.OwnerUID, InstanceID: o.InstanceID,
		Plan: planLabel(o), Currency: cur, GrossMinor: paid, PaidAt: now, Model: payouts.ModelBuyerPays, ServiceFeeBPS: bps}
	in.SeatMinor = paid * ds / sum
	in.ServiceFeeMinor = min(paid*df/sum, paid-in.SeatMinor)
	in.ProcessingMinor = paid - in.SeatMinor - in.ServiceFeeMinor
	return in, true
}

// dueScheduled applies seat's scheduled downgrade at its renewal.
func dueScheduled(ctx context.Context, c *sql.Conn, seat string, now int64) (bool, error) {
	var id string
	var eff int64
	err := c.QueryRowContext(ctx, `SELECT change_id,effective_at FROM seat_plan_changes WHERE seat_ref=? AND status=? ORDER BY created DESC LIMIT 1`,
		seat, ChangeScheduled).Scan(&id, &eff)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// The renewal invoice is drafted about an hour before the period end.
	if now < eff-2*86400 {
		return false, nil
	}
	return true, applyChange(ctx, c, id, now)
}

// UndoChange withdraws customer's scheduled downgrade (撤销): the old
// amounts go back on the subscription (no proration).
func (s *Service) UndoChange(ctx context.Context, customer, seat string) error {
	key, ok := LoadKey(s.Root)
	pc, can := s.client().(PlanChanger)
	if !ok || !can {
		return ErrNotAvailable
	}
	var x *seatForChange
	var ch *PlanChange
	var target [3]int64
	err := s.Run(false, func(c *sql.Conn) error {
		var err error
		if x, err = loadSeatForChange(ctx, c, customer, seat, s.Now()); err != nil {
			return err
		}
		if ch, err = openChange(ctx, c, seat); err != nil {
			return err
		}
		if ch == nil || ch.Status != ChangeScheduled {
			return ErrNoSeat
		}
		return c.QueryRowContext(ctx, `SELECT to_price,to_service_fee,to_processing FROM seat_plan_changes WHERE change_id=?`, ch.ID).Scan(&target[0], &target[1], &target[2])
	})
	if err != nil {
		return err
	}
	o := x.o
	items, err := pc.SubscriptionItems(ctx, key, x.sub)
	if err == nil {
		var changes []SubItemChange
		if changes, err = itemChanges(items, target, [3]int64{o.PriceMinor, o.ServiceFeeMinor, o.ProcessingMinor}); err == nil {
			_, err = pc.UpdateSubscriptionItems(ctx, key, x.sub, SubUpdate{Items: changes, Currency: strings.ToLower(o.Currency), Interval: o.Period,
				Proration: "none", Idem: ch.ID + "-undo"})
		}
	}
	if err != nil {
		s.logf("seatcheckout: undo plan change %s failed: %v", ch.ID, err)
		return ErrChangeStripe
	}
	return s.Run(true, func(c *sql.Conn) error {
		_, err := c.ExecContext(ctx, `UPDATE seat_plan_changes SET status=?,updated=? WHERE change_id=? AND status=?`, ChangeCancelled, s.Now(), ch.ID, ChangeScheduled)
		return err
	})
}
