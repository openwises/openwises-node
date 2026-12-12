package seatcheckout

// crypto.go — -15y: paying one seat period in crypto through the
// platform's self-hosted PayRam server, as the alternative to Stripe.
//
// Only while the gate in crypto_settings.go is open does the checkout
// offer 「支付方式（二选一）」; the buyer then pays
//
//	seat price + service fee (the service fee setting) + crypto channel fee
//	(the crypto fee setting, of seat + service fee, half-up), no card
//	processing fee,
//
// stored on the order as for Stripe (pay_method 'crypto', processing_fee_minor
// = the channel fee, crypto_fee_bps = its rate). Flow:
//
//  1. start (seatcheckout.go) with WithPayMethod(ctx, "crypto") stores
//     the order (status creating, mode one_period) and creates a PayRam
//     payment request; the buyer lands on CryptoPagePath (address,
//     amount, network, expiry, link to PayRam's own page).
//  2. PayRam calls WebhookPath; the HMAC signature is verified
//     (VerifyWebhook) and the event id recorded (payram_events). The
//     webhook only wakes SyncCrypto, which reads the payment request
//     back from the server and acts on that answer. The status page and
//     CryptoPass (worker) sync too, so a lost webhook only delays.
//  3. Provisioning needs status confirmed, the full crypto amount and at
//     least max(min_confirmations setting, the server's own requirement)
//     confirmations. It is done once (seat_crypto_invoices.provisioned_at):
//     one payout ledger order "cr_<order hex>" (channel crypto: settled at
//     once, no processor fee, the sharer's payout is the seat price, the
//     channel fee stays with the platform), one seat_invoices row (receipt),
//     the seat for one period with no auto-renew (cancel_at_period_end=1,
//     cancel_reason crypto_one_period: the 7/3/1-day reminders point to
//     the pay-again page) and the grant + cancel_renewal deliveries.
//  4. Expired without full payment: order expired, nothing provisioned.
//     Underpaid: order underpaid, nothing provisioned, visible to the
//     administrator (payments page) and the buyer (status page).

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"openwises/platform/internal/instanceoffers"
	"openwises/platform/internal/payouts"
	"openwises/platform/internal/payram"
)

// Crypto paths (customer plane).
const (
	CryptoPagePath  = "/seat-checkout/crypto"
	CryptoRenewPath = "/seat-checkout/renew"
	WebhookPath     = "/api/payram/webhook"
)

// ModeOnePeriod is seat_orders.mode of a crypto order: one paid period,
// no subscription.
const ModeOnePeriod = "one_period"

// ReasonCryptoOnePeriod is seat_subscriptions.cancel_reason of a crypto
// seat (never renews by itself).
const ReasonCryptoOnePeriod = "crypto_one_period"

// CryptoInvoiceTTL is how long a payment request stays payable (= the
// seat hold of an open checkout, nodeconfig.HoldTTL).
const CryptoInvoiceTTL = SessionTTL

// Order statuses only crypto orders reach.
const StatusUnderpaid = "underpaid"

type payMethodKey struct{}

// WithPayMethod selects the payment method of a start: "" Stripe,
// payouts.ChannelCrypto PayRam.
func WithPayMethod(ctx context.Context, method string) context.Context {
	return context.WithValue(ctx, payMethodKey{}, method)
}

func payMethod(ctx context.Context) string {
	v, _ := ctx.Value(payMethodKey{}).(string)
	return v
}

// cryptoURL is the status page of order ref.
func (s *Service) cryptoURL(ref string) string {
	return strings.TrimRight(s.Origin, "/") + CryptoPagePath + "?order=" + url.QueryEscape(ref)
}

// LedgerID is the payout ledger / receipt id of a crypto order.
func LedgerID(ref string) string { return "cr_" + strings.TrimPrefix(ref, "sco_") }

// startCryptoInvoice creates the PayRam payment request of a stored
// order and returns the status page URL.
func (s *Service) startCryptoInvoice(ctx context.Context, ref string, q *Quote, price payouts.BuyerPrice, cfg payram.Config, coins []string, lang string) (string, error) {
	// -15x: PayRam shows the buyer 「河内 #3 · <plan>」, never the node host.
	desc := truncateRunes(s.BuyerLabel(ctx, q.InstanceID, q.Offer, lang), 200)
	inv, err := s.payram().CreateInvoice(ctx, cfg, payram.InvoiceRequest{Reference: ref, AmountMinor: price.TotalMinor,
		Currency: strings.ToLower(q.Offer.Currency), Accepted: coins, Description: desc,
		CallbackURL: strings.TrimRight(s.Origin, "/") + WebhookPath, ExpiresIn: CryptoInvoiceTTL})
	if err == nil && (!payram.ValidID(inv.ID) || (inv.Reference != "" && inv.Reference != ref) ||
		(inv.AmountMinor != 0 && inv.AmountMinor != price.TotalMinor) || (inv.Currency != "" && !strings.EqualFold(inv.Currency, q.Offer.Currency))) {
		err = errors.New("payram: payment request does not match the order")
	}
	now := s.Now()
	target := s.cryptoURL(ref)
	if uerr := s.Run(true, func(c *sql.Conn) error {
		if err != nil {
			_, e := c.ExecContext(ctx, `UPDATE seat_orders SET status=?,updated=? WHERE order_ref=? AND status=?`, StatusUncertain, now, ref, StatusCreating)
			return e
		}
		exp := inv.ExpiresAt
		if exp <= now {
			exp = now + CryptoInvoiceTTL
		}
		if _, e := c.ExecContext(ctx, `INSERT OR IGNORE INTO seat_crypto_invoices(invoice_id,seat_ref,status,pay_url,address,coin,network,amount_crypto,
required_confirmations,expires_at,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, inv.ID, ref, payram.StatusPending, inv.PayURL, inv.Address,
			inv.Coin, inv.Network, inv.AmountCrypto, inv.RequiredConfirmations, exp, now, now); e != nil {
			return e
		}
		_, e := c.ExecContext(ctx, `UPDATE seat_orders SET status=?,session_id=?,checkout_url=?,updated=? WHERE order_ref=? AND status=?`,
			StatusOpen, inv.ID, target, now, ref, StatusCreating)
		return e
	}); uerr != nil {
		return "", uerr
	}
	if err != nil {
		s.logf("seatcheckout: payram payment request for %s failed: %v", ref, err)
		return "", ErrPayRam
	}
	return target, nil
}

// CryptoInvoice is one crypto payment as the status page shows it.
type CryptoInvoice struct {
	InvoiceID, SeatRef, Status, PayURL, Address, Coin, Network, AmountCrypto, PaidCrypto, Note string
	Confirmations, RequiredConfirmations, ExpiresAt, ProvisionedAt, Created                    int64
	Order                                                                                      *Order
	Customer                                                                                   string // seat_market owner ("" = node flow)
	Domain                                                                                     string
}

// Terminal reports whether nothing will change any more.
func (x *CryptoInvoice) Terminal() bool {
	return x.ProvisionedAt > 0 || x.Status == payram.StatusExpired || x.Status == payram.StatusFailed || x.Status == StatusUnderpaid || x.Status == "mismatch"
}

func loadCryptoInvoice(ctx context.Context, c *sql.Conn, where string, arg any) (*CryptoInvoice, error) {
	var x CryptoInvoice
	err := c.QueryRowContext(ctx, `SELECT invoice_id,seat_ref,status,pay_url,address,coin,network,amount_crypto,paid_crypto,note,confirmations,
required_confirmations,expires_at,provisioned_at,created FROM seat_crypto_invoices WHERE `+where+` ORDER BY created DESC LIMIT 1`, arg).Scan(
		&x.InvoiceID, &x.SeatRef, &x.Status, &x.PayURL, &x.Address, &x.Coin, &x.Network, &x.AmountCrypto, &x.PaidCrypto, &x.Note,
		&x.Confirmations, &x.RequiredConfirmations, &x.ExpiresAt, &x.ProvisionedAt, &x.Created)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if x.Order, err = loadOrder(ctx, c, `order_ref=?`, x.SeatRef); err != nil {
		return nil, err
	}
	err = c.QueryRowContext(ctx, `SELECT customer_id FROM seat_market WHERE seat_ref=?`, x.SeatRef).Scan(&x.Customer)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
		return nil, err
	}
	if x.Order != nil {
		if x.Domain, err = instanceDomain(ctx, c, x.Order.InstanceID); err != nil {
			return nil, err
		}
	}
	return &x, nil
}

// CryptoStatus is the status page view of order ref (nil when ref is not
// a crypto order). A payment still open is synced first (at most every
// 10 seconds).
func (s *Service) CryptoStatus(ctx context.Context, ref string) (*CryptoInvoice, error) {
	if !ValidOrderRef(ref) {
		return nil, nil
	}
	read := func() (*CryptoInvoice, error) {
		var x *CryptoInvoice
		err := s.Run(false, func(c *sql.Conn) error {
			var err error
			x, err = loadCryptoInvoice(context.Background(), c, `seat_ref=?`, ref)
			return err
		})
		return x, err
	}
	x, err := read()
	if err != nil || x == nil {
		return x, err
	}
	if !x.Terminal() {
		var synced int64
		_ = s.Run(false, func(c *sql.Conn) error {
			return c.QueryRowContext(ctx, `SELECT synced FROM seat_crypto_invoices WHERE invoice_id=?`, x.InvoiceID).Scan(&synced)
		})
		if s.Now()-synced >= 10 {
			if _, err := s.SyncCrypto(ctx, x.InvoiceID); err != nil {
				s.logf("seatcheckout: crypto sync %s: %v", x.InvoiceID, err)
			}
			return read()
		}
	}
	return x, nil
}

// SyncCrypto reads payment request id back from PayRam and applies it.
// It returns what happened (crypto-paid | crypto-confirming |
// crypto-pending | crypto-expired | crypto-underpaid | crypto-failed |
// crypto-mismatch | crypto-unknown | crypto-done | crypto-unconfigured).
func (s *Service) SyncCrypto(ctx context.Context, id string) (string, error) {
	if !payram.ValidID(id) {
		return "crypto-unknown", nil
	}
	var x *CryptoInvoice
	var row payramRow
	if err := s.Run(false, func(c *sql.Conn) error {
		var err error
		if x, err = loadCryptoInvoice(ctx, c, `invoice_id=?`, id); err != nil {
			return err
		}
		row, err = loadPayRam(ctx, c)
		return err
	}); err != nil {
		return "", err
	}
	if x == nil || x.Order == nil {
		return "crypto-unknown", nil
	}
	if x.ProvisionedAt > 0 {
		return "crypto-done", nil
	}
	cfg, ok := s.payramConfig(row)
	if !ok {
		return "crypto-unconfigured", nil
	}
	inv, err := s.payram().GetInvoice(ctx, cfg, id)
	if err != nil {
		return "", err
	}
	o := x.Order
	now := s.Now()
	if inv.ID != id || (inv.Reference != "" && inv.Reference != o.Ref) || (inv.AmountMinor != 0 && inv.AmountMinor != o.TotalMinor) ||
		(inv.Currency != "" && !strings.EqualFold(inv.Currency, o.Currency)) {
		s.logf("seatcheckout: payram %s does not match order %s", id, o.Ref)
		return "crypto-mismatch", s.markCrypto(ctx, x, inv, "mismatch", "", now)
	}
	want := x.AmountCrypto
	if want == "" {
		want = inv.AmountCrypto
	}
	full := want != "" && payram.AtLeast(inv.PaidCrypto, want)
	required := max(row.MinConfirmations, inv.RequiredConfirmations, x.RequiredConfirmations, 1)
	switch {
	case inv.Status == payram.StatusConfirmed && full && inv.Confirmations >= required:
		if err := s.markCrypto(ctx, x, inv, payram.StatusConfirmed, "", now); err != nil {
			return "", err
		}
		return "crypto-paid", s.provisionCrypto(ctx, x, now)
	case inv.Status == payram.StatusUnderpaid || ((inv.Status == payram.StatusConfirmed || inv.Status == payram.StatusExpired) && inv.PaidCrypto != "" && !full):
		return "crypto-underpaid", s.markCrypto(ctx, x, inv, StatusUnderpaid, StatusUnderpaid, now)
	case inv.Status == payram.StatusExpired:
		return "crypto-expired", s.markCrypto(ctx, x, inv, payram.StatusExpired, StatusExpired, now)
	case inv.Status == payram.StatusFailed:
		return "crypto-failed", s.markCrypto(ctx, x, inv, payram.StatusFailed, StatusFailed, now)
	case inv.Status == payram.StatusConfirming || inv.Status == payram.StatusConfirmed:
		return "crypto-confirming", s.markCrypto(ctx, x, inv, payram.StatusConfirming, "", now)
	}
	return "crypto-pending", s.markCrypto(ctx, x, inv, payram.StatusPending, "", now)
}

// markCrypto stores the server's view; orderStatus != "" also moves an
// unpaid order there.
func (s *Service) markCrypto(ctx context.Context, x *CryptoInvoice, inv payram.Invoice, status, orderStatus string, now int64) error {
	return s.Run(true, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, `UPDATE seat_crypto_invoices SET status=CASE WHEN provisioned_at>0 THEN status ELSE ? END,
paid_crypto=CASE WHEN ?<>'' THEN ? ELSE paid_crypto END,confirmations=?,required_confirmations=CASE WHEN ?>required_confirmations THEN ? ELSE required_confirmations END,
address=CASE WHEN address='' THEN ? ELSE address END,coin=CASE WHEN coin='' THEN ? ELSE coin END,network=CASE WHEN network='' THEN ? ELSE network END,
synced=?,updated=? WHERE invoice_id=?`, status, inv.PaidCrypto, inv.PaidCrypto, inv.Confirmations, inv.RequiredConfirmations, inv.RequiredConfirmations,
			inv.Address, inv.Coin, inv.Network, now, now, x.InvoiceID); err != nil {
			return err
		}
		if orderStatus == "" {
			return nil
		}
		res, err := c.ExecContext(ctx, `UPDATE seat_orders SET status=?,updated=? WHERE order_ref=? AND status IN ('creating','open','uncertain')`, orderStatus, now, x.SeatRef)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 1 && orderStatus == StatusUnderpaid {
			_, err = c.ExecContext(ctx, `INSERT INTO auth_audit VALUES(?,?,?)`, "platform", "payram.underpaid:"+x.SeatRef+":"+x.InvoiceID, now)
		}
		return err
	})
}

// provisionCrypto records and grants a confirmed crypto payment once.
func (s *Service) provisionCrypto(ctx context.Context, x *CryptoInvoice, now int64) error {
	o := x.Order
	ledger := LedgerID(o.Ref)
	cur := strings.ToLower(o.Currency)
	in := orderInput(o, ledger, cur, o.TotalMinor, now)
	in.SharerUID = s.payoutOwner(ctx, o, now) // node transfer: owner at payment time
	in.Channel = payouts.ChannelCrypto
	if in.Model != payouts.ModelBuyerPays {
		return errors.New("seatcheckout: crypto order without buyer-pays lines")
	}
	if _, err := s.Record(in); err != nil {
		return err
	}
	end := now + instanceoffers.PeriodDays(o.Period)*86400
	return s.Run(true, func(c *sql.Conn) error {
		res, err := c.ExecContext(ctx, `UPDATE seat_crypto_invoices SET provisioned_at=?,status=?,updated=? WHERE invoice_id=? AND provisioned_at=0`,
			now, payram.StatusConfirmed, now, x.InvoiceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil // already provisioned
		}
		if err := ensureSeat(ctx, c, o, "", now); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `UPDATE seat_subscriptions SET status='active',cancel_at_period_end=1,cancel_reason=?,
period_end=CASE WHEN period_end<? THEN ? ELSE period_end END,updated=? WHERE seat_ref=? AND status<>'revoked'`, ReasonCryptoOnePeriod, end, end, now, o.Ref); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT OR IGNORE INTO seat_invoices(invoice_id,seat_ref,payment_intent,charge_id,amount_minor,currency,period_end,paid_at,created)
VALUES(?,?,'','',?,?,?,?,?)`, ledger, o.Ref, o.TotalMinor, cur, end, now, now); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `UPDATE seat_orders SET status='paid',paid_minor=?,paid_currency=?,paid_at=?,updated=? WHERE order_ref=? AND paid_at=0`,
			o.TotalMinor, cur, now, now, o.Ref); err != nil {
			return err
		}
		if err := queueDelivery(ctx, c, deriveRef("grant", ledger), o.Ref, o.InstanceID, KindGrant, ledger, end, now); err != nil {
			return err
		}
		// The node learns at once that this seat does not renew.
		if err := queueDelivery(ctx, c, deriveRef("cancel-crypto", o.Ref), o.Ref, o.InstanceID, KindCancelRenewal, "", end, now); err != nil {
			return err
		}
		_, err = c.ExecContext(ctx, `INSERT INTO auth_audit VALUES(?,?,?)`, "platform", "payram.provisioned:"+o.Ref+":"+x.InvoiceID, now)
		return err
	})
}

// ApplyPayRamWebhook verifies and applies one webhook body. status is
// the HTTP status to answer (200 also for a duplicate; 400 bad
// signature; 404 when crypto is not configured).
func (s *Service) ApplyPayRamWebhook(ctx context.Context, body []byte, header func(string) string) (int, string) {
	var row payramRow
	if err := s.Run(false, func(c *sql.Conn) error {
		var err error
		row, err = loadPayRam(ctx, c)
		return err
	}); err != nil {
		return 503, "unavailable"
	}
	secret, ok := s.open(row.secret)
	if !ok {
		return 404, "not-configured"
	}
	ev, err := s.payram().VerifyWebhook([]byte(secret), body, header)
	if err != nil {
		if errors.Is(err, payram.ErrSignature) {
			return 400, "bad-signature"
		}
		return 400, "bad-request"
	}
	now := s.Now()
	dup := false
	if err := s.Run(true, func(c *sql.Conn) error {
		var result string
		err := c.QueryRowContext(ctx, `SELECT result FROM payram_events WHERE event_id=?`, ev.ID).Scan(&result)
		if err == nil {
			dup = result != ""
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = c.ExecContext(ctx, `INSERT INTO payram_events(event_id,invoice_id,created,updated) VALUES(?,?,?,?)`, ev.ID, ev.InvoiceID, now, now)
		return err
	}); err != nil {
		return 503, "unavailable"
	}
	if dup {
		return 200, "duplicate"
	}
	result, err := s.SyncCrypto(ctx, ev.InvoiceID)
	if err != nil {
		s.logf("seatcheckout: payram webhook %s: %v", ev.ID, err)
		return 503, "retry"
	}
	_ = s.Run(true, func(c *sql.Conn) error {
		_, err := c.ExecContext(ctx, `UPDATE payram_events SET result=?,updated=? WHERE event_id=?`, result, s.Now(), ev.ID)
		return err
	})
	return 200, result
}

// CryptoPass (worker) syncs open crypto payments (webhook missed) and
// returns how many it looked at.
func (s *Service) CryptoPass(ctx context.Context) (int, error) {
	var ids []string
	now := s.Now()
	if err := s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, `SELECT invoice_id FROM seat_crypto_invoices WHERE provisioned_at=0 AND status IN ('pending','confirming','confirmed')
AND created>? AND synced<? ORDER BY synced LIMIT 20`, now-2*86400, now-60)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}); err != nil {
		return 0, err
	}
	for _, id := range ids {
		if _, err := s.SyncCrypto(ctx, id); err != nil {
			s.logf("seatcheckout: crypto pass %s: %v", id, err)
		}
	}
	return len(ids), nil
}

// CryptoProblem is one crypto payment an administrator should look at.
type CryptoProblem struct {
	SeatRef, InvoiceID, Status, AmountCrypto, PaidCrypto, Coin, Network, Currency string
	TotalMinor, Created                                                           int64
}

// CryptoProblems lists underpaid / mismatching crypto payments, newest first.
func (s *Service) CryptoProblems(limit int) ([]CryptoProblem, error) {
	var out []CryptoProblem
	err := s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(context.Background(), `SELECT i.seat_ref,i.invoice_id,i.status,i.amount_crypto,i.paid_crypto,i.coin,i.network,o.currency,o.total_minor,i.created
FROM seat_crypto_invoices i JOIN seat_orders o ON o.order_ref=i.seat_ref WHERE i.provisioned_at=0 AND i.status IN ('underpaid','mismatch')
ORDER BY i.created DESC LIMIT ?`, limit)
		if err != nil {
			if missingTable(err) {
				return nil
			}
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x CryptoProblem
			if err := rows.Scan(&x.SeatRef, &x.InvoiceID, &x.Status, &x.AmountCrypto, &x.PaidCrypto, &x.Coin, &x.Network, &x.Currency, &x.TotalMinor, &x.Created); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// RenewTarget is where the pay-again link of customer's crypto seat
// leads: the main-site checkout of the same plan with crypto selected
// ("" when seat is not the customer's crypto seat).
func (s *Service) RenewTarget(customer, seat string) (string, error) {
	if customer == "" || !ValidOrderRef(seat) {
		return "", nil
	}
	var instance string
	var offer int64
	var method string
	err := s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(context.Background(), `SELECT o.instance_id,o.offer_id,o.pay_method FROM seat_market m JOIN seat_orders o ON o.order_ref=m.seat_ref
WHERE m.seat_ref=? AND m.customer_id=?`, seat, customer).Scan(&instance, &offer, &method)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	v := url.Values{"instance": {instance}, "offer": {strconv.FormatInt(offer, 10)}}
	if method == payouts.ChannelCrypto {
		v.Set("method", payouts.ChannelCrypto)
	}
	return PagePath + "?" + v.Encode(), nil
}

// CryptoRenewURL is the pay-again page of a crypto seat.
func CryptoRenewURL(origin, seat string) string {
	return strings.TrimRight(origin, "/") + CryptoRenewPath + "?seat=" + url.QueryEscape(seat)
}
