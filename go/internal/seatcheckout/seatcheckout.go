// Package seatcheckout is issue #39 phase B: a buyer pays an
// instance's seat plan to the PLATFORM's Stripe account, the centre
// records the order in the payout ledger (payouts.Record via
// portal.Accounts.RecordPlatformOrder) and the instance learns about
// the paid order over its authenticated agent channel and grants the
// seat itself.
//
// Flow:
//
//  1. The instance's billing "buy" redirects the signed-in user to
//     GET <centre>/seat-checkout?instance=<id>&offer=<offer id>&buyer=<ref>
//     (the instance's own user id). The centre shows the plan and price
//     from the instance's current public-offer snapshot (#8,
//     instance_public_offers) and a confirm button.
//  2. POST /seat-checkout re-validates everything server side (offer in
//     the CURRENT snapshot and enabled, instance online by the 15-minute
//     heartbeat rule, binding active, the confirmed price/currency equal
//     to the snapshot) and creates a Stripe Checkout Session on the
//     platform account (mode=subscription, auto-renewing per plan
//     period; see Mode). Price
//     and currency come from the snapshot only. A seat_orders row
//     (status creating -> open) is stored first; client_reference_id is
//     its order_ref.
//  3. The Stripe webhook (/api/stripe/webhook, shared with the fee-tier
//     subscriptions) routes seat events by metadata[openwises_kind]=seat
//     (session, invoice and subscription events) or by a stored seat
//     invoice payment (charge refunds and disputes); see subs.go. Every
//     paid invoice (first and each renewal) is one payout order
//     (payouts.Record, order id = invoice id, amount_paid in the
//     settlement currency) and one grant delivered to the instance up to
//     the invoice period end. A full refund or a lost dispute revokes
//     the seat (revoke delivery) and cancels the Stripe subscription.
//     Each event is applied once (stripe_events).
//  4. The instance agent polls POST /instance/v1/orders (DPoP, scope
//     license:heartbeat, AuthorizeInstanceReport) and receives the not
//     yet acknowledged deliveries (grant / revoke / cancel_renewal) of
//     its own instance, acknowledging them after the instance web
//     applied them, and forwards buyers' "cancel auto-renew" requests.
//     Delivery is at-least-once; the instance applies idempotently.
//
// Without the restricted API key file (KeyFile, next to
// stripe-webhook.secret, 0600) the checkout answers "平台收款暂未开放 /
// Platform checkout not available yet" and changes nothing, and the
// orders channel tells instances checkout is unavailable (they keep
// their own merchant checkout). The key is never logged.
package seatcheckout

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"openwises/platform/internal/bans"
	"openwises/platform/internal/directory"
	"openwises/platform/internal/instanceoffers"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodepath"
	"openwises/platform/internal/nodeplace"
	"openwises/platform/internal/payouts"
	"openwises/platform/internal/payram"
)

// PagePath is the browser checkout page on the customer plane.
const PagePath = "/seat-checkout"

// Mode is the Stripe Checkout mode of every seat session (#39 phase C,
// owner decision): an auto-renewing subscription, interval = the offer
// period (month | year, interval_count 1; the public snapshot has no
// other periods). Renewals of a node that went dead or withdrew/repriced
// the plan are stopped by the health pass (cancel_at_period_end).
const Mode = "subscription"

// SessionTTL is the Checkout Session lifetime (Stripe minimum 30 min).
const SessionTTL = 1800

// Order statuses.
const (
	StatusCreating  = "creating"  // row stored, Stripe not yet answered
	StatusOpen      = "open"      // session created, awaiting payment
	StatusUncertain = "uncertain" // Stripe call failed/unclear
	StatusPaid      = "paid"      // paid; delivered until acknowledged
	StatusExpired   = "expired"   // session expired unpaid
	StatusFailed    = "failed"    // asynchronous payment failed
)

// Stripe metadata keys (on the session and its payment intent).
const (
	MetaKind     = "openwises_kind"
	MetaOrderRef = "order_ref"
	MetaInstance = "instance_id"
	MetaOffer    = "offer_id"
	MetaOwner    = "owner_uid"
	MetaBuyer    = "buyer_ref"
	KindSeat     = "seat"
)

// Error is a refusal with bilingual text.
type Error struct {
	Code   string
	Zh, En string
}

func (e *Error) Error() string { return "seatcheckout: " + e.Code }

// Text is the message in lang ("en" or anything else = zh).
func (e *Error) Text(lang string) string {
	if lang == "en" {
		return e.En
	}
	return e.Zh
}

// Refusals.
var (
	ErrNotAvailable = &Error{"not_available", "平台收款暂未开放。", "Platform checkout not available yet."}
	ErrInvalid      = &Error{"invalid_request", "购买链接无效，请回到节点重新选择套餐。", "Invalid purchase link. Go back to the node and choose a plan again."}
	ErrOffer        = &Error{"offer_unavailable", "该套餐当前未在此节点公开出售。", "This plan is not currently offered publicly on this node."}
	ErrOffline      = &Error{"instance_offline", "该节点当前离线（超过 15 分钟没有心跳），暂不能购买。", "This node is offline (no heartbeat for over 15 minutes); purchases are paused."}
	ErrBinding      = &Error{"binding_inactive", "该节点的授权当前无效，暂不能购买。", "This node's license is not active; purchases are paused."}
	ErrNoReturn     = &Error{"no_public_address", "该节点尚未公开地址，暂不能购买。", "This node has no public address yet; purchases are paused."}
	ErrPriceChanged = &Error{"price_changed", "价格已变化，请核对新价格后再确认。", "The price has changed. Review the new price and confirm again."}
	ErrFree         = &Error{"free_offer", "免费套餐无需付款，请在节点上直接开通。", "Free plans need no payment; activate them on the node."}
	ErrRateLimited  = &Error{"rate_limited", "购买尝试过于频繁，请稍后再试。", "Too many checkout attempts; try again later."}
	ErrSoldOut      = &Error{"sold_out", "已售罄。", "Sold out."}
	ErrTestNode     = &Error{"test_node", "这个节点是测试节点，不出售。", "This is a test node; it is not for sale."}
	ErrCurrency     = &Error{"currency_unsupported", "该套餐的币种暂不支持付款，请联系分享者改用 USD 等常用币种。", "This plan's currency can't be paid yet. Ask the sharer to use USD or another common currency."}
	ErrStripe       = &Error{"stripe_failed", "支付页面暂时无法创建，未扣款，请稍后重试。", "The payment page could not be created; you were not charged. Try again later."}
)

// Runner runs fn in one transaction on the accounts store (write =
// BEGIN IMMEDIATE); portal.Accounts supplies its plane-checked one.
type Runner = payouts.Runner

// Service is the checkout over one customer accounts store.
type Service struct {
	Run Runner
	Now func() int64
	// Root is the portal state directory (KeyFile lives there).
	Root string
	// Client talks to Stripe (nil = HTTPClient).
	Client Client
	// Record and SetRefund are the payout ledger entry points
	// (portal.Accounts.RecordPlatformOrder / Payouts().SetRefund).
	Record    func(payouts.OrderInput) (bool, error)
	SetRefund func(orderID, kind string, feeReturned bool) (string, error)
	// Origin is the centre's customer origin (https://openwises.com):
	// main-site buyers return to Origin + SubscriptionsPath.
	Origin string
	// Logf receives operational notes (never the key); nil = silent.
	Logf func(format string, args ...any)
	// Seal / Open are the portal settings cipher (Accounts.CipherEncrypt
	// / CipherDecrypt) for the PayRam API key and webhook secret (-15y).
	Seal func([]byte) (string, error)
	Open func(string) ([]byte, error)
	// PayRam is the crypto payment server client (nil = payram.HTTPClient).
	PayRam payram.Client
	// ManualAdminAuthorize is supplied by the trusted admin channel, never a browser actor.
	ManualAdminAuthorize func(context.Context, string) error
	manualAdminContext   context.Context
	// manualOperator is the channel actor ("operator-<name>: <reason>") of
	// an ow-adminop invocation (ManualManager); manualResume marks the
	// worker activating a waiting row that was authorized when it was saved.
	manualOperator string
	manualResume   bool
}

func (s *Service) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

func (s *Service) client() Client {
	if s.Client != nil {
		return s.Client
	}
	return HTTPClient{}
}

// Available reports whether platform checkout can start (a usable key).
func (s *Service) Available() bool { _, ok := LoadKey(s.Root); return ok }

// Request is one purchase: which plan of which instance, for whom.
type Request struct {
	InstanceID string
	OfferID    int64
	BuyerRef   string
}

var (
	instanceIDRe = regexp.MustCompile(`^[\x21-\x7e]{1,200}$`)
	buyerRefRe   = regexp.MustCompile(`^[A-Za-z0-9._:@-]{1,64}$`)
	orderRefRe   = regexp.MustCompile(`^sco_[0-9a-f]{32}$`)
	hostnameRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// ValidOrderRef reports whether ref is a centre order reference.
func ValidOrderRef(ref string) bool { return orderRefRe.MatchString(ref) }

// ParseRequest validates the browser parameters.
func ParseRequest(instance, offer, buyer string) (Request, error) {
	id, err := strconv.ParseInt(offer, 10, 64)
	if err != nil || id < 1 || id > int64(1)<<53 || strconv.FormatInt(id, 10) != offer ||
		!instanceIDRe.MatchString(instance) || !buyerRefRe.MatchString(buyer) {
		return Request{}, ErrInvalid
	}
	return Request{InstanceID: instance, OfferID: id, BuyerRef: buyer}, nil
}

// Quote is a validated purchase: the snapshot offer and where to
// return.
type Quote struct {
	Request
	OwnerUID string
	Offer    instanceoffers.Offer
	Domain   string
	// Price is what the buyer pays: seat price + service fee (the one
	// rate setting, payouts.ServiceFeeBPSConn) + processing fee
	// (payouts.PriceForRate), each shown as its own line.
	Price payouts.BuyerPrice
	// Crypto is the crypto (PayRam) price when crypto checkout is open
	// (crypto_settings.go gate), nil otherwise; CryptoCoins the accepted
	// coin/network pairs.
	Crypto      *payouts.BuyerPrice
	CryptoCoins []string
}

// ReturnURL is the instance page the buyer comes back to.
func (q *Quote) ReturnURL(result string) string {
	return "https://" + q.Domain + "/portal/billing/platform-return?result=" + result
}

func missingTable(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such table") || strings.Contains(msg, "does not exist")
}

// quote validates req against the stored state at now (inside c).
func quote(ctx context.Context, c *sql.Conn, req Request, now int64) (*Quote, error) {
	return quoteFor(ctx, c, req, now, "")
}

// quoteFor is quote; buyer's own open checkout does not count as held.
func quoteFor(ctx context.Context, c *sql.Conn, req Request, now int64, buyer string) (*Quote, error) {
	q := &Quote{Request: req}
	// 1. The offer is in the instance's CURRENT public snapshot.
	var raw string
	err := c.QueryRowContext(ctx, `SELECT owner_id,offers FROM instance_public_offers WHERE instance_id=?`, req.InstanceID).Scan(&q.OwnerUID, &raw)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return nil, ErrOffer
	}
	if err != nil {
		return nil, err
	}
	var offers []instanceoffers.Offer
	if json.Unmarshal([]byte(raw), &offers) != nil {
		return nil, ErrOffer
	}
	found, full := false, false
	for _, o := range offers {
		if o.ID == req.OfferID && o.Enabled {
			q.Offer, found, full = o, true, false
			break
		}
		// The node took the plan off sale only because it has no free
		// seat (sold_out): 已售罄, not 「未公开出售」 (checked after the
		// ban and test-node rules below).
		if o.ID == req.OfferID && o.SoldOut && !found {
			q.Offer, found, full = o, true, true
		}
	}
	if !found || !instanceoffers.ValidCurrency(q.Offer.Currency) || q.Offer.PriceMinor < 0 {
		return nil, ErrOffer
	}
	// -14b: a banned sharer's nodes take no new orders or renewals.
	if bans.SharerRestricted(ctx, c, q.OwnerUID) != nil {
		return nil, ErrNotForSale
	}
	// -18: a 「测试节点」 is in no buy path.
	if nodeplace.IsTest(ctx, c, req.InstanceID) {
		return nil, ErrTestNode
	}
	if full {
		return nil, ErrSoldOut
	}
	bps, err := payouts.ServiceFeeBPSConn(ctx, c)
	if err != nil {
		return nil, err
	}
	if q.Price, err = payouts.PriceForRate(q.Offer.Currency, q.Offer.PriceMinor, bps); err != nil {
		return nil, ErrCurrency
	}
	// -15y: the crypto price, only while the PayRam gate is open.
	if row, ready, err := cryptoGate(ctx, c, now); err != nil {
		return nil, err
	} else if ready {
		cbps, err := payouts.CryptoFeeBPSConn(ctx, c)
		if err != nil {
			return nil, err
		}
		if cp, err := payouts.CryptoPriceForRate(q.Offer.Currency, q.Offer.PriceMinor, bps, cbps); err == nil {
			q.Crypto, q.CryptoCoins = &cp, row.Coins
		}
	}
	// 1b. Seats left: the plan's 「最多售出席位」 and the node's upstream
	// seat cap (nodeconfig capacity.go).
	av, err := nodeconfig.OfferAvailability(ctx, c, req.InstanceID, nodeconfig.Offer{PlanID: q.Offer.PlanID, Name: q.Offer.Name, Category: q.Offer.AICategory, Seats: q.Offer.Seats, ExcludeBuyer: buyer}, now)
	if err != nil {
		return nil, err
	}
	if av.SoldOut(q.Offer.Seats) {
		return nil, ErrSoldOut
	}
	// 2. The binding is active and belongs to the snapshot's owner,
	// whose account still exists.
	var owner, status string
	var end int64
	err = c.QueryRowContext(ctx, `SELECT owner_id,status,entitlement_end FROM license_authority_bindings WHERE instance_id=?`, req.InstanceID).Scan(&owner, &status, &end)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return nil, ErrBinding
	}
	if err != nil {
		return nil, err
	}
	if status != "active" || now >= end || owner != q.OwnerUID {
		return nil, ErrBinding
	}
	var accounts int
	if err := c.QueryRowContext(ctx, `SELECT count(*) FROM accounts WHERE id=?`, owner).Scan(&accounts); err != nil {
		return nil, err
	}
	if accounts == 0 {
		return nil, ErrBinding
	}
	// 3. Online: newest heartbeat within the 15-minute window.
	var hb sql.NullInt64
	err = c.QueryRowContext(ctx, `SELECT MAX(last_issued_at) FROM instance_registrations WHERE instance_id=?`, req.InstanceID).Scan(&hb)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
		return nil, err
	}
	if !hb.Valid || hb.Int64 <= 0 || now-hb.Int64 > directory.NodeOnlineWindow {
		return nil, ErrOffline
	}
	// 4. The public hostname the buyer returns to (directory row by
	// instance_directory_links, else SiteIDFor, as Liveness).
	site := ""
	err = c.QueryRowContext(ctx, `SELECT site_id FROM instance_directory_links WHERE instance_id=?`, req.InstanceID).Scan(&site)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
		return nil, err
	}
	for _, sid := range []string{site, directory.SiteIDFor(req.InstanceID)} {
		if sid == "" {
			continue
		}
		var domain string
		err := c.QueryRowContext(ctx, `SELECT domain FROM partner_sites WHERE id=?`, sid).Scan(&domain)
		if err == nil {
			if d := strings.ToLower(strings.TrimSpace(domain)); hostnameRe.MatchString(d) && len(d) <= 253 {
				q.Domain = d
				break
			}
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
			return nil, err
		}
	}
	if q.Domain == "" {
		return nil, ErrNoReturn
	}
	return q, nil
}

// Quote validates req now (read-only).
func (s *Service) Quote(req Request) (*Quote, error) {
	var q *Quote
	err := s.Run(false, func(c *sql.Conn) error {
		var err error
		q, err = quote(context.Background(), c, req, s.Now())
		return err
	})
	return q, err
}

func newRef() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return "sco_" + hex.EncodeToString(b[:])
}

// PlanName is the stored/display plan name of an offer.
func PlanName(o instanceoffers.Offer, lang string) string {
	switch {
	case lang == "en" && o.NameEn != "":
		return o.NameEn
	case lang != "en" && o.NameZh != "":
		return o.NameZh
	}
	return o.Name
}

// Start validates req again, checks that the confirmed price equals
// the snapshot, stores a pending order and creates the Stripe session.
// It returns the Stripe Checkout URL. Without a usable key it returns
// ErrNotAvailable before touching anything.
func (s *Service) Start(ctx context.Context, req Request, confirmedPrice int64, confirmedCurrency, lang string) (string, error) {
	return s.start(ctx, req, confirmedPrice, confirmedCurrency, lang, "")
}

// start is Start; customerID != "" is a main-site purchase (market.go):
// the buyer is that centre customer, under its per-node pseudonymous
// buyer ref, and the buyer returns to the centre's subscriptions page.
func (s *Service) start(ctx context.Context, req Request, confirmedPrice int64, confirmedCurrency, lang, customerID string) (string, error) {
	key, ok := LoadKey(s.Root)
	if !ok {
		return "", ErrNotAvailable
	}
	now := s.Now()
	var q *Quote
	var ref, reuse string
	method := payMethod(ctx)
	if method != "" && method != payouts.ChannelCrypto {
		return "", ErrInvalid
	}
	var price payouts.BuyerPrice
	var cfg payram.Config
	err := s.Run(true, func(c *sql.Conn) error {
		// One checkout start per node at a time (seat holds: sold + held
		// must stay within the cap). SQLite: BEGIN IMMEDIATE already
		// serializes; PostgreSQL: this row lock until commit.
		if suspended, err := nodeconfig.Suspended(ctx, c, req.InstanceID); err != nil {
			return err
		} else if suspended {
			return ErrNodeSuspended
		}
		if held, err := nodeconfig.SaleHeldCtx(ctx, c, req.InstanceID); err != nil {
			return err
		} else if held {
			return ErrNodeTesting
		}
		if _, err := c.ExecContext(ctx, `UPDATE instance_public_offers SET reported_at=reported_at WHERE instance_id=?`, req.InstanceID); err != nil && !missingTable(err) {
			return err
		}
		buyer := req.BuyerRef
		if customerID != "" {
			var err error
			if buyer, err = marketBuyerRef(ctx, c, customerID, req.InstanceID, now); err != nil {
				return err
			}
		}
		var err error
		if q, err = quoteFor(ctx, c, req, now, buyer); err != nil {
			return err
		}
		if q.Offer.PriceMinor != confirmedPrice || q.Offer.Currency != confirmedCurrency {
			return ErrPriceChanged
		}
		if q.Offer.PriceMinor == 0 {
			return ErrFree
		}
		price = q.Price
		if method == payouts.ChannelCrypto {
			// -15y: crypto only while the gate is open (quoteFor set Crypto).
			row, _, err := cryptoGate(ctx, c, now)
			if err != nil {
				return err
			}
			var ok bool
			if cfg, ok = s.payramConfig(row); q.Crypto == nil || !ok {
				return ErrCryptoUnavailable
			}
			price = *q.Crypto
		}
		if customerID != "" {
			if ep, err := marketEndpoint(ctx, c, req.InstanceID, now); err != nil {
				return err
			} else if ep == "" {
				return ErrMarketNode
			}
			if req.BuyerRef, err = marketBuyerRef(ctx, c, customerID, req.InstanceID, now); err != nil {
				return err
			}
			q.BuyerRef = req.BuyerRef
		}
		var recent int
		if err := c.QueryRowContext(ctx, `SELECT count(*) FROM seat_orders WHERE instance_id=? AND buyer_ref=? AND created>?`,
			req.InstanceID, req.BuyerRef, now-600).Scan(&recent); err != nil {
			return err
		}
		// An open session on the same terms is reused while it has at
		// least 5 minutes left.
		var url string
		err = c.QueryRowContext(ctx, `SELECT order_ref,checkout_url FROM seat_orders WHERE instance_id=? AND offer_id=? AND buyer_ref=?
AND status='open' AND price_minor=? AND currency=? AND pricing_model=? AND total_minor=? AND service_fee_bps=? AND pay_method=? AND crypto_fee_bps=?
AND checkout_url<>'' AND created>? ORDER BY created DESC LIMIT 1`,
			req.InstanceID, req.OfferID, req.BuyerRef, q.Offer.PriceMinor, q.Offer.Currency, payouts.ModelBuyerPays, price.TotalMinor, price.ServiceFeeBPS,
			method, price.CryptoFeeBPS, now-SessionTTL+300).Scan(&ref, &url)
		if err == nil {
			reuse = url
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if recent >= 5 {
			return ErrRateLimited
		}
		ref = newRef()
		mode := Mode
		if method == payouts.ChannelCrypto {
			mode = ModeOnePeriod
		}
		_, err = c.ExecContext(ctx, `INSERT INTO seat_orders(order_ref,instance_id,offer_id,plan_id,plan_name,seats,period,owner_uid,buyer_ref,
price_minor,currency,mode,status,created,updated,pricing_model,service_fee_minor,processing_fee_minor,total_minor,service_fee_bps,pay_method,crypto_fee_bps)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			ref, req.InstanceID, req.OfferID, q.Offer.PlanID, q.Offer.Name, q.Offer.Seats, q.Offer.Period, q.OwnerUID, req.BuyerRef,
			q.Offer.PriceMinor, q.Offer.Currency, mode, StatusCreating, now, now,
			payouts.ModelBuyerPays, price.ServiceFeeMinor, price.ProcessingMinor, price.TotalMinor, price.ServiceFeeBPS, method, price.CryptoFeeBPS)
		if err != nil {
			return err
		}
		if err := recordConsent(ctx, c, ref, customerID, req.BuyerRef); err != nil {
			return err
		}
		if customerID == "" {
			return nil
		}
		return insertMarketSeat(ctx, c, ref, customerID, req.InstanceID, req.BuyerRef, now)
	})
	if err != nil {
		return "", err
	}
	if reuse != "" {
		return reuse, nil
	}
	if method == payouts.ChannelCrypto {
		return s.startCryptoInvoice(ctx, ref, q, price, cfg, q.CryptoCoins, lang)
	}
	meta := [][2]string{{MetaKind, KindSeat}, {MetaOrderRef, ref}, {MetaInstance, req.InstanceID},
		{MetaOffer, strconv.FormatInt(req.OfferID, 10)}, {MetaOwner, q.OwnerUID}, {MetaBuyer, req.BuyerRef}}
	period := "每" + instanceoffers.PeriodName(q.Offer.Period, false) + "续费"
	if lang == "en" {
		period = "renews every " + instanceoffers.PeriodName(q.Offer.Period, true)
	}
	// -15x: Stripe shows the buyer 「河内 #3 · <plan>」, never the node host.
	product := s.BuyerLabel(ctx, req.InstanceID, q.Offer, lang) + " · " + period
	sess, err := s.client().CreateCheckoutSession(ctx, key, SessionParams{
		OrderRef: ref, Mode: Mode, Interval: q.Offer.Period, Currency: strings.ToLower(q.Offer.Currency), UnitAmount: q.Price.TotalMinor,
		ProductName: truncateRunes(product, 250),
		Lines:       CheckoutLines(q.Price, truncateRunes(product, 200), lang),
		SuccessURL:  s.returnURL(q, customerID, "success"), CancelURL: s.returnURL(q, customerID, "cancel") + cancelRef(customerID, ref),
		ExpiresAt: now + SessionTTL, Metadata: meta, Locale: map[bool]string{true: "en", false: "zh"}[lang == "en"],
		SubmitMessage: map[bool]string{true: NoRefundEn, false: NoRefundZh}[lang == "en"],
	})
	status, url, sid := StatusOpen, sess.URL, sess.ID
	if err != nil {
		s.logf("seatcheckout: stripe session for %s failed: %v", ref, err)
		status, url, sid = StatusUncertain, "", ""
	}
	if uerr := s.Run(true, func(c *sql.Conn) error {
		_, err := c.ExecContext(ctx, `UPDATE seat_orders SET status=?,session_id=?,checkout_url=?,updated=? WHERE order_ref=? AND status=?`,
			status, sid, url, s.Now(), ref, StatusCreating)
		return err
	}); uerr != nil {
		return "", uerr
	}
	if err != nil {
		return "", ErrStripe
	}
	return url, nil
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// Order is one stored seat order (= the seat; its order_ref is the
// seat_ref of the subscription, invoices and deliveries).
type Order struct {
	Ref, InstanceID, OwnerUID, BuyerRef, Status, SessionID, PaymentIntent, Currency, PaidCurrency, RefundStatus, AckState string
	PlanName, Period                                                                                                      string
	OfferID, PlanID, Seats, PriceMinor, PaidMinor, PaidAt, AckedAt, DeliveryCount                                         int64
	// Buyer-pays lines (PricingModel payouts.ModelBuyerPays); PriceMinor
	// is the seat price. Old-model orders have PricingModel "".
	PricingModel                                 string
	ServiceFeeMinor, ProcessingMinor, TotalMinor int64
	// ServiceFeeBPS is the rate the seat was bought at (renewals keep it).
	ServiceFeeBPS int64
	// PayMethod (-15y): "" Stripe, "crypto" PayRam (ProcessingMinor is
	// then the crypto channel fee at CryptoFeeBPS).
	PayMethod    string
	CryptoFeeBPS int64
	// PastOffers (centre 93): offers the seat changed away from; its
	// Stripe metadata keeps the one it was bought with.
	PastOffers []int64
}

// BuyerLabel is the provider-facing name of a seat (Stripe product and
// line item, PayRam invoice): -18 「VN 河内 #3 · <plan>」 / "VN Hanoi #3 ·
// <plan>" in the checkout language (nodeplace.Label), 「未设位置 #3 · <plan>」
// without a place and just the plan for a node without a number. -15x:
// never the node host.
func (s *Service) BuyerLabel(ctx context.Context, instance string, o instanceoffers.Offer, lang string) string {
	var ref nodepath.Ref
	_ = s.Run(true, func(c *sql.Conn) error {
		if r, err := nodepath.ByInstance(ctx, c, instance, s.Now()); err == nil {
			ref = r
		}
		return nil
	})
	return buyerLabel(ref, PlanName(o, lang), lang)
}

func buyerLabel(ref nodepath.Ref, plan, lang string) string {
	if ref.No <= 0 {
		return plan
	}
	node := nodeplace.Label(lang, RefPlace(ref), ref.No)
	if plan == "" {
		return node
	}
	return node + " · " + plan
}

// CheckoutLines are the three Stripe line items of a buyer price. The
// service fee line names the price's own rate (the one setting).
func CheckoutLines(p payouts.BuyerPrice, product, lang string) []LineItem {
	pct := payouts.FormatBPS(p.ServiceFeeBPS)
	if lang == "en" {
		return []LineItem{{"Seat price · " + product, p.SeatMinor}, {"Platform service fee (" + pct + ", non-refundable)", p.ServiceFeeMinor},
			{"Payment processing fee (non-refundable)", p.ProcessingMinor}}
	}
	return []LineItem{{"席位价格 · " + product, p.SeatMinor}, {"平台服务费（" + pct + "，不退）", p.ServiceFeeMinor}, {"支付手续费（不退）", p.ProcessingMinor}}
}

// Load reads one order (nil when unknown).
func (s *Service) Load(ref string) (*Order, error) {
	var o *Order
	err := s.Run(false, func(c *sql.Conn) error {
		var err error
		o, err = loadOrder(context.Background(), c, `order_ref=?`, ref)
		return err
	})
	return o, err
}

func loadOrder(ctx context.Context, c *sql.Conn, where string, arg any) (*Order, error) {
	var o Order
	err := c.QueryRowContext(ctx, `SELECT order_ref,instance_id,owner_uid,buyer_ref,status,session_id,payment_intent,currency,paid_currency,
refund_status,ack_state,plan_name,period,offer_id,plan_id,seats,price_minor,paid_minor,paid_at,acked_at,delivery_count,
pricing_model,service_fee_minor,processing_fee_minor,total_minor,service_fee_bps,pay_method,crypto_fee_bps FROM seat_orders WHERE `+where, arg).Scan(
		&o.Ref, &o.InstanceID, &o.OwnerUID, &o.BuyerRef, &o.Status, &o.SessionID, &o.PaymentIntent, &o.Currency, &o.PaidCurrency,
		&o.RefundStatus, &o.AckState, &o.PlanName, &o.Period, &o.OfferID, &o.PlanID, &o.Seats, &o.PriceMinor, &o.PaidMinor, &o.PaidAt, &o.AckedAt, &o.DeliveryCount,
		&o.PricingModel, &o.ServiceFeeMinor, &o.ProcessingMinor, &o.TotalMinor, &o.ServiceFeeBPS, &o.PayMethod, &o.CryptoFeeBPS)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}

// cancelRef adds the order to a main-site cancel return, so coming back
// from Stripe without paying releases the held seat (ReleaseCancelled).
func cancelRef(customerID, ref string) string {
	if customerID == "" {
		return ""
	}
	return "&order=" + ref
}

// SessionExpirer is the optional Stripe surface that ends an open
// Checkout Session (HTTPClient has it).
type SessionExpirer interface {
	ExpireCheckoutSession(ctx context.Context, key, id string) error
}

// ReleaseCancelled ends customer's own open checkout ref after the buyer
// came back from Stripe without paying: the session is expired at Stripe
// (no late payment) and the order no longer holds its seat. Anything else
// (not the buyer's, already paid or expired, Stripe refusing) changes
// nothing; the hold then ends with the session (SessionTTL).
func (s *Service) ReleaseCancelled(ctx context.Context, customerID, ref string) (bool, error) {
	key, ok := LoadKey(s.Root)
	ex, can := s.client().(SessionExpirer)
	if !ok || !can || customerID == "" || !ValidOrderRef(ref) {
		return false, nil
	}
	var sid string
	err := s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(ctx, `SELECT o.session_id FROM seat_orders o JOIN seat_market m ON m.seat_ref=o.order_ref
WHERE o.order_ref=? AND m.customer_id=? AND o.status=? AND o.session_id<>'' AND o.pay_method=''`, ref, customerID, StatusOpen).Scan(&sid)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := ex.ExpireCheckoutSession(ctx, key, sid); err != nil {
		s.logf("seatcheckout: expire session of %s: %v", ref, err)
		return false, nil
	}
	err = s.Run(true, func(c *sql.Conn) error {
		_, err := c.ExecContext(ctx, `UPDATE seat_orders SET status=?,updated=? WHERE order_ref=? AND status=?`, StatusExpired, s.Now(), ref, StatusOpen)
		return err
	})
	return err == nil, err
}
