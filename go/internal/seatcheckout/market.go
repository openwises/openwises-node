package seatcheckout

// market.go — central marketplace phase 1 (owner 2026-11-11): a buyer
// with a centre customer account buys a seat straight from a node card
// on /network/, and finds the endpoint and key under 「我的席位 / My
// subscriptions」 (/account/subscriptions). The money flow is the #39
// one unchanged (Start, the webhook, payouts, revoke, health stop); only
// the buyer differs.
//
// Buyer identity. The node never learns the customer's id or e-mail:
// each (customer, instance) pair gets a random pseudonymous buyer ref
// "cb_<24 hex>" (market_buyers), used exactly where the #39 flow used
// the instance user id (seat_orders.buyer_ref, Stripe metadata,
// deliveries, cancel requests). The node provisions one local user per
// seat bound to that ref; it sends its own notices nowhere (no e-mail);
// renewal and receipt mail is Stripe's to the address entered there.
//
// Key design (option b of the brief). The API key is created and kept
// on the node, encrypted as every node key is; it never travels to the
// centre and the centre stores no key, hash or hint. Each market seat
// has a random link-signing secret (seat_market.reveal_secret) that
// rides to the node inside its deliveries ("market":{"secret":...},
// sent only to agents that announced market support in the same poll).
// "查看密钥 / Show key" and "重新生成 / Regenerate" on the centre page
// 303 the signed-in buyer to
//
//	https://<node>/market/key?seat=<sco>&act=reveal|rotate&exp=<unix>&n=<nonce>&sig=<hex>
//
// sig = HMAC-SHA256(secret, "v1\n"+seat+"\n"+act+"\n"+exp+"\n"+n). The
// link lives RevealTTL seconds and the node accepts each nonce once; the
// node shows the key (or rotates it and shows the new one) on its own
// origin. Consequence, documented for the owner: whoever holds the
// centre database could mint such a link — the centre is the identity
// anchor — but it never holds the key itself, and every reveal is in
// the node's audit log.
//
// Capability. A node is sold on the main site only while its agent
// announces support in the orders poll ("market":{"endpoint":"https://
// <gateway>"}, written by an updated instance web) within the online
// window; the endpoint is what the subscriptions page shows. Older
// agents and instance webs never see a market seat: their deliveries
// are held until a market-capable poll.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodepath"
	"openwises/platform/internal/payouts"
	"regexp"
	"strconv"
	"strings"

	"openwises/platform/internal/directory"
)

// SubscriptionsPath is the buyer's 「我的席位」 page on the centre.
const SubscriptionsPath = "/account/subscriptions"

// RevealPath is the node page that shows (or rotates) a market seat's
// key behind a centre-signed link.
const RevealPath = "/market/key"

// SSHKeyPath is the centre hand-off to the node page where the buyer
// registers the SSH public key of the seat's workspace (OpenWises
// Desktop, docs/desktop-api.md §3.3): it 303s to RevealPath with
// act=ActSSHKey (same signed link; the node shows only the SSH key form).
const SSHKeyPath = SubscriptionsPath + "/ssh-key"

// ActSSHKey is the signed-link action of SSHKeyPath.
const ActSSHKey = "sshkey"

// ActChannel signs a one-time link that opens the seat workspace SSH channel
// on the node (/market/channel, through its HTTPS origin).
const ActChannel = "channel"

// ChannelPath is the node path that link opens.
const ChannelPath = "/market/channel"

// RevealTTL is the lifetime of a signed key link (seconds).
const RevealTTL = 300

// MarketSchema is the additive DDL of the marketplace (applied with
// Schema).
var MarketSchema = []string{
	`CREATE TABLE IF NOT EXISTS market_buyers(customer_id TEXT NOT NULL,instance_id TEXT NOT NULL,buyer_ref TEXT NOT NULL UNIQUE,
    created INTEGER NOT NULL,PRIMARY KEY(customer_id,instance_id))`,
	`CREATE TABLE IF NOT EXISTS seat_market(seat_ref TEXT PRIMARY KEY,customer_id TEXT NOT NULL,instance_id TEXT NOT NULL,
    buyer_ref TEXT NOT NULL,reveal_secret TEXT NOT NULL,created INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS seat_market_customer ON seat_market(customer_id,created)`,
	`CREATE TABLE IF NOT EXISTS instance_market(instance_id TEXT PRIMARY KEY,endpoint TEXT NOT NULL,seen INTEGER NOT NULL)`,
}

func init() { Schema = append(Schema, MarketSchema...) }

// ErrMarketNode: the node cannot take main-site purchases yet.
var (
	// ErrHasPaidSeat (c91 #12, Kris 12-06 option A): one paid seat per
	// buyer per node; a second purchase is refused and the buyer changes
	// plan instead (「升级 / 换套餐」).
	ErrHasPaidSeat   = &Error{"has_paid_seat", "你在这个节点已有付费席位，可以升级 / 换套餐。", "You already have a paid seat on this node; you can upgrade or change its plan."}
	ErrMarketNode    = &Error{"market_unavailable", "该节点暂不支持在主站购买，请稍后再试。", "This node does not take purchases on the main site yet; try again later."}
	ErrSignIn        = &Error{"sign_in_required", "请先登录或注册 OpenWises 账号。", "Sign in or create an OpenWises account first."}
	ErrUnverified    = &Error{"email_unverified", "请先验证邮箱，再购买席位。", "Verify your e-mail address before buying a seat."}
	ErrNodeTesting   = &Error{"node_testing", "这个节点在测试中，暂不出售。", "This node is in testing and not for sale yet."}
	ErrNodeSuspended = &Error{"node_suspended", "这个节点已被平台暂停服务，暂时无法购买。", "This node is suspended by the platform. Purchases are unavailable for now."}
	ErrNoSeat        = &Error{"seat_not_found", "找不到这个订阅。", "Subscription not found."}
	ErrSeatInactive  = &Error{"seat_inactive", "这个订阅当前不可用（未付款、已退款或已到期）。", "This subscription is not active (unpaid, refunded or ended)."}
)

var (
	marketBuyerRe = regexp.MustCompile(`^cb_[0-9a-f]{24}$`)
)

// ValidMarketBuyer reports whether ref is a main-site buyer ref.
func ValidMarketBuyer(ref string) bool { return marketBuyerRe.MatchString(ref) }

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// ValidEndpoint reports whether u is an acceptable announced endpoint:
// https, a host, no credentials, query or fragment, <= 300 bytes.
func ValidEndpoint(u string) bool {
	if len(u) > 300 {
		return false
	}
	p, err := url.Parse(u)
	return err == nil && p.Scheme == "https" && p.Host != "" && p.User == nil && p.RawQuery == "" && p.Fragment == "" && !p.ForceQuery
}

// marketEndpoint is the instance's announced endpoint while its
// announcement is fresh ("" = not market-capable now).
func marketEndpoint(ctx context.Context, c *sql.Conn, instance string, now int64) (string, error) {
	var ep string
	var seen int64
	err := c.QueryRowContext(ctx, `SELECT endpoint,seen FROM instance_market WHERE instance_id=?`, instance).Scan(&ep, &seen)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if now-seen > directory.NodeOnlineWindow {
		return "", nil
	}
	return ep, nil
}

// marketBuyerRef returns (creating once) the pseudonymous buyer ref of
// customer on instance.
func marketBuyerRef(ctx context.Context, c *sql.Conn, customer, instance string, now int64) (string, error) {
	var ref string
	err := c.QueryRowContext(ctx, `SELECT buyer_ref FROM market_buyers WHERE customer_id=? AND instance_id=?`, customer, instance).Scan(&ref)
	if err == nil {
		return ref, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	ref = "cb_" + randHex(12)
	_, err = c.ExecContext(ctx, `INSERT INTO market_buyers(customer_id,instance_id,buyer_ref,created) VALUES(?,?,?,?)`, customer, instance, ref, now)
	return ref, err
}

func insertMarketSeat(ctx context.Context, c *sql.Conn, seat, customer, instance, buyer string, now int64) error {
	_, err := c.ExecContext(ctx, `INSERT INTO seat_market(seat_ref,customer_id,instance_id,buyer_ref,reveal_secret,created) VALUES(?,?,?,?,?,?)`,
		seat, customer, instance, buyer, randHex(32), now)
	return err
}

func (s *Service) returnURL(q *Quote, customerID, result string) string {
	if customerID == "" {
		return q.ReturnURL(result)
	}
	return strings.TrimRight(s.Origin, "/") + SubscriptionsPath + "?result=" + result
}

// QuoteMarket validates a main-site purchase (read-only): the #39
// checks plus market capability.
func (s *Service) QuoteMarket(instance, offer string) (*Quote, error) {
	q, _, err := s.QuoteMarketFor(instance, offer, "")
	return q, err
}

// QuoteMarketFor is QuoteMarket for signed-in customerID: their own open
// checkout does not count against them, and its Stripe URL is returned
// (continue paying; "" when none).
func (s *Service) QuoteMarketFor(instance, offer, customerID string) (*Quote, string, error) {
	req, err := ParseRequest(instance, offer, "market")
	if err != nil {
		return nil, "", err
	}
	var q *Quote
	var open string
	err = s.Run(false, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		buyer := nodeconfig.ViewerBuyer(ctx, c, customerID, req.InstanceID)
		var err error
		if q, err = quoteFor(ctx, c, req, now, buyer); err != nil {
			return err
		}
		open = nodeconfig.OpenCheckout(ctx, c, req.InstanceID, req.OfferID, buyer, now)
		ep, err := marketEndpoint(ctx, c, req.InstanceID, now)
		if err == nil && ep == "" {
			err = ErrMarketNode
		}
		return err
	})
	if err != nil {
		return nil, "", err
	}
	q.BuyerRef = ""
	if customerID != "" && s.HasPaidSeat(customerID, req.InstanceID) {
		return nil, "", ErrHasPaidSeat
	}
	return q, open, nil
}

// OnePaidSeatPerNode is the c91 #12 rule; only test fixtures that show
// several seats of one buyer on one node turn it off.
var OnePaidSeatPerNode = true

// HasPaidSeat reports a live paid (not hand-assigned) seat of customerID
// on instance (c91 #12: at most one per node).
func (s *Service) HasPaidSeat(customerID, instance string) bool {
	if !OnePaidSeatPerNode {
		return false
	}
	var n int
	_ = s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(context.Background(), `SELECT count(*) FROM seat_market m JOIN seat_subscriptions s ON s.seat_ref=m.seat_ref
JOIN seat_orders o ON o.order_ref=m.seat_ref WHERE m.customer_id=? AND m.instance_id=? AND o.mode<>? AND s.revoked_at=0
AND s.status IN ('active','past_due','trialing','incomplete') AND s.period_end>?`, customerID, instance, ModeManual, s.Now()).Scan(&n)
	})
	return n > 0
}

// StartMarket is Start for a signed-in, verified centre customer.
func (s *Service) StartMarket(ctx context.Context, customerID, instance, offer string, confirmedPrice int64, confirmedCurrency, lang string) (string, error) {
	if customerID == "" {
		return "", ErrSignIn
	}
	req, err := ParseRequest(instance, offer, "market")
	if err != nil {
		return "", err
	}
	if s.HasPaidSeat(customerID, req.InstanceID) {
		return "", ErrHasPaidSeat
	}
	return s.start(ctx, req, confirmedPrice, confirmedCurrency, lang, customerID)
}

// Subscription is one main-site seat as 「我的席位」 shows it.
type Subscription struct {
	SeatRef, InstanceID, Domain, Endpoint, PlanName, Period, Currency string
	// Status: pending (checkout not paid yet) | active | past_due |
	// incomplete | canceled | revoked | expired (checkout expired) |
	// failed.
	Status string
	// CancelAtPeriodEnd: auto-renew is off; Reason buyer | node_offline |
	// binding_inactive | offer_withdrawn | price_changed | ... ("" when
	// renewing).
	CancelAtPeriodEnd bool
	Reason            string
	PendingCancel     bool
	Seats, PriceMinor int64
	PeriodEnd         int64
	Created           int64
	Delivered         bool // the node acknowledged the first grant
	// Life is the expiry view (lifecycle.go); RevokedAt and GraceUntil
	// feed it.
	Life                  Lifecycle
	RevokedAt, GraceUntil int64
	// Manual: assigned by the platform admin or the node owner
	// (manual.go): no payment, no renewal, only an end date.
	Manual bool
	// ManualBy names who assigned a manual seat (c91), from the
	// seat_manual actor prefix: "owner" (owner:<uid>, the sharer) or
	// "admin" (admin:/operator:/anything else).
	ManualBy string
	// Refunded: money went back to the buyer (refund or lost dispute,
	// seat_orders.refund_status); an administrator's 「立即结束」 revokes
	// without a refund and leaves it false (2026-12-05).
	Refunded bool
	// Crypto (-15y): paid in crypto for one period (mode one_period); no
	// auto-renew, renewed by paying again (CryptoRenewPath).
	Crypto bool
	// Buyer-pays lines (PricingModel payouts.ModelBuyerPays; "" = bought
	// at the old price, seat price only). LastInvoice is the newest paid
	// invoice (receipt), "" when none.
	PricingModel                                 string
	ServiceFeeMinor, ProcessingMinor, TotalMinor int64
	LastInvoice                                  string
	// NodeNo / NodeSlug address the node publicly (-15x: /n/<no>-<slug>);
	// 0 / "" when it has no number yet.
	NodeNo   int64
	NodeSlug string
}

// OldPrice reports a paid seat bought at the old price (no fee lines).
func (x *Subscription) OldPrice() bool { return !x.Manual && x.PricingModel == "" }

// Renewing reports whether the seat renews automatically.
func (x *Subscription) Renewing() bool {
	return (x.Status == "active" || x.Status == "past_due" || x.Status == "unpaid" || x.Status == "incomplete") && !x.CancelAtPeriodEnd && !x.PendingCancel
}

// Usable reports whether the key links make sense (paid, not ended).
func (x *Subscription) Usable(now int64) bool {
	// A running grace period (failed renewal) keeps the seat usable.
	return (x.Status == "active" || x.Status == "past_due" || x.Status == "unpaid" || x.Status == "canceled") &&
		(x.PeriodEnd > now || x.Life.State == LifeGrace) && x.Delivered
}

// Subscriptions lists customer's main-site seats, newest first (open
// checkouts older than a day are left out).
func (s *Service) Subscriptions(customer string) ([]Subscription, error) {
	var out []Subscription
	err := s.Run(false, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		rows, err := c.QueryContext(ctx, `SELECT m.seat_ref,m.instance_id,o.plan_name,o.period,o.currency,o.seats,o.price_minor,o.status,o.created,
COALESCE(s.status,''),COALESCE(s.period_end,0),COALESCE(s.cancel_at_period_end,0),COALESCE(s.cancel_reason,''),COALESCE(s.pending_action,''),
(SELECT count(*) FROM seat_deliveries d WHERE d.seat_ref=m.seat_ref AND d.kind='grant' AND d.acked_at>0),
COALESCE(s.revoked_at,0),COALESCE(l.grace_until,0),o.mode,o.pricing_model,o.service_fee_minor,o.processing_fee_minor,o.total_minor,
COALESCE((SELECT i.invoice_id FROM seat_invoices i WHERE i.seat_ref=m.seat_ref ORDER BY i.paid_at DESC,i.invoice_id DESC LIMIT 1),''),o.refund_status,
COALESCE((SELECT g.actor FROM seat_manual g WHERE g.seat_ref=m.seat_ref),'')
FROM seat_market m JOIN seat_orders o ON o.order_ref=m.seat_ref LEFT JOIN seat_subscriptions s ON s.seat_ref=m.seat_ref
LEFT JOIN seat_lifecycle l ON l.seat_ref=m.seat_ref
WHERE m.customer_id=? ORDER BY m.created DESC,m.seat_ref LIMIT 200`, customer)
		if err != nil {
			return err
		}
		for rows.Next() {
			var x Subscription
			var orderStatus, subStatus, pending, mode, refundStatus, actor string
			var cancel, delivered int64
			if err := rows.Scan(&x.SeatRef, &x.InstanceID, &x.PlanName, &x.Period, &x.Currency, &x.Seats, &x.PriceMinor, &orderStatus, &x.Created,
				&subStatus, &x.PeriodEnd, &cancel, &x.Reason, &pending, &delivered, &x.RevokedAt, &x.GraceUntil, &mode,
				&x.PricingModel, &x.ServiceFeeMinor, &x.ProcessingMinor, &x.TotalMinor, &x.LastInvoice, &refundStatus, &actor); err != nil {
				rows.Close()
				return err
			}
			x.CancelAtPeriodEnd, x.PendingCancel, x.Delivered = cancel == 1, pending == "cancel_at_period_end", delivered > 0
			x.Manual = mode == ModeManual
			if x.Manual {
				x.ManualBy = ManualGrantor(actor)
			}
			x.Crypto = mode == ModeOnePeriod
			x.Refunded = refundStatus == payouts.RefundRefunded || refundStatus == payouts.RefundLost
			switch {
			case subStatus != "":
				x.Status = subStatus
			case orderStatus == StatusExpired || orderStatus == StatusFailed:
				x.Status = orderStatus
			case orderStatus == StatusUnderpaid:
				// Underpaid crypto: nothing opened; the status page and the
				// administrator handle it.
				x.Status = StatusFailed
			default:
				x.Status = "pending"
				if now-x.Created > 86400 {
					continue
				}
			}
			x.Life = ComputeLifecycle(subStatus, x.PeriodEnd, cancel, x.RevokedAt, x.GraceUntil, now)
			if subStatus == "" {
				x.Life = Lifecycle{State: LifePending}
				if x.Status != "pending" {
					x.Life.State = LifeExpired // checkout expired / failed: never paid
				}
			}
			out = append(out, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range out {
			d, err := instanceDomain(ctx, c, out[i].InstanceID)
			if err != nil {
				return err
			}
			out[i].Domain = d
			// -15x: the node's public number and slug (buyer links).
			if ref, err := nodepath.ByInstance(ctx, nodepath.ReadOnly(c), out[i].InstanceID, now); err == nil {
				out[i].NodeNo, out[i].NodeSlug = ref.No, ref.Slug
			}
			var ep string
			err = c.QueryRowContext(ctx, `SELECT endpoint FROM instance_market WHERE instance_id=?`, out[i].InstanceID).Scan(&ep)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			out[i].Endpoint = ep
		}
		return nil
	})
	if err == nil {
		for i := range out {
			if out[i].NodeNo == 0 && out[i].InstanceID != "" {
				// A node registered since the last numbering pass.
				mn := s.MailNodeOf(context.Background(), out[i].InstanceID)
				out[i].NodeNo, out[i].NodeSlug = mn.No, mn.Slug
			}
		}
	}
	return out, err
}

// instanceDomain is the node's public hostname ("" when unknown), as
// quote resolves it.
func instanceDomain(ctx context.Context, c *sql.Conn, instance string) (string, error) {
	// The node's current hostname first (owner 2026-11-14): after a hostname
	// move (n<cc><hex> -> ows<hex>) a directory link can still point at the
	// pre-move site row, and subscriptions showed the old name.
	var current string
	if err := c.QueryRowContext(ctx, `SELECT hostname FROM instance_connector_delivery WHERE instance_id=?`, instance).Scan(&current); err == nil {
		if d := strings.ToLower(strings.TrimSpace(current)); hostnameRe.MatchString(d) && len(d) <= 253 {
			return d, nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
		return "", err
	}
	site := ""
	err := c.QueryRowContext(ctx, `SELECT site_id FROM instance_directory_links WHERE instance_id=?`, instance).Scan(&site)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
		return "", err
	}
	for _, sid := range []string{site, directory.SiteIDFor(instance)} {
		if sid == "" {
			continue
		}
		var domain string
		err := c.QueryRowContext(ctx, `SELECT domain FROM partner_sites WHERE id=?`, sid).Scan(&domain)
		if err == nil {
			if d := strings.ToLower(strings.TrimSpace(domain)); hostnameRe.MatchString(d) && len(d) <= 253 {
				return d, nil
			}
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) && !missingTable(err) {
			return "", err
		}
	}
	return "", nil
}

// RevealSig is the link signature (shared with the node's check).
func RevealSig(secret, seat, act string, exp int64, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("v1\n" + seat + "\n" + act + "\n" + strconv.FormatInt(exp, 10) + "\n" + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

// KeyLink returns the signed node link that shows (act "reveal"),
// registers the workspace SSH key (act ActSSHKey) or
// rotates (act "rotate") the key of customer's seat.
func (s *Service) KeyLink(customer, seat, act string) (string, error) {
	if (act != "reveal" && act != "rotate" && act != ActSSHKey && act != ActChannel) || !orderRefRe.MatchString(seat) {
		return "", ErrNoSeat
	}
	subs, err := s.Subscriptions(customer)
	if err != nil {
		return "", err
	}
	var x *Subscription
	for i := range subs {
		if subs[i].SeatRef == seat {
			x = &subs[i]
		}
	}
	if x == nil {
		return "", ErrNoSeat
	}
	if !x.Usable(s.Now()) || x.Domain == "" {
		return "", ErrSeatInactive
	}
	var secret string
	if err := s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(context.Background(), `SELECT reveal_secret FROM seat_market WHERE seat_ref=? AND customer_id=?`, seat, customer).Scan(&secret)
	}); err != nil {
		return "", err
	}
	exp, nonce := s.Now()+RevealTTL, randHex(16)
	q := url.Values{"seat": {seat}, "act": {act}, "exp": {strconv.FormatInt(exp, 10)}, "n": {nonce}, "sig": {RevealSig(secret, seat, act, exp, nonce)}}
	return "https://" + x.Domain + RevealPath + "?" + q.Encode(), nil
}

// CancelRenewal stops the auto-renewal of customer's seat (the #39
// buyer cancel: pending_action cancel_at_period_end, made by
// ProcessActions). It reports whether a Stripe call was queued.
func (s *Service) CancelRenewal(customer, seat string) (bool, error) {
	queued := false
	err := s.Run(true, func(c *sql.Conn) error {
		ctx := context.Background()
		var buyer, instance string
		err := c.QueryRowContext(ctx, `SELECT buyer_ref,instance_id FROM seat_market WHERE seat_ref=? AND customer_id=?`, seat, customer).Scan(&buyer, &instance)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoSeat
		}
		if err != nil {
			return err
		}
		queued, err = requestCancel(ctx, sqlConnExec{c}, seat, instance, buyer, s.Now())
		return err
	})
	return queued, err
}

// sqlConnExec adapts *sql.Conn to the ChannelConn subset requestCancel
// needs.
type sqlConnExec struct{ c *sql.Conn }

func (x sqlConnExec) status(ctx context.Context, seat, instance, buyer string) (bool, string, int64, string, error) {
	var st, pending string
	var cape int64
	err := x.c.QueryRowContext(ctx, `SELECT status,cancel_at_period_end,pending_action FROM seat_subscriptions WHERE seat_ref=? AND instance_id=? AND buyer_ref=?`,
		seat, instance, buyer).Scan(&st, &cape, &pending)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", 0, "", nil
	}
	return err == nil, st, cape, pending, err
}

func (x sqlConnExec) mark(ctx context.Context, seat string, now int64) error {
	_, err := x.c.ExecContext(ctx, `UPDATE seat_subscriptions SET pending_action='cancel_at_period_end',cancel_reason='buyer',action_attempts=0,updated=? WHERE seat_ref=?`, now, seat)
	return err
}

type cancelStore interface {
	status(ctx context.Context, seat, instance, buyer string) (found bool, st string, cape int64, pending string, err error)
	mark(ctx context.Context, seat string, now int64) error
}

// requestCancel is the one buyer-cancel rule (instance channel and
// main site): a renewing seat gets pending cancel_at_period_end. It
// returns whether a Stripe call was queued; ErrNoSeat when the seat is
// not this buyer's.
func requestCancel(ctx context.Context, st cancelStore, seat, instance, buyer string, now int64) (bool, error) {
	found, status, cape, pending, err := st.status(ctx, seat, instance, buyer)
	if err != nil {
		return false, err
	}
	if !found {
		return false, ErrNoSeat
	}
	if status == "canceled" || status == "revoked" || cape == 1 || pending != "" {
		return false, nil
	}
	return true, st.mark(ctx, seat, now)
}

// channelCancel adapts the identity transaction to cancelStore.
type channelCancel struct{ c ChannelConn }

func (x channelCancel) status(_ context.Context, seat, instance, buyer string) (bool, string, int64, string, error) {
	rows, err := x.c.Query(`SELECT status,cancel_at_period_end,pending_action FROM seat_subscriptions WHERE seat_ref=? AND instance_id=? AND buyer_ref=?`,
		seat, instance, buyer)
	if err != nil || len(rows) != 1 {
		return false, "", 0, "", err
	}
	r := rows[0]
	return true, r.Str("status"), r.Int("cancel_at_period_end"), r.Str("pending_action"), nil
}

func (x channelCancel) mark(_ context.Context, seat string, now int64) error {
	_, err := x.c.Exec(`UPDATE seat_subscriptions SET pending_action='cancel_at_period_end',cancel_reason='buyer',action_attempts=0,updated=? WHERE seat_ref=?`, now, seat)
	return err
}

// MarketInfo is the optional market announcement of an orders poll.
// Manual: the instance web applies manually assigned seats (manual.go;
// optional "manual":true).
type MarketInfo struct {
	Endpoint string
	Manual   bool
}

func parseMarket(v any) (*MarketInfo, bool) {
	obj, ok := v.(map[string]any)
	if !ok || len(obj) < 1 || len(obj) > 2 {
		return nil, false
	}
	ep, ok := obj["endpoint"].(string)
	if !ok || !ValidEndpoint(ep) {
		return nil, false
	}
	info := &MarketInfo{Endpoint: ep}
	if len(obj) == 2 {
		m, ok := obj["manual"].(bool)
		if !ok || !m {
			return nil, false
		}
		info.Manual = true
	}
	return info, true
}

func recordMarket(c ChannelConn, instance string, m *MarketInfo, now int64) error {
	_, err := c.Exec(`INSERT INTO instance_market(instance_id,endpoint,seen) VALUES(?,?,?)
ON CONFLICT(instance_id) DO UPDATE SET endpoint=excluded.endpoint,seen=excluded.seen`, instance, m.Endpoint, now)
	return err
}

// Content rule (Kris 2026-11-22): shown in checkout before payment, in the
// help centre's 使用规则 and the privacy policy.
const (
	ContentRuleZh = "严禁利用 OpenWises（含论坛、席位与云端工作区）发布或处理任何政治、色情（尤其涉及儿童）、暴力恐怖等违法内容。一经发现，账号永久封禁，已付费用不予退款。"
	ContentRuleEn = "Using OpenWises (including the forum, seats and cloud workspaces) to post or process any political, pornographic (especially involving children), violent, terrorist or otherwise illegal content is strictly forbidden. Violations mean a permanent ban of your account, with no refund of fees paid."
)

// ManualGrantor maps a seat_manual actor to who assigned the seat:
// "owner" for owner:<uid> (the sharer), else "admin" (admin:, operator:).
func ManualGrantor(actor string) string {
	if strings.HasPrefix(actor, "owner:") {
		return "owner"
	}
	return "admin"
}

// GrantLabel is 「分享者分配」 or 「管理员分配」 for a manual seat.
func (x *Subscription) GrantLabel(en bool) string {
	switch {
	case x.ManualBy == "owner" && en:
		return "Assigned by the sharer"
	case x.ManualBy == "owner":
		return "分享者分配"
	case en:
		return "Assigned by admin"
	}
	return "管理员分配"
}
