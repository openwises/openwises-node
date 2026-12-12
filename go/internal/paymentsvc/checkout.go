package paymentsvc

import (
	"database/sql"
	"regexp"
	"strings"
	"unicode/utf8"

	"openwises/platform/internal/paymentprotocol"
)

func terminal(state string) bool {
	return state == "refunded" || state == "disputed_lost" || state == "canceled_admin" || state == "canceled"
}
func validateOffer(m map[string]any) error {
	if len(m) != 11 {
		return paymentError("Offer unavailable")
	}
	for _, k := range []string{"id", "product_ref", "name", "currency", "kind", "interval"} {
		if _, ok := m[k].(string); !ok {
			return paymentError("Offer unavailable")
		}
	}
	for _, k := range []string{"amount", "days", "max_instances", "enabled", "interval_count"} {
		if _, ok := m[k].(int64); !ok {
			return paymentError("Offer unavailable")
		}
	}
	o := offerFrom(m)
	if IsReservedProduct(o.ProductRef) {
		return paymentError("Platform tier rights use the existing tier subscription")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`).MatchString(o.ID) || !regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`).MatchString(o.ProductRef) || !utf8.ValidString(o.Name) || len([]rune(o.Name)) < 1 || len([]rune(o.Name)) > 150 || strings.ContainsAny(o.Name, "\r\n\x00") || o.Amount < 1 || o.Amount > 10000000 || o.Days < 1 || o.Days > 3650 || o.MaxInstances < 1 || o.MaxInstances > 100 || !o.Enabled {
		return paymentError("Offer unavailable")
	}
	if o.Currency != "usd" && o.Currency != "eur" && o.Currency != "gbp" {
		return paymentError("Offer unavailable")
	}
	if o.Kind == "once" {
		if o.Interval != "" || o.IntervalCount != 1 {
			return paymentError("Offer unavailable")
		}
	} else if o.Kind == "subscription" {
		if o.Interval == "year" {
			if o.IntervalCount != 1 {
				return paymentError("Offer unavailable")
			}
		} else if o.Interval != "month" || (o.IntervalCount != 1 && o.IntervalCount != 3 && o.IntervalCount != 6) {
			return paymentError("Offer unavailable")
		}
	} else {
		return paymentError("Offer unavailable")
	}
	return nil
}
func orderFrom(m map[string]any) Order {
	o := Order{ID: text(m, "id"), OwnerID: text(m, "owner_id"), OfferID: text(m, "offer_id"), ProductRef: text(m, "product_ref"), PlanName: text(m, "plan_name"), Currency: text(m, "currency"), Kind: text(m, "kind"), Interval: text(m, "interval"), Provider: text(m, "provider"), ProviderRef: text(m, "provider_ref"), CheckoutURL: text(m, "checkout_url"), State: text(m, "state"), ProviderAccount: text(m, "provider_account"), Environment: text(m, "environment"), OfferRevision: text(m, "offer_revision"), ContextHash: text(m, "context_hash")}
	o.Amount, _ = number(m, "amount")
	o.IntervalCount, _ = number(m, "interval_count")
	o.Days, _ = number(m, "days")
	o.MaxInstances, _ = number(m, "max_instances")
	o.Created, _ = number(m, "created")
	o.Updated, _ = number(m, "updated")
	n, _ := number(m, "delivered")
	o.Delivered = n == 1
	return o
}
func (s *PersistentService) order(tx *sql.Tx, id, p string, cfg ProviderConfig) (map[string]any, error) {
	if !idPattern.MatchString(id) {
		return nil, paymentError("Unknown order")
	}
	o, e := row(tx, `SELECT * FROM central_payment_orders WHERE id=? AND provider=?`, id, p)
	if e != nil {
		return nil, e
	}
	if o == nil {
		return nil, paymentError("Unknown order")
	}
	if text(o, "environment") != environment(cfg) || text(o, "provider_account") != cfg.MerchantProfile {
		return nil, paymentError("Order payment context differs from the current provider")
	}
	expected, e := paymentprotocol.OrderContextHash(p, text(o, "provider_account"), text(o, "environment"), text(o, "offer_revision"))
	if e != nil || expected != text(o, "context_hash") {
		return nil, paymentError("Order payment context differs from the current provider")
	}
	return o, nil
}
func (s *PersistentService) review(tx *sql.Tx, id, reason string) error {
	_, e := tx.Exec(`INSERT INTO central_payment_reviews(order_id,reason,state,updated) VALUES(?,?,'open',?) ON CONFLICT(order_id) DO UPDATE SET reason=excluded.reason,state='open',updated=excluded.updated`, id, reason, s.a.Now())
	if e != nil {
		return ErrStorage
	}
	return nil
}

func (s *PersistentService) Checkout(uid, offerID, provider string) (string, string, error) {
	return s.checkout(uid, offerID, provider, "", false)
}

// CheckoutConfirmed binds the buyer's displayed quote to the exact offer read
// under the writer lock. Public routes must use this entry, never Checkout.
func (s *PersistentService) CheckoutConfirmed(uid, offerID, provider, expectedRevision string) (string, string, error) {
	return s.checkout(uid, offerID, provider, expectedRevision, true)
}

func (s *PersistentService) checkout(uid, offerID, provider, expectedRevision string, confirmed bool) (string, string, error) {
	if !knownProvider(provider) {
		return "", "", paymentError("Unsupported payment provider")
	}
	if !s.opts.CollectionEnabled {
		return "", "", ErrUnavailable
	}
	var frozen map[string]any
	var cfg ProviderConfig
	var reused bool
	e := s.tx(true, func(tx *sql.Tx) error {
		if e := requireBuyer(tx, uid); e != nil {
			return e
		}
		var e error
		cfg, e = s.config(tx, provider)
		if e != nil {
			return e
		}
		if !s.testAllowed(cfg) {
			return paymentError("Test payments are restricted to isolated transport tests")
		}
		if !cfg.Enabled || cfg.APIKey == "" || cfg.WebhookSecret == "" {
			return ErrUnavailable
		}
		if !idPattern.MatchString(cfg.MerchantProfile) {
			return paymentError("Merchant connection profile required before checkout")
		}
		offer, e := row(tx, `SELECT * FROM central_payment_offers WHERE id=? AND enabled=1`, offerID)
		if e != nil {
			return e
		}
		if offer == nil {
			return paymentError("Offer unavailable")
		}
		if e = validateOffer(offer); e != nil {
			return e
		}
		if confirmed {
			current, e := hash(offer)
			if e != nil || expectedRevision == "" || current != expectedRevision {
				return paymentError("Offer terms changed; reload before paying")
			}
		}
		if text(offer, "kind") == "subscription" {
			if provider != "stripe" {
				return paymentError("Automatic subscriptions require Stripe")
			}
			active, e := row(tx, `SELECT id FROM central_payment_subscriptions WHERE owner_id=? AND state NOT IN ('canceled','incomplete_expired') LIMIT 1`, uid)
			if e != nil {
				return e
			}
			if active != nil {
				return paymentError("Manage the existing subscription first")
			}
		}
		// Uncertain requests do not expire out of the duplicate guard. An aged
		// unknown provider outcome still needs reconciliation, never a new POST.
		pending, e := rows(tx, `SELECT * FROM central_payment_orders WHERE owner_id=? AND offer_id=? AND provider=? AND state IN ('creating','checkout','uncertain','paid_review','manual_review','refund_pending') ORDER BY created DESC,id DESC LIMIT 2`, uid, offerID, provider)
		if e != nil {
			return e
		}
		if len(pending) > 1 {
			return paymentError("Earlier request is uncertain; review before retrying")
		}
		for _, old := range pending {
			if text(old, "offer_id") == offerID && text(old, "provider") == provider {
				for _, k := range []string{"amount", "currency", "days", "max_instances", "product_ref", "kind", "interval", "interval_count"} {
					if old[k] != offer[k] {
						return paymentError("Earlier order terms differ")
					}
				}
				if text(old, "checkout_url") != "" && text(old, "state") == "checkout" {
					frozen = old
					reused = true
					return nil
				}
				return paymentError("Earlier request is uncertain; review before retrying")
			}
		}
		if text(offer, "kind") == "subscription" {
			other, e := row(tx, `SELECT id FROM central_payment_orders WHERE owner_id=? AND kind='subscription' AND state IN ('creating','checkout','uncertain','paid_review','manual_review','refund_pending') LIMIT 1`, uid)
			if e != nil {
				return e
			}
			if other != nil {
				return paymentError("A subscription checkout is pending")
			}
		}
		var n int64
		if e = tx.QueryRow(`SELECT count(*) FROM central_payment_orders WHERE owner_id=? AND created>?`, uid, s.a.Now()-600).Scan(&n); e != nil {
			return ErrStorage
		}
		if n >= 5 {
			return paymentError("Too many checkout attempts")
		}
		id, e := newID("order_")
		if e != nil {
			return e
		}
		rev, e := hash(offer)
		if e != nil {
			return safeError(e)
		}
		ctx, e := paymentprotocol.OrderContextHash(provider, cfg.MerchantProfile, environment(cfg), rev)
		if e != nil {
			return safeError(e)
		}
		frozen = map[string]any{"id": id, "owner_id": uid, "offer_id": offerID, "product_ref": offer["product_ref"], "plan_name": offer["name"], "amount": offer["amount"], "currency": offer["currency"], "kind": offer["kind"], "interval": offer["interval"], "interval_count": offer["interval_count"], "days": offer["days"], "max_instances": offer["max_instances"], "provider": provider, "provider_account": cfg.MerchantProfile, "environment": environment(cfg), "offer_revision": rev, "context_hash": ctx, "state": "creating", "created": s.a.Now(), "updated": s.a.Now(), "provider_ref": "", "checkout_url": ""}
		if e = s.opts.Projector.ValidateCheckoutContext(frozen); e != nil {
			return paymentError("License context preflight is unavailable")
		}
		_, e = tx.Exec(`INSERT INTO central_payment_orders(id,owner_id,offer_id,product_ref,plan_name,amount,currency,kind,interval,days,max_instances,provider,state,created,updated,provider_account,environment,offer_revision,context_hash,interval_count) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, uid, offerID, frozen["product_ref"], frozen["plan_name"], frozen["amount"], frozen["currency"], frozen["kind"], frozen["interval"], frozen["days"], frozen["max_instances"], provider, "creating", s.a.Now(), s.a.Now(), cfg.MerchantProfile, environment(cfg), rev, ctx, frozen["interval_count"])
		if e != nil {
			return ErrStorage
		}
		return s.audit(tx, uid, "checkout.reserved", id)
	})
	if e != nil {
		return "", "", e
	}
	id := text(frozen, "id")
	if reused {
		return id, text(frozen, "checkout_url"), nil
	}
	ref, hosted, e := paymentprotocol.CreateCheckout(provider, frozen, s.opts.BaseURL, s.api(cfg), paymentprotocol.CheckoutOptions{ReturnPath: "/account/billing", WebhookPath: "/account/payments/webhook/nowpayments"})
	if e == nil {
		e = s.tx(true, func(tx *sql.Tx) error {
			o, err := s.order(tx, id, provider, cfg)
			if err != nil {
				return err
			}
			if text(o, "state") != "creating" {
				return paymentError("Checkout state changed; inspect the same order")
			}
			_, err = tx.Exec(`UPDATE central_payment_orders SET provider_ref=?,checkout_url=?,state='checkout',updated=? WHERE id=? AND state='creating'`, ref, hosted, s.a.Now(), id)
			if err != nil {
				return ErrStorage
			}
			return s.audit(tx, uid, "checkout.created", id)
		})
		if e == nil {
			return id, hosted, nil
		}
	}
	// An error after a provider call cannot prove the provider rejected it.
	// Preserve the original key and never downgrade a callback's verified state.
	_ = s.tx(true, func(tx *sql.Tx) error {
		if _, e := tx.Exec(`UPDATE central_payment_orders SET state='uncertain',updated=? WHERE id=? AND state='creating'`, s.a.Now(), id); e != nil {
			return ErrStorage
		}
		return s.review(tx, id, "checkout_uncertain")
	})
	return id, "", paymentError("Checkout unconfirmed; order retained for review")
}

func (s *PersistentService) Orders(uid string) ([]Order, error) {
	out := []Order{}
	e := s.tx(false, func(tx *sql.Tx) error {
		if e := requireBuyer(tx, uid); e != nil {
			return e
		}
		rr, e := rows(tx, `SELECT o.*,EXISTS(SELECT 1 FROM central_payment_facts f JOIN central_payment_deliveries d ON d.fact_id=f.id WHERE f.order_id=o.id) AS delivered FROM central_payment_orders o WHERE o.owner_id=? ORDER BY o.created DESC,o.id DESC LIMIT 100`, uid)
		if e != nil {
			return e
		}
		for _, r := range rr {
			out = append(out, orderFrom(r))
		}
		return nil
	})
	return out, e
}
func (s *PersistentService) Subscriptions(uid string) ([]Subscription, error) {
	out := []Subscription{}
	e := s.tx(false, func(tx *sql.Tx) error {
		if e := requireBuyer(tx, uid); e != nil {
			return e
		}
		rr, e := rows(tx, `SELECT id,state,cancel_at_period_end,updated FROM central_payment_subscriptions WHERE owner_id=? ORDER BY updated DESC,id LIMIT 100`, uid)
		if e != nil {
			return e
		}
		for _, r := range rr {
			updated, _ := number(r, "updated")
			cancel, _ := number(r, "cancel_at_period_end")
			out = append(out, Subscription{text(r, "id"), text(r, "state"), cancel == 1, updated})
		}
		return nil
	})
	return out, e
}

func (s *PersistentService) Cancel(uid, subID string) error {
	var cfg ProviderConfig
	var sub map[string]any
	e := s.tx(true, func(tx *sql.Tx) error {
		if e := requireBuyer(tx, uid); e != nil {
			return e
		}
		var e error
		sub, e = row(tx, `SELECT * FROM central_payment_subscriptions WHERE id=? AND owner_id=?`, subID, uid)
		if e != nil {
			return e
		}
		if sub == nil {
			return paymentError("Subscription unavailable")
		}
		cfg, e = s.config(tx, "stripe")
		if e != nil {
			return e
		}
		if _, e = s.order(tx, text(sub, "order_id"), "stripe", cfg); e != nil {
			return e
		}
		return s.audit(tx, uid, "subscription.cancel.intent", subID)
	})
	if e != nil {
		return e
	}
	ref, e := paymentprotocol.SafeRef(subID)
	if e != nil {
		return safeError(e)
	}
	result, e := s.api(cfg)("stripe", "POST", "subscriptions/"+ref, map[string]any{"cancel_at_period_end": "true"}, "software-cancel-"+subID)
	if e != nil || text(result, "id") != subID || !truth(result["cancel_at_period_end"]) {
		return paymentError("Cancellation unconfirmed")
	}
	return s.tx(true, func(tx *sql.Tx) error {
		if e := requireBuyer(tx, uid); e != nil {
			return e
		}
		_, e := tx.Exec(`UPDATE central_payment_subscriptions SET cancel_at_period_end=1,updated=? WHERE id=? AND owner_id=? AND order_id=?`, s.a.Now(), subID, uid, text(sub, "order_id"))
		if e != nil {
			return ErrStorage
		}
		return s.audit(tx, uid, "subscription.cancel.confirmed", subID)
	})
}
