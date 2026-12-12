package paymentsvc

import (
	"database/sql"
	"encoding/json"
	"math/big"
	"regexp"
	"strings"
	"unicode/utf8"
)

type privateConfig struct {
	Enabled          bool   `json:"enabled"`
	Test             bool   `json:"test"`
	APIKey           string `json:"api_key"`
	WebhookSecret    string `json:"webhook_secret"`
	ConnectedAccount string `json:"connected_account"`
	StripeMode       string `json:"stripe_mode"`
	MerchantProfile  string `json:"merchant_profile"`
}

func private(c ProviderConfig) privateConfig {
	return privateConfig{c.Enabled, c.Test, c.APIKey, c.WebhookSecret, c.ConnectedAccount, c.StripeMode, c.MerchantProfile}
}
func exposed(c privateConfig) ProviderConfig {
	return ProviderConfig{c.Enabled, c.Test, c.APIKey, c.WebhookSecret, c.ConnectedAccount, c.StripeMode, c.MerchantProfile}
}

func (s *PersistentService) configs(tx *sql.Tx) (map[string]privateConfig, error) {
	r, e := row(tx, `SELECT value FROM settings WHERE name='payments'`)
	if e != nil {
		return nil, e
	}
	out := map[string]privateConfig{}
	if r == nil {
		return out, nil
	}
	sealed, ok := r["value"].(string)
	if !ok || len(sealed) > 65536 {
		return nil, ErrStorage
	}
	plain, e := s.a.CipherDecrypt(sealed)
	if e != nil || len(plain) > 65536 {
		return nil, ErrStorage
	}
	var raw map[string]json.RawMessage
	if e = json.Unmarshal(plain, &raw); e != nil || raw == nil {
		return nil, ErrStorage
	}
	for p, b := range raw {
		if !knownProvider(p) {
			return nil, ErrStorage
		}
		c := private(DefaultConfig())
		if e = json.Unmarshal(b, &c); e != nil {
			return nil, ErrStorage
		}
		out[p] = c
	}
	return out, nil
}
func (s *PersistentService) config(tx *sql.Tx, p string) (ProviderConfig, error) {
	if !knownProvider(p) {
		return ProviderConfig{}, paymentError("Unsupported payment provider")
	}
	all, e := s.configs(tx)
	if e != nil {
		return ProviderConfig{}, e
	}
	c, ok := all[p]
	if !ok {
		return DefaultConfig(), nil
	}
	return exposed(c), nil
}
func (s *PersistentService) Config(provider string) (ProviderConfig, error) {
	if !knownProvider(provider) {
		return ProviderConfig{}, paymentError("Unsupported payment provider")
	}
	var c ProviderConfig
	e := s.tx(false, func(tx *sql.Tx) error { var e error; c, e = s.config(tx, provider); return e })
	return c, e
}
func (s *PersistentService) PublicConfig() (map[string]PublicStatus, error) {
	out := map[string]PublicStatus{}
	e := s.tx(false, func(tx *sql.Tx) error {
		for _, p := range Providers {
			c, e := s.config(tx, p)
			if e != nil {
				return e
			}
			out[p] = PublicStatus{c.Enabled, c.Test, c.APIKey != "", c.WebhookSecret != "", c.ConnectedAccount != "", c.StripeMode, c.MerchantProfile != ""}
		}
		return nil
	})
	return out, e
}

func (s *PersistentService) SaveProvider(actor, provider string, form map[string]string) error {
	if !knownProvider(provider) {
		return paymentError("Unsupported payment provider")
	}
	if e := s.admin(actor); e != nil {
		return e
	}
	return s.tx(true, func(tx *sql.Tx) error {
		all, e := s.configs(tx)
		if e != nil {
			return e
		}
		old, ok := all[provider]
		revision, e := s.configRevision(tx, provider)
		if e != nil {
			return e
		}
		expected := form["expected_revision"]
		if !ok && expected == "" {
			expected = "absent"
		}
		if revision != expected {
			return paymentError("Payment settings changed; reload before saving")
		}
		if !ok {
			old = private(DefaultConfig())
		}
		cfg := old
		env := form["environment"]
		if env == "" {
			env = "test"
		}
		if env != "test" && env != "live" {
			return paymentError("Invalid payment environment")
		}
		cfg.Test = env == "test"
		if cfg.Enabled, e = flag(form["enabled"]); e != nil {
			return e
		}
		for _, k := range []string{"api_key", "webhook_secret", "connected_account"} {
			v := strings.TrimSpace(form[k])
			if len(v) > 512 || !utf8.ValidString(v) || strings.ContainsAny(v, "\r\n\x00") {
				return paymentError("Invalid payment setting")
			}
			if v != "" {
				switch k {
				case "api_key":
					cfg.APIKey = v
				case "webhook_secret":
					cfg.WebhookSecret = v
				case "connected_account":
					cfg.ConnectedAccount = v
				}
			}
		}
		mode := form["stripe_mode"]
		if mode == "" {
			mode = old.StripeMode
		}
		if mode == "" {
			mode = "direct"
		}
		if mode != "direct" && mode != "connect" {
			return paymentError("Invalid Stripe merchant mode")
		}
		cfg.StripeMode = mode
		if provider == "stripe" && mode == "direct" {
			cfg.ConnectedAccount = ""
		}
		changed := old.MerchantProfile == "" || cfg.APIKey != old.APIKey || cfg.ConnectedAccount != old.ConnectedAccount || mode != old.StripeMode
		if changed && cfg.APIKey != "" {
			cfg.MerchantProfile, e = newID("mp_")
			if e != nil {
				return e
			}
		}
		if cfg.Enabled {
			if cfg.APIKey == "" || cfg.WebhookSecret == "" {
				return paymentError("Payment credentials are required")
			}
			if !cfg.Test && form["confirm_live"] != "1" {
				return paymentError("Confirm live collection before enabling")
			}
			if provider == "stripe" {
				prefix := "sk_live_"
				if cfg.Test {
					prefix = "sk_test_"
				}
				if !strings.HasPrefix(cfg.APIKey, prefix) || !strings.HasPrefix(cfg.WebhookSecret, "whsec_") {
					return paymentError("Stripe environment mismatch")
				}
				if mode == "connect" && !regexp.MustCompile(`^acct_[A-Za-z0-9]{1,100}$`).MatchString(cfg.ConnectedAccount) {
					return paymentError("The authorized Stripe connected account is required")
				}
			} else if cfg.Test {
				return paymentError("NOWPayments hosted invoices require live mode")
			}
		}
		if old.MerchantProfile != cfg.MerchantProfile || old.Test != cfg.Test {
			pending, e := row(tx, `SELECT id FROM central_payment_orders WHERE provider=? AND state IN ('creating','checkout','uncertain','paid_review','manual_review','refund_pending') LIMIT 1`, provider)
			if e != nil {
				return e
			}
			refund, e := row(tx, `SELECT a.id FROM central_payment_refund_attempts a LEFT JOIN central_payment_orders o ON o.id=a.order_id WHERE (o.provider=? OR o.id IS NULL) AND COALESCE(a.state,'') NOT IN ('succeeded','failed','canceled') LIMIT 1`, provider)
			if e != nil {
				return e
			}
			var active map[string]any
			if provider == "stripe" {
				active, e = row(tx, `SELECT id FROM central_payment_subscriptions WHERE state NOT IN ('canceled','incomplete_expired') LIMIT 1`)
				if e != nil {
					return e
				}
			}
			if pending != nil || active != nil || refund != nil {
				return paymentError("Resolve pending orders and subscriptions before changing the payment account or environment")
			}
		}
		all[provider] = cfg
		plain, e := json.Marshal(all)
		if e != nil {
			return ErrStorage
		}
		sealed, e := s.a.CipherEncrypt(plain)
		if e != nil {
			return ErrStorage
		}
		if _, e = tx.Exec(`INSERT INTO settings(name,value) VALUES('payments',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, sealed); e != nil {
			return ErrStorage
		}
		return s.audit(tx, actor, "provider.settings.saved", provider)
	})
}

func (s *PersistentService) SaveOffer(actor string, form map[string]string) (string, error) {
	if e := s.admin(actor); e != nil {
		return "", e
	}
	price, ok := new(big.Rat).SetString(form["price"])
	if !ok {
		return "", paymentError("Invalid offer amount or term")
	}
	price.Mul(price, big.NewRat(100, 1))
	if !price.IsInt() || !price.Num().IsInt64() {
		return "", paymentError("Invalid offer amount or term")
	}
	amount := price.Num().Int64()
	days, e := intInput(form["days"])
	if e != nil {
		return "", e
	}
	rawCount := form["max_instances"]
	if rawCount == "" {
		rawCount = "1"
	}
	count, e := intInput(rawCount)
	if e != nil {
		return "", e
	}
	if amount <= 0 || amount > 10000000 || days < 1 || days > 3650 || count < 1 || count > 100 {
		return "", paymentError("Invalid offer amount or term")
	}
	kind := form["kind"]
	if kind == "" {
		kind = "once"
	}
	interval := ""
	if kind == "subscription" {
		interval = form["interval"]
		if interval == "" {
			interval = "month"
		}
	}
	ic := form["interval_count"]
	if ic == "" {
		ic = "1"
	}
	if ic != "1" && ic != "3" && ic != "6" || (kind != "subscription" || interval == "year") && ic != "1" {
		return "", paymentError("Unsupported subscription interval")
	}
	intervalCount, _ := intInput(ic)
	currency := strings.ToLower(form["currency"])
	if currency == "" {
		currency = "usd"
	}
	if (kind != "once" && kind != "subscription") || (interval != "" && interval != "month" && interval != "year") || (currency != "usd" && currency != "eur" && currency != "gbp") {
		return "", paymentError("Invalid offer terms")
	}
	ref, name := form["product_ref"], strings.TrimSpace(form["name"])
	if IsReservedProduct(ref) {
		return "", paymentError("Platform tier rights use the existing tier subscription")
	}
	offerID := form["id"]
	generated := offerID == ""
	if generated {
		offerID, e = newID("offer_")
		if e != nil {
			return "", e
		}
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`).MatchString(ref) || !utf8.ValidString(name) || len([]rune(name)) < 1 || len([]rune(name)) > 150 || strings.ContainsAny(name, "\r\n\x00") {
		return "", paymentError("Invalid product")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`).MatchString(offerID) {
		return "", paymentError("Invalid offer")
	}
	enabled, e := flag(form["enabled"])
	if e != nil {
		return "", e
	}
	n := 0
	if enabled {
		n = 1
	}
	e = s.tx(true, func(tx *sql.Tx) error {
		old, e := row(tx, `SELECT * FROM central_payment_offers WHERE id=?`, offerID)
		if e != nil {
			return e
		}
		expected := form["expected_revision"]
		if generated && expected == "" {
			expected = "absent"
		}
		if old == nil {
			if expected != "absent" {
				return paymentError("Offer revision changed; reload before saving")
			}
		} else {
			rev, e := hash(old)
			if e != nil || rev != expected {
				return paymentError("Offer revision changed; reload before saving")
			}
		}
		if _, e := tx.Exec(`INSERT INTO central_payment_offers(id,product_ref,name,amount,currency,kind,interval,days,max_instances,enabled,interval_count) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET product_ref=excluded.product_ref,name=excluded.name,amount=excluded.amount,currency=excluded.currency,kind=excluded.kind,interval=excluded.interval,days=excluded.days,max_instances=excluded.max_instances,enabled=excluded.enabled,interval_count=excluded.interval_count`, offerID, ref, name, amount, currency, kind, interval, days, count, n, intervalCount); e != nil {
			return ErrStorage
		}
		return s.audit(tx, actor, "offer.saved", offerID)
	})
	return offerID, e
}

func offerFrom(m map[string]any) Offer {
	out := Offer{ID: text(m, "id"), ProductRef: text(m, "product_ref"), Name: text(m, "name"), Currency: text(m, "currency"), Kind: text(m, "kind"), Interval: text(m, "interval")}
	out.Amount, _ = number(m, "amount")
	out.IntervalCount, _ = number(m, "interval_count")
	out.Days, _ = number(m, "days")
	out.MaxInstances, _ = number(m, "max_instances")
	n, _ := number(m, "enabled")
	out.Enabled = n == 1
	return out
}
func (s *PersistentService) Offers() ([]Offer, error) { return s.offers(false) }
func (s *PersistentService) AllOffers(actor string) ([]Offer, error) {
	if e := s.admin(actor); e != nil {
		return nil, e
	}
	return s.offers(true)
}
func (s *PersistentService) offers(all bool) ([]Offer, error) {
	out := []Offer{}
	e := s.tx(false, func(tx *sql.Tx) error {
		q := `SELECT * FROM central_payment_offers WHERE enabled=1 ORDER BY id LIMIT 100`
		if all {
			q = `SELECT * FROM central_payment_offers ORDER BY id LIMIT 100`
		}
		rr, e := rows(tx, q)
		if e != nil {
			return e
		}
		for _, r := range rr {
			out = append(out, offerFrom(r))
		}
		return nil
	})
	return out, e
}

// configRevision is a non-secret change token over the existing encrypted
// settings record. It is not a password/API-key digest or an authorization key.
func (s *PersistentService) configRevision(tx *sql.Tx, provider string) (string, error) {
	all, e := s.configs(tx)
	if e != nil {
		return "", e
	}
	if _, ok := all[provider]; !ok {
		return "absent", nil
	}
	r, e := row(tx, `SELECT value FROM settings WHERE name='payments'`)
	if e != nil || r == nil {
		return "", ErrStorage
	}
	return hash(map[string]any{"record": text(r, "value"), "provider": provider})
}
