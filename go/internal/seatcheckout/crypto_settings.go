package seatcheckout

// crypto_settings.go — -15y: the PayRam (crypto payment) settings of the
// platform, edited on the admin page 「支付设置 → 虚拟货币（PayRam）」 through
// the configuration channel (PayRamManager below).
//
// One row in payram_settings. The API key and the webhook secret are
// sealed with the portal settings cipher (Service.Seal / Open =
// portal.Accounts.CipherEncrypt / CipherDecrypt) and never leave this
// package again: the admin page only learns whether each one is set,
// and 「清除」 removes it.
//
// Gate (Kris): crypto checkout exists only while
//
//	enabled = 1, server URL + key + webhook secret + at least one coin set,
//	and the last 「测试连接」 passed within TestValidSeconds (24 h).
//
// Enabling needs a passing test in the last 24 h; changing the server
// URL, key or secret clears the test and switches crypto off; a failing
// test switches it off too. While the gate is closed every checkout
// page is exactly the Stripe-only page. Every change is one auth_audit
// row ("payram.<what>"); secrets are never written to the audit.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/payouts"
	"openwises/platform/internal/payram"
)

// TestValidSeconds is how long a passing connection test keeps crypto
// checkout open (and how recent it must be to switch crypto on).
const TestValidSeconds int64 = 24 * 3600

// DefaultMinConfirmations is the confirmations a payment needs before
// the seat is provisioned when the setting was never saved (the PayRam
// server's own requirement applies when it is higher).
const DefaultMinConfirmations int64 = 2

// CryptoSchema is the additive DDL (applied with Schema).
var CryptoSchema = []string{
	`CREATE TABLE IF NOT EXISTS payram_settings(id INTEGER PRIMARY KEY CHECK(id=1),server_url TEXT NOT NULL DEFAULT '',
    api_key TEXT NOT NULL DEFAULT '',webhook_secret TEXT NOT NULL DEFAULT '',coins TEXT NOT NULL DEFAULT '[]',
    min_confirmations INTEGER NOT NULL DEFAULT 2,enabled INTEGER NOT NULL DEFAULT 0,last_ok INTEGER NOT NULL DEFAULT 0,
    last_test INTEGER NOT NULL DEFAULT 0,last_error TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL DEFAULT '',updated INTEGER NOT NULL DEFAULT 0)`,
	// One row per crypto payment request (one per crypto order).
	`CREATE TABLE IF NOT EXISTS seat_crypto_invoices(invoice_id TEXT PRIMARY KEY,seat_ref TEXT NOT NULL,status TEXT NOT NULL,
    pay_url TEXT NOT NULL DEFAULT '',address TEXT NOT NULL DEFAULT '',coin TEXT NOT NULL DEFAULT '',network TEXT NOT NULL DEFAULT '',
    amount_crypto TEXT NOT NULL DEFAULT '',paid_crypto TEXT NOT NULL DEFAULT '',confirmations INTEGER NOT NULL DEFAULT 0,
    required_confirmations INTEGER NOT NULL DEFAULT 0,expires_at INTEGER NOT NULL DEFAULT 0,provisioned_at INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',synced INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS seat_crypto_invoices_seat ON seat_crypto_invoices(seat_ref)`,
	`CREATE INDEX IF NOT EXISTS seat_crypto_invoices_open ON seat_crypto_invoices(status,created)`,
	// Verified webhook events (idempotency).
	`CREATE TABLE IF NOT EXISTS payram_events(event_id TEXT PRIMARY KEY,invoice_id TEXT NOT NULL,result TEXT NOT NULL DEFAULT '',
    created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
}

func init() { Schema = append(Schema, CryptoSchema...) }

// Refusals of the settings and the crypto checkout.
var (
	ErrPayRamTestNeeded  = &Error{"payram_test_needed", "需要先在 24 小时内通过一次「测试连接」才能启用。", "Pass 「测试连接」 (connection test) within the last 24 hours before switching crypto on."}
	ErrPayRamIncomplete  = &Error{"payram_incomplete", "请先填写服务器地址、API Key、Webhook 密钥并至少选择一种币种。", "Fill in the server URL, API key and webhook secret and pick at least one coin first."}
	ErrPayRamInvalid     = &Error{"payram_invalid", "PayRam 设置无效。", "Invalid PayRam settings."}
	ErrCryptoUnavailable = &Error{"crypto_unavailable", "Crypto 支付暂不可用，请改用银行卡（Stripe）。", "Crypto payment is not available right now; pay by card (Stripe) instead."}
	ErrPayRam            = &Error{"payram_failed", "Crypto 付款单暂时无法创建，未扣款，请稍后重试。", "The crypto payment could not be created; you were not charged. Try again later."}
)

// PayRamSettings is the admin view of the settings (no secret values).
type PayRamSettings struct {
	ServerURL         string
	HasKey, HasSecret bool
	Coins             []string
	MinConfirmations  int64
	Enabled           bool
	LastOK, LastTest  int64
	LastError         string
	Actor             string
	Updated           int64
	// FeeBPS is the crypto channel fee setting (payouts fee_rate.go).
	FeeBPS     int64
	FeeActor   string
	FeeUpdated int64
	// Problems are crypto payments an administrator should look at
	// (underpaid / not matching; nothing was provisioned).
	Problems []CryptoProblem
}

// Configured reports whether every value a payment needs is set.
func (p PayRamSettings) Configured() bool {
	return payram.ValidBaseURL(p.ServerURL) && p.HasKey && p.HasSecret && len(p.Coins) > 0
}

// TestFresh reports whether the last passing test is within TestValidSeconds.
func (p PayRamSettings) TestFresh(now int64) bool {
	return p.LastOK > 0 && p.LastOK >= now-TestValidSeconds && p.LastOK <= now+300
}

// Ready reports whether crypto checkout is open at now (the gate).
func (p PayRamSettings) Ready(now int64) bool { return p.Enabled && p.Configured() && p.TestFresh(now) }

type payramRow struct {
	PayRamSettings
	key, secret string // sealed tokens
}

func loadPayRam(ctx context.Context, c *sql.Conn) (payramRow, error) {
	var r payramRow
	var coins string
	var enabled int64
	err := c.QueryRowContext(ctx, `SELECT server_url,api_key,webhook_secret,coins,min_confirmations,enabled,last_ok,last_test,last_error,actor,updated
FROM payram_settings WHERE id=1`).Scan(&r.ServerURL, &r.key, &r.secret, &coins, &r.MinConfirmations, &enabled, &r.LastOK, &r.LastTest,
		&r.LastError, &r.Actor, &r.Updated)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
		r = payramRow{}
		r.MinConfirmations = DefaultMinConfirmations
		return r, nil
	}
	if err != nil {
		return r, err
	}
	r.HasKey, r.HasSecret, r.Enabled = r.key != "", r.secret != "", enabled == 1
	_ = json.Unmarshal([]byte(coins), &r.Coins)
	r.Coins = cleanCoins(r.Coins)
	if r.MinConfirmations < 1 {
		r.MinConfirmations = DefaultMinConfirmations
	}
	return r, nil
}

func cleanCoins(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range in {
		if payram.KnownCoin(c) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func ensurePayRamRow(ctx context.Context, c *sql.Conn) error {
	for _, stmt := range CryptoSchema[:1] {
		if _, err := c.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	_, err := c.ExecContext(ctx, `INSERT OR IGNORE INTO payram_settings(id) VALUES(1)`)
	return err
}

// cryptoGate reads the settings and whether crypto checkout is open
// (inside c).
func cryptoGate(ctx context.Context, c *sql.Conn, now int64) (payramRow, bool, error) {
	r, err := loadPayRam(ctx, c)
	if err != nil {
		return r, false, err
	}
	return r, r.Ready(now), nil
}

// PayRamSettings reads the admin view.
func (s *Service) PayRamSettings() (PayRamSettings, error) {
	var out PayRamSettings
	err := s.Run(false, func(c *sql.Conn) error {
		ctx := context.Background()
		r, err := loadPayRam(ctx, c)
		if err != nil {
			return err
		}
		out = r.PayRamSettings
		out.FeeBPS, err = payouts.CryptoFeeBPSConn(ctx, c)
		if err != nil {
			return err
		}
		err = c.QueryRowContext(ctx, `SELECT actor,updated FROM platform_fee_settings WHERE name='crypto_fee_bps'`).Scan(&out.FeeActor, &out.FeeUpdated)
		if errors.Is(err, sql.ErrNoRows) || (err != nil && missingTable(err)) {
			err = nil
		}
		return err
	})
	return out, err
}

// CryptoReady reports whether crypto checkout is open now (read-only;
// false on any error).
func (s *Service) CryptoReady() bool {
	ok := false
	_ = s.Run(false, func(c *sql.Conn) error {
		var err error
		_, ok, err = cryptoGate(context.Background(), c, s.Now())
		return err
	})
	return ok
}

// PayRamInput is one save of the settings form. APIKey / WebhookSecret
// "" keep the stored value.
type PayRamInput struct {
	ServerURL        string
	Coins            []string
	MinConfirmations int64
	APIKey           string
	WebhookSecret    string
}

var secretRe = regexp.MustCompile(`\A[\x21-\x7e]{8,512}\z`)

// ValidPayRamInput checks a save (no store access).
func ValidPayRamInput(in PayRamInput) bool {
	if in.ServerURL != "" && !payram.ValidBaseURL(in.ServerURL) {
		return false
	}
	for _, c := range in.Coins {
		if !payram.KnownCoin(c) {
			return false
		}
	}
	if in.MinConfirmations < 1 || in.MinConfirmations > 100 || len(in.Coins) > len(payram.Coins) {
		return false
	}
	if in.APIKey != "" && !secretRe.MatchString(in.APIKey) {
		return false
	}
	if in.WebhookSecret != "" && (!secretRe.MatchString(in.WebhookSecret) || len(in.WebhookSecret) < 16) {
		return false
	}
	return true
}

func (s *Service) seal(plain string) (string, error) {
	if s.Seal == nil {
		return "", errors.New("seatcheckout: no settings cipher")
	}
	return s.Seal([]byte(plain))
}

func (s *Service) open(token string) (string, bool) {
	if token == "" || s.Open == nil {
		return "", false
	}
	raw, err := s.Open(token)
	if err != nil || len(raw) == 0 {
		return "", false
	}
	return string(raw), true
}

func payramAudit(ctx context.Context, c *sql.Conn, actor, action string, now int64) error {
	_, err := c.ExecContext(ctx, `INSERT INTO auth_audit VALUES(?,?,?)`, actor, "payram."+action, now)
	return err
}

// SavePayRam stores the settings form. A new server URL, key or secret
// clears the connection test and switches crypto off.
func (s *Service) SavePayRam(in PayRamInput, actor string) (bool, error) {
	in.ServerURL = strings.TrimSpace(in.ServerURL)
	in.Coins = cleanCoins(in.Coins)
	if !ValidPayRamInput(in) || actor == "" {
		return false, ErrPayRamInvalid
	}
	var key, secret string
	var err error
	if in.APIKey != "" {
		if key, err = s.seal(in.APIKey); err != nil {
			return false, err
		}
	}
	if in.WebhookSecret != "" {
		if secret, err = s.seal(in.WebhookSecret); err != nil {
			return false, err
		}
	}
	changed := false
	err = s.Run(true, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		if err := ensurePayRamRow(ctx, c); err != nil {
			return err
		}
		old, err := loadPayRam(ctx, c)
		if err != nil {
			return err
		}
		reset := in.ServerURL != old.ServerURL || key != "" || secret != ""
		coins, _ := json.Marshal(in.Coins)
		if !reset && strings.Join(in.Coins, ",") == strings.Join(old.Coins, ",") && in.MinConfirmations == old.MinConfirmations {
			return nil
		}
		changed = true
		if key == "" {
			key = old.key
		}
		if secret == "" {
			secret = old.secret
		}
		enabled, lastOK := boolInt(old.Enabled), old.LastOK
		if reset {
			enabled, lastOK = 0, 0
		}
		if _, err := c.ExecContext(ctx, `UPDATE payram_settings SET server_url=?,api_key=?,webhook_secret=?,coins=?,min_confirmations=?,enabled=?,last_ok=?,
actor=?,updated=? WHERE id=1`, in.ServerURL, key, secret, string(coins), in.MinConfirmations, enabled, lastOK, actor, now); err != nil {
			return err
		}
		what := []string{"coins=" + strings.Join(in.Coins, "+"), "confirmations=" + strconv.FormatInt(in.MinConfirmations, 10)}
		if in.ServerURL != old.ServerURL {
			what = append(what, "server_url")
		}
		if in.APIKey != "" {
			what = append(what, "api_key=new")
		}
		if in.WebhookSecret != "" {
			what = append(what, "webhook_secret=new")
		}
		if reset && old.Enabled {
			what = append(what, "disabled")
		}
		return payramAudit(ctx, c, actor, "saved:"+strings.Join(what, ","), now)
	})
	return changed, err
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// ClearPayRamSecret removes the API key ("api_key") or the webhook
// secret ("webhook_secret"); crypto goes off and the test is cleared.
func (s *Service) ClearPayRamSecret(what, actor string) (bool, error) {
	col := map[string]string{"api_key": "api_key", "webhook_secret": "webhook_secret"}[what]
	if col == "" || actor == "" {
		return false, ErrPayRamInvalid
	}
	changed := false
	err := s.Run(true, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		if err := ensurePayRamRow(ctx, c); err != nil {
			return err
		}
		res, err := c.ExecContext(ctx, `UPDATE payram_settings SET `+col+`='',enabled=0,last_ok=0,actor=?,updated=? WHERE id=1 AND `+col+`<>''`, actor, now)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if changed = n == 1; !changed {
			return nil
		}
		return payramAudit(ctx, c, actor, "cleared:"+what, now)
	})
	return changed, err
}

// payramConfig is the unsealed client configuration (key in memory only).
func (s *Service) payramConfig(r payramRow) (payram.Config, bool) {
	key, ok := s.open(r.key)
	if !ok || !payram.ValidBaseURL(r.ServerURL) {
		return payram.Config{}, false
	}
	return payram.Config{BaseURL: r.ServerURL, APIKey: key}, true
}

func (s *Service) payram() payram.Client {
	if s.PayRam != nil {
		return s.PayRam
	}
	return payram.HTTPClient{}
}

// TestPayRam makes one cheap authenticated read on the server and
// records the outcome (last_test; last_ok on success). A failure
// switches crypto off. It returns whether the test passed and a short,
// key-free reason when it did not.
func (s *Service) TestPayRam(ctx context.Context, actor string) (bool, string, error) {
	if actor == "" {
		return false, "", ErrPayRamInvalid
	}
	var r payramRow
	if err := s.Run(false, func(c *sql.Conn) error {
		var err error
		r, err = loadPayRam(context.Background(), c)
		return err
	}); err != nil {
		return false, "", err
	}
	reason := ""
	cfg, ok := s.payramConfig(r)
	switch {
	case !payram.ValidBaseURL(r.ServerURL):
		reason = "no server URL"
	case !ok:
		reason = "no API key"
	default:
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := s.payram().Ping(cctx, cfg)
		cancel()
		if err != nil {
			reason = truncateRunes(strings.ReplaceAll(err.Error(), cfg.APIKey, "[key]"), 200)
		}
	}
	passed := reason == ""
	err := s.Run(true, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		if err := ensurePayRamRow(ctx, c); err != nil {
			return err
		}
		var err error
		if passed {
			_, err = c.ExecContext(ctx, `UPDATE payram_settings SET last_test=?,last_ok=?,last_error='' WHERE id=1`, now, now)
		} else {
			_, err = c.ExecContext(ctx, `UPDATE payram_settings SET last_test=?,last_error=?,enabled=0 WHERE id=1`, now, reason)
		}
		if err != nil {
			return err
		}
		result := "ok"
		if !passed {
			result = "failed"
		}
		return payramAudit(ctx, c, actor, "test:"+result, now)
	})
	return passed, reason, err
}

// SetPayRamEnabled switches crypto checkout on or off. On needs complete
// settings and a passing test within TestValidSeconds.
func (s *Service) SetPayRamEnabled(on bool, actor string) (bool, error) {
	if actor == "" {
		return false, ErrPayRamInvalid
	}
	changed := false
	err := s.Run(true, func(c *sql.Conn) error {
		ctx, now := context.Background(), s.Now()
		if err := ensurePayRamRow(ctx, c); err != nil {
			return err
		}
		r, err := loadPayRam(ctx, c)
		if err != nil {
			return err
		}
		if on && !r.Configured() {
			return ErrPayRamIncomplete
		}
		if on && !r.TestFresh(now) {
			return ErrPayRamTestNeeded
		}
		if r.Enabled == on {
			return nil
		}
		changed = true
		if _, err := c.ExecContext(ctx, `UPDATE payram_settings SET enabled=?,actor=?,updated=? WHERE id=1`, boolInt(on), actor, now); err != nil {
			return err
		}
		return payramAudit(ctx, c, actor, map[bool]string{true: "enabled", false: "disabled"}[on], now)
	})
	return changed, err
}

// ---------------------------------------------------------------- channel

// Configuration-channel operations (admin plane -> customer service):
//
//	payram.get    {}  -> SettingsToMap
//	payram.save   {"server_url","coins","min_confirmations"[,"api_key"][,"webhook_secret"]} -> {"changed"}
//	payram.clear  {"what": "api_key"|"webhook_secret"} -> {"changed"}
//	payram.test   {}  -> {"ok","error"}
//	payram.enable {"on": bool} -> {"enabled","changed"}
//	payram.set_fee {"bps"} -> {"bps","changed"}
//
// The api_key / webhook_secret values travel only towards the customer
// service (to be sealed there); no answer ever carries them.

// PayRamManager serves the channel operations.
type PayRamManager struct {
	S    *Service
	Fees *payouts.Service
}

var errPayRamRequest = &Error{"invalid_request", "请求无效。", "Invalid request."}

// Perform runs one operation (without the "payram." prefix).
func (m PayRamManager) Perform(ctx context.Context, op string, payload map[string]any, actor string) (map[string]any, error) {
	if m.S == nil || actor == "" {
		return nil, errPayRamRequest
	}
	who := "admin-plane:" + actor
	switch op {
	case "get":
		if len(payload) != 0 {
			return nil, errPayRamRequest
		}
		st, err := m.S.PayRamSettings()
		if err != nil {
			return nil, err
		}
		if st.Problems, err = m.S.CryptoProblems(20); err != nil {
			return nil, err
		}
		return PayRamSettingsToMap(st, m.S.Now()), nil
	case "save":
		for k := range payload {
			switch k {
			case "server_url", "coins", "min_confirmations", "api_key", "webhook_secret":
			default:
				return nil, errPayRamRequest
			}
		}
		in := PayRamInput{}
		var ok bool
		if in.ServerURL, ok = payload["server_url"].(string); !ok {
			return nil, errPayRamRequest
		}
		list, ok := payload["coins"].([]any)
		if !ok {
			return nil, errPayRamRequest
		}
		for _, v := range list {
			c, ok := v.(string)
			if !ok {
				return nil, errPayRamRequest
			}
			in.Coins = append(in.Coins, c)
		}
		if in.MinConfirmations, ok = asInt(payload["min_confirmations"]); !ok {
			return nil, errPayRamRequest
		}
		if v, has := payload["api_key"]; has {
			if in.APIKey, ok = v.(string); !ok {
				return nil, errPayRamRequest
			}
		}
		if v, has := payload["webhook_secret"]; has {
			if in.WebhookSecret, ok = v.(string); !ok {
				return nil, errPayRamRequest
			}
		}
		changed, err := m.S.SavePayRam(in, who)
		if err != nil {
			return nil, err
		}
		return map[string]any{"changed": changed}, nil
	case "clear":
		what, ok := payload["what"].(string)
		if len(payload) != 1 || !ok {
			return nil, errPayRamRequest
		}
		changed, err := m.S.ClearPayRamSecret(what, who)
		if err != nil {
			return nil, err
		}
		return map[string]any{"changed": changed}, nil
	case "test":
		if len(payload) != 0 {
			return nil, errPayRamRequest
		}
		passed, reason, err := m.S.TestPayRam(ctx, who)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": passed, "error": reason}, nil
	case "enable":
		on, ok := payload["on"].(bool)
		if len(payload) != 1 || !ok {
			return nil, errPayRamRequest
		}
		changed, err := m.S.SetPayRamEnabled(on, who)
		if err != nil {
			return nil, err
		}
		return map[string]any{"enabled": on, "changed": changed}, nil
	case "set_fee":
		bps, ok := asInt(payload["bps"])
		if len(payload) != 1 || !ok || !payouts.ValidServiceFeeBPS(bps) || m.Fees == nil {
			return nil, errPayRamRequest
		}
		changed, err := m.Fees.SetCryptoFeeBPS(bps, who)
		if err != nil {
			return nil, err
		}
		return map[string]any{"bps": bps, "changed": changed}, nil
	}
	return nil, errPayRamRequest
}

// PayRamSettingsToMap is the wire form of the admin view.
func PayRamSettingsToMap(p PayRamSettings, now int64) map[string]any {
	coins := make([]any, 0, len(p.Coins))
	for _, c := range p.Coins {
		coins = append(coins, c)
	}
	problems := make([]any, 0, len(p.Problems))
	for _, x := range p.Problems {
		problems = append(problems, map[string]any{"seat_ref": x.SeatRef, "invoice_id": x.InvoiceID, "status": x.Status,
			"amount_crypto": x.AmountCrypto, "paid_crypto": x.PaidCrypto, "coin": x.Coin, "network": x.Network,
			"currency": x.Currency, "total_minor": x.TotalMinor, "created": x.Created})
	}
	return map[string]any{"problems": problems, "server_url": p.ServerURL, "has_key": p.HasKey, "has_secret": p.HasSecret, "coins": coins,
		"min_confirmations": p.MinConfirmations, "enabled": p.Enabled, "last_ok": p.LastOK, "last_test": p.LastTest,
		"last_error": p.LastError, "actor": p.Actor, "updated": p.Updated, "fee_bps": p.FeeBPS, "fee_actor": p.FeeActor,
		"fee_updated": p.FeeUpdated, "ready": p.Ready(now)}
}

// PayRamSettingsFromMap decodes payram.get (ready is recomputed by the caller).
func PayRamSettingsFromMap(m map[string]any) (PayRamSettings, bool) {
	var p PayRamSettings
	str := func(k string, dst *string) bool { v, ok := m[k].(string); *dst = v; return ok }
	num := func(k string, dst *int64) bool { v, ok := asInt(m[k]); *dst = v; return ok }
	flag := func(k string, dst *bool) bool { v, ok := m[k].(bool); *dst = v; return ok }
	ok := str("server_url", &p.ServerURL) && flag("has_key", &p.HasKey) && flag("has_secret", &p.HasSecret) &&
		num("min_confirmations", &p.MinConfirmations) && flag("enabled", &p.Enabled) && num("last_ok", &p.LastOK) &&
		num("last_test", &p.LastTest) && str("last_error", &p.LastError) && str("actor", &p.Actor) && num("updated", &p.Updated) &&
		num("fee_bps", &p.FeeBPS) && str("fee_actor", &p.FeeActor) && num("fee_updated", &p.FeeUpdated)
	list, isList := m["coins"].([]any)
	if !ok || !isList {
		return PayRamSettings{}, false
	}
	for _, v := range list {
		c, isStr := v.(string)
		if !isStr || !payram.KnownCoin(c) {
			return PayRamSettings{}, false
		}
		p.Coins = append(p.Coins, c)
	}
	plist, isList := m["problems"].([]any)
	if !isList {
		return PayRamSettings{}, false
	}
	for _, v := range plist {
		pm, isMap := v.(map[string]any)
		if !isMap {
			return PayRamSettings{}, false
		}
		var x CryptoProblem
		pstr := func(k string, dst *string) bool { v, ok := pm[k].(string); *dst = v; return ok }
		pnum := func(k string, dst *int64) bool { v, ok := asInt(pm[k]); *dst = v; return ok }
		if !(pstr("seat_ref", &x.SeatRef) && pstr("invoice_id", &x.InvoiceID) && pstr("status", &x.Status) && pstr("amount_crypto", &x.AmountCrypto) &&
			pstr("paid_crypto", &x.PaidCrypto) && pstr("coin", &x.Coin) && pstr("network", &x.Network) && pstr("currency", &x.Currency) &&
			pnum("total_minor", &x.TotalMinor) && pnum("created", &x.Created)) {
			return PayRamSettings{}, false
		}
		p.Problems = append(p.Problems, x)
	}
	return p, true
}
