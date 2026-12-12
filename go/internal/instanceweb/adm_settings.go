package instanceweb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Admin-side ports of the settings modules: mailer (public_settings,
// save_settings, smtp_source), portal_login (public_settings,
// save_settings, save_provider), login_security.save, simple_mode.apply,
// payments (admin page reads, save_provider, save_offer,
// save_plan_visibility, fulfill_review), the update banner read
// (update.available_update / get_state / is_newer: kv reads only),
// hooks.alerts, i18n.translate_audit_detail, and the gateway statistics
// seam for /admin/status.

// ---------- form helpers ----------

// admForm is the parsed request form. Starlette's FormData.get and
// dict(form) take the last value of a repeated field.
type admForm map[string][]string

func (f admForm) get(k string) (string, bool) {
	v, ok := f[k]
	if !ok || len(v) == 0 {
		return "", false
	}
	return v[len(v)-1], true
}

func (f admForm) str(k string) string { v, _ := f.get(k); return v }

func admRuneLen(s string) int { return len([]rune(s)) }

func admRunePrefix(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

// ---------- mailer ----------

var admMailProviders = []string{"smtp", "resend", mailProviderID}

func (a *App) admMailProvider(ctx context.Context) string {
	return a.mailPick(ctx, "mail_provider", "PLATFORM_MAIL_PROVIDER", "smtp")
}

func (a *App) admSMTPConfig(ctx context.Context) map[string]any {
	port, ok := pyInt(strings.TrimSpace(a.mailPick(ctx, "smtp_port", "PLATFORM_SMTP_PORT", "587")))
	if !ok {
		port = 587
	}
	tls := strings.ToLower(a.mailPick(ctx, "smtp_tls", "PLATFORM_SMTP_STARTTLS", "1"))
	return map[string]any{"host": a.mailPick(ctx, "smtp_host", "PLATFORM_SMTP_HOST", ""), "port": port,
		"user":     a.mailPick(ctx, "smtp_user", "PLATFORM_SMTP_USER", ""),
		"pass":     a.mailPick(ctx, "smtp_pass", "PLATFORM_SMTP_PASS", ""),
		"from":     a.mailPick(ctx, "smtp_from", "PLATFORM_SMTP_FROM", ""),
		"starttls": tls == "1" || tls == "true" || tls == "yes"}
}

func (a *App) admMailAPIConfig(ctx context.Context, kind string) map[string]any {
	prefix := "resend"
	if kind != "resend" {
		prefix = mailProviderPrefix
	}
	env := "PLATFORM_" + strings.ToUpper(prefix)
	u := "https://api.resend.com/emails"
	if kind != "resend" {
		u = a.mailPick(ctx, prefix+"_url", env+"_URL", "")
	}
	return map[string]any{"url": u, "key": a.mailPick(ctx, prefix+"_api_key", env+"_API_KEY", ""),
		"from": a.mailPick(ctx, prefix+"_from", env+"_FROM", "")}
}

func (a *App) admMailDeliveryEnabled(ctx context.Context) bool {
	v, ok, _ := a.Store.KVGet(ctx, "mail_delivery_enabled")
	return !ok || v != "0"
}

// admSMTPSource mirrors mailer.smtp_source ("" = None).
func (a *App) admSMTPSource(ctx context.Context) string {
	if v, ok, _ := a.Store.KVGet(ctx, "smtp_host"); ok && v != "" {
		return "web"
	}
	if a.Settings.Env != nil && a.Settings.Env("PLATFORM_SMTP_HOST") != "" {
		return "env"
	}
	return ""
}

// admMailPublic mirrors mailer.public_settings (never returns secrets).
func (a *App) admMailPublic(ctx context.Context) map[string]any {
	smtp := a.admSMTPConfig(ctx)
	pub := map[string]any{}
	for k, v := range smtp {
		if k != "pass" {
			pub[k] = v
		}
	}
	pub["pass_set"] = pyStr(smtp["pass"]) != ""
	provider := a.admMailProvider(ctx)
	out := map[string]any{"provider": provider, "configured": a.mailConfigured(ctx),
		"enabled": a.admMailDeliveryEnabled(ctx), "smtp": pub}
	for _, kind := range []string{"resend", mailProviderID} {
		cfg := a.admMailAPIConfig(ctx, kind)
		out[kind] = map[string]any{"url": cfg["url"], "from": cfg["from"], "key_set": pyStr(cfg["key"]) != ""}
	}
	return out
}

// admValidAddress mirrors mailer._valid_address.
func admValidAddress(v string) bool {
	if v == "" || strings.ContainsAny(v, "\r\n") {
		return false
	}
	_, addr := admParseAddr(v)
	if addr == "" || strings.Count(addr, "@") != 1 {
		return false
	}
	i := strings.LastIndex(addr, "@")
	return addr[i+1:] != ""
}

// admMailValueError is mailer's ValueError (translated by the route).
type admMailValueError struct{ msg string }

func (e admMailValueError) Error() string { return e.msg }

// admMailSave mirrors mailer.save_settings; returns the provider kind.
func (a *App) admMailSave(ctx context.Context, f admForm) (string, error) {
	now := a.nowUnix()
	kind := f.str("provider")
	if kind == "" {
		kind = "smtp"
	}
	if kind == legacyMailProviderID {
		kind = mailProviderID
	}
	// field reads the OpenWises form name first, then the legacy one.
	field := func(name string) string {
		if v, ok := f.get(name); ok {
			return v
		}
		if strings.HasPrefix(name, mailProviderPrefix+"_") {
			return f.str(legacyMailProviderPrefix + strings.TrimPrefix(name, mailProviderPrefix))
		}
		return ""
	}
	known := false
	for _, p := range admMailProviders {
		known = known || p == kind
	}
	if !known {
		return "", admMailValueError{"不支持的邮件服务商"}
	}
	type kv struct{ k, v string }
	var updates []kv
	if kind == "smtp" {
		host := admStrip(f.str("host"))
		if host == "" {
			for _, k := range []string{"smtp_host", "smtp_port", "smtp_user", "smtp_pass", "smtp_from", "smtp_tls"} {
				if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM kv_store WHERE key=?", k); err != nil {
					return "", err
				}
			}
			return kind, a.Store.KVSet(ctx, "mail_provider", kind, now)
		}
		raw := f.str("port")
		if raw == "" {
			raw = "587"
		}
		n, err := strconv.Atoi(raw)
		if !admIsDecimal(raw) || err != nil || n < 1 || n > 65535 {
			return "", admMailValueError{"SMTP 端口无效"}
		}
		sender := admStrip(f.str("from"))
		if !admValidAddress(sender) {
			return "", admMailValueError{"发件人地址无效"}
		}
		tls := "0"
		if v, _ := f.get("tls"); v == "1" {
			tls = "1"
		}
		updates = []kv{{"smtp_host", host}, {"smtp_port", raw}, {"smtp_user", admStrip(f.str("user"))},
			{"smtp_from", sender}, {"smtp_tls", tls}}
		if pw := f.str("password"); pw != "" {
			updates = append(updates, kv{"smtp_pass", pw})
		}
	} else {
		prefix := "resend"
		if kind != "resend" {
			prefix = mailProviderPrefix
		}
		sender := admStrip(field(prefix + "_from"))
		if !admValidAddress(sender) {
			return "", admMailValueError{"发件人地址无效"}
		}
		updates = append(updates, kv{prefix + "_from", sender})
		if kind == mailProviderID {
			u := admStrip(field(prefix + "_url"))
			if !admValidEndpoint(u) {
				return "", admMailValueError{"请使用不含凭据或查询参数的 HTTPS 接口"}
			}
			updates = append(updates, kv{prefix + "_url", u})
		}
		secret := admStrip(field(prefix + "_api_key"))
		if secret != "" {
			if strings.ContainsAny(secret, "\r\n") {
				return "", admMailValueError{"API 密钥格式无效"}
			}
			updates = append(updates, kv{prefix + "_api_key", secret})
		} else if pyStr(a.admMailAPIConfig(ctx, kind)["key"]) == "" {
			return "", admMailValueError{"请填写 API 密钥"}
		}
	}
	for _, u := range updates {
		if err := a.Store.KVSet(ctx, u.k, u.v, now); err != nil {
			return "", err
		}
	}
	return kind, a.Store.KVSet(ctx, "mail_provider", kind, now)
}

// admIsDecimal mirrors str.isdigit for the port field (ASCII and other
// decimal digits; int() then accepts them).
func admIsDecimal(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// admValidEndpoint mirrors mailer.valid_endpoint.
func admValidEndpoint(raw string) bool {
	if strings.ContainsAny(raw, "\r\n") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Hostname() != "" && (u.User == nil || (u.User.Username() == "" && !admHasPassword(u))) &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

func admHasPassword(u *url.URL) bool { _, ok := u.User.Password(); return ok }

// ---------- portal_login settings ----------

func (a *App) admLoginPublic(ctx context.Context) map[string]any {
	out := map[string]any{"registration_enabled": a.loginValue(ctx, "registration_enabled", "") == "1",
		"support_timezone":       a.loginValue(ctx, "support_timezone", "UTC"),
		"support_hours":          a.loginValue(ctx, "support_hours", ""),
		"support_response_hours": a.loginValue(ctx, "support_response_hours", "48")}
	for _, p := range oauthOrder {
		env := a.Settings.OAuthClient[p]
		out[p] = map[string]any{"enabled": a.loginValue(ctx, p+"_enabled", "1") == "1",
			"client_id":  a.loginValue(ctx, p+"_client_id", env[0]),
			"secret_set": a.loginValue(ctx, p+"_client_secret", env[1]) != "",
			"callback":   strings.TrimRight(a.Settings.BaseURL, "/") + "/portal/oauth/" + p + "/callback"}
	}
	return out
}

// admValidZone mirrors zoneinfo.ZoneInfo(zone) succeeding.
func admValidZone(zone string) bool {
	if zone == "" || zone == "Local" || strings.HasPrefix(zone, "/") {
		return false
	}
	_, err := time.LoadLocation(zone)
	return err == nil
}

// admLoginSaveSettings mirrors portal_login.save_settings.
func (a *App) admLoginSaveSettings(ctx context.Context, f admForm) error {
	zone := f.str("support_timezone")
	if zone == "" {
		zone = "UTC"
	}
	zone = admStrip(zone)
	if !admValidZone(zone) {
		return LoginError{"请选择有效的 IANA 时区"}
	}
	hours := int64(48)
	if raw := f.str("support_response_hours"); raw != "" {
		n, ok := pyInt(admStrip(raw))
		if !ok {
			return LoginError{"预计回复时间需为 1–720 小时"}
		}
		hours = n
	}
	if hours < 1 || hours > 720 {
		return LoginError{"预计回复时间需为 1–720 小时"}
	}
	reg := "0"
	if v, _ := f.get("registration_enabled"); v == "1" {
		reg = "1"
	}
	type kv struct{ k, v string }
	updates := []kv{{"support_timezone", zone}, {"support_response_hours", strconv.FormatInt(hours, 10)},
		{"support_hours", admRunePrefix(admStrip(f.str("support_hours")), 200)}, {"registration_enabled", reg}}
	for _, p := range oauthOrder {
		has := false
		for k := range f {
			has = has || strings.HasPrefix(k, p+"_")
		}
		if !has {
			continue
		}
		client, secret := admStrip(f.str(p+"_client_id")), admStrip(f.str(p+"_client_secret"))
		if admRuneLen(client) > 512 || admRuneLen(secret) > 4096 || strings.ContainsAny(client+secret, "\r\n") {
			return LoginError{"OAuth 配置格式无效"}
		}
		en := "0"
		if v, _ := f.get(p + "_enabled"); v == "1" {
			en = "1"
		}
		updates = append(updates, kv{p + "_client_id", client}, kv{p + "_enabled", en})
		if secret != "" {
			updates = append(updates, kv{p + "_client_secret", secret})
		}
	}
	now := a.nowUnix()
	for _, u := range updates {
		if err := a.Store.KVSet(ctx, "portal_login_"+u.k, u.v, now); err != nil {
			return err
		}
	}
	return nil
}

// admLoginSaveProvider mirrors portal_login.save_provider.
func (a *App) admLoginSaveProvider(ctx context.Context, provider string, f admForm) error {
	if _, ok := oauthProviders[provider]; !ok {
		return LoginError{"不支持的登录方式"}
	}
	client, secret := admStrip(f.str("client_id")), admStrip(f.str("client_secret"))
	enabled := f.str("enabled") == "1"
	if admRuneLen(client) > 512 || admRuneLen(secret) > 4096 || strings.ContainsAny(client+secret, "\r\n") {
		return LoginError{"OAuth 配置格式无效"}
	}
	prior := a.loginValue(ctx, provider+"_client_secret", a.Settings.OAuthClient[provider][1])
	if enabled && (client == "" || (secret == "" && prior == "")) {
		return LoginError{"启用前请填写 Client ID 和 Client Secret"}
	}
	en := "0"
	if enabled {
		en = "1"
	}
	now := a.nowUnix()
	vals := [][2]string{{provider + "_client_id", client}, {provider + "_enabled", en}}
	if secret != "" {
		vals = append(vals, [2]string{provider + "_client_secret", secret})
	}
	for _, kv := range vals {
		if err := a.Store.KVSet(ctx, "portal_login_"+kv[0], kv[1], now); err != nil {
			return err
		}
	}
	return nil
}

// ---------- login_security.save ----------

var (
	admSiteKeyRE   = regexp.MustCompile(`^[A-Za-z0-9_-]{8,200}$`)
	admSecretKeyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,256}$`)
)

// admSecurityError is login_security.SecurityError.
type admSecurityError struct{ msg string }

func (e admSecurityError) Error() string { return e.msg }

func (a *App) admSecuritySave(ctx context.Context, f admForm) error {
	site := admStrip(f.str("site_key"))
	secret := admStrip(f.str("secret_key"))
	if secret == "" {
		secret, _ = a.lsValue(ctx, "turnstile_secret")
	}
	enabled := f.str("turnstile_enabled") == "1"
	if enabled && (!admSiteKeyRE.MatchString(site) || !admSecretKeyRE.MatchString(secret)) {
		return admSecurityError{"Turnstile 启用前请填写有效 Site Key 和 Secret Key"}
	}
	if enabled {
		if u, err := url.Parse(a.Settings.BaseURL); err != nil || u.Scheme != "https" {
			return admSecurityError{"Turnstile requires a configured HTTPS site"}
		}
	}
	now := a.nowUnix()
	pk := "0"
	if f.str("passkey_enabled") == "1" {
		pk = "1"
	}
	if err := a.Store.KVSet(ctx, "user_passkey_enabled", pk, now); err != nil {
		return err
	}
	if err := a.Store.KVSet(ctx, "turnstile_site_key", site, now); err != nil {
		return err
	}
	if secret != "" {
		if err := a.Store.KVSet(ctx, "turnstile_secret", secret, now); err != nil {
			return err
		}
	}
	en := "0"
	if enabled {
		en = "1"
	}
	return a.Store.KVSet(ctx, "turnstile_enabled", en, now)
}

// ---------- simple_mode.apply ----------

func (a *App) admSimpleModeApply(ctx context.Context) error {
	now := a.nowUnix()
	for _, k := range []string{"pay_stripe_enabled", "pay_nowpayments_enabled", "mail_delivery_enabled",
		"portal_login_google_enabled", "portal_login_github_enabled", "portal_login_registration_enabled"} {
		if err := a.Store.KVSet(ctx, k, "0", now); err != nil {
			return err
		}
	}
	return nil
}

// ---------- payments (admin side) ----------

func payErr(msg string) *I18nError { return kindErr("PaymentError", msg) }

// admAllOrders mirrors payments.orders() (no user filter).
func (a *App) admAllOrders(ctx context.Context) ([]any, error) {
	rows, err := a.Store.Rows(ctx, "SELECT o.*,u.username FROM payment_orders o LEFT JOIN users u ON u.id=o.user_id ORDER BY o.created_at DESC LIMIT 100")
	return asList(rows), err
}

// admPaySaveProvider mirrors payments.save_provider.
func (a *App) admPaySaveProvider(ctx context.Context, provider string, f admForm) error {
	old, err := a.payConfig(ctx, provider)
	if err != nil {
		return err
	}
	key := admStrip(f.str("api_key"))
	if key == "" {
		key = pyStr(old["api_key"])
	}
	secret := admStrip(f.str("webhook_secret"))
	if secret == "" {
		secret = pyStr(old["webhook_secret"])
	}
	enabled := f.str("enabled") == "1"
	env, ok := f.get("environment")
	if !ok {
		env = "test"
	}
	if env != "test" && env != "live" {
		return payErr("Invalid payment environment")
	}
	if admRuneLen(key) > 512 || admRuneLen(secret) > 512 {
		return payErr("Payment credentials too long")
	}
	if enabled {
		u, perr := url.Parse(a.Settings.BaseURL)
		if perr != nil || u.Scheme != "https" || u.Hostname() == "" || (u.User != nil && u.User.Username() != "") ||
			u.RawQuery != "" || u.Fragment != "" {
			return payErr("Fixed HTTPS site required")
		}
		if key == "" || secret == "" {
			return payErr("API key and webhook secret required")
		}
		want := "sk_live_"
		if env == "test" {
			want = "sk_test_"
		}
		if provider == "stripe" && (!strings.HasPrefix(key, want) || !strings.HasPrefix(secret, "whsec_")) {
			return payErr("Stripe key/environment mismatch")
		}
		if env == "live" && f.str("confirm_live") != "1" {
			return payErr("Confirm real payment collection before enabling live mode")
		}
		if provider == "nowpayments" && env != "live" {
			return payErr("NOWPayments hosted invoices currently require live mode; do not send funds in a test flow")
		}
	}
	en := "0"
	if enabled {
		en = "1"
	}
	now := a.nowUnix()
	for _, kv := range [][2]string{{"enabled", en}, {"environment", env}, {"api_key", key}, {"webhook_secret", secret}} {
		if err := a.Store.KVSet(ctx, "pay_"+provider+"_"+kv[0], kv[1], now); err != nil {
			return err
		}
	}
	return nil
}

// admDecimalRE is the finite subset of decimal.Decimal(str) syntax
// (Infinity/NaN parse in Python but are rejected as non-finite, so every
// non-matching text takes the same error branch).
var admDecimalRE = regexp.MustCompile(`^[+-]?((\d(_?\d)*)(\.(\d(_?\d)*)?)?|\.\d(_?\d)*)([eE][+-]?\d(_?\d)*)?$`)

// admPrice parses the offer price into cents (save_offer's Decimal checks).
func admPrice(raw string) (int64, bool) {
	s := admStrip(raw)
	if !admDecimalRE.MatchString(s) {
		return 0, false
	}
	r, ok := new(big.Rat).SetString(strings.ReplaceAll(s, "_", ""))
	if !ok || r.Sign() <= 0 || r.Cmp(big.NewRat(100000, 1)) > 0 {
		return 0, false
	}
	r.Mul(r, big.NewRat(100, 1))
	if !r.IsInt() {
		return 0, false
	}
	return r.Num().Int64(), true
}

// admPaySaveOffer mirrors payments.save_offer.
func (a *App) admPaySaveOffer(ctx context.Context, f admForm) error {
	bad := payErr("Price must be positive with at most two decimal places")
	pid, ok := pyInt(admStrip(f.str("plan_id")))
	if !ok {
		return bad
	}
	amount, ok := admPrice(f.str("price"))
	if !ok {
		return bad
	}
	currency, ok := f.get("currency")
	if !ok {
		currency = "usd"
	}
	currency = strings.ToLower(currency)
	kind, ok := f.get("kind")
	if !ok {
		kind = "once"
	}
	interval := ""
	if kind == "subscription" {
		if interval, ok = f.get("interval"); !ok {
			interval = "month"
		}
	}
	if (currency != "usd" && currency != "eur" && currency != "gbp") || (kind != "once" && kind != "subscription") ||
		(interval != "" && interval != "month" && interval != "half_year" && interval != "year") {
		return payErr("Invalid offer currency or billing interval")
	}
	en := 0
	if f.str("enabled") == "1" {
		en = 1
	}
	row, err := a.Store.Row(ctx, "SELECT id FROM plans WHERE id=?", pid)
	if err != nil {
		return err
	}
	if row == nil {
		return payErr("Plan not found")
	}
	_, err = a.Store.DB.ExecContext(ctx, "INSERT INTO payment_offers(plan_id,amount,currency,kind,interval,enabled,updated_at) VALUES(?,?,?,?,?,?,?)"+
		" ON CONFLICT(plan_id,kind,interval) DO UPDATE SET amount=excluded.amount,currency=excluded.currency,enabled=excluded.enabled,updated_at=excluded.updated_at",
		pid, amount, currency, kind, interval, en, a.nowUnix())
	return err
}

func (a *App) admPaySavePlanVisibility(ctx context.Context, f admForm) error {
	mode := f.str("plan_visibility")
	if mode != "after_login" && mode != "entrance" {
		return payErr("Invalid plan display mode")
	}
	return a.Store.KVSet(ctx, "pay_plan_visibility", mode, a.nowUnix())
}

// admFulfillReview mirrors payments.fulfill_review.
func (a *App) admFulfillReview(ctx context.Context, ident, actor string) (string, error) {
	result := "applied"
	err := a.Store.withTx(ctx, func(c *sql.Conn) error {
		order, err := connRow(ctx, c, "SELECT * FROM payment_orders WHERE id=?", ident)
		if err != nil {
			return err
		}
		if order == nil {
			return payErr("Order not found")
		}
		rows, err := c.QueryContext(ctx, "SELECT * FROM payment_receipts WHERE order_id=? AND state='paid_review'", ident)
		if err != nil {
			return err
		}
		receipts, err := scanRows(rows)
		if err != nil {
			return err
		}
		if len(receipts) == 0 {
			if pyStr(order["state"]) == "applied" {
				result = "already_processed"
				return nil
			}
			return payErr("No verified paid receipt is available for fulfillment")
		}
		user, err := connRow(ctx, c, "SELECT * FROM users WHERE id=?", order["user_id"])
		if err != nil {
			return err
		}
		now := a.nowUnix()
		exp, _ := toInt64(user["expires_at"])
		if user == nil || !pyEq(user["plan_id"], order["plan_id"]) || pyStr(user["status"]) != "active" || exp <= now {
			return payErr("First verify/restore the user and assign the matching plan; no plan was overwritten")
		}
		days, _ := toInt64(order["days"])
		expiry := exp
		for _, rc := range receipts {
			pe, _ := toInt64(rc["period_end"])
			if pe != 0 {
				if pe <= now {
					return payErr("Paid subscription period has ended; manual compensation review required")
				}
				if pe > expiry {
					expiry = pe
				}
			} else {
				expiry += days * 86400
			}
		}
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{"UPDATE users SET expires_at=?,notified_expiring_at=NULL WHERE id=?", []any{expiry, user["id"]}},
			{"UPDATE payment_receipts SET state='applied' WHERE order_id=? AND state='paid_review'", []any{ident}},
			{"UPDATE payment_orders SET state='applied',updated_at=? WHERE id=?", []any{now, ident}},
		} {
			if _, err := c.ExecContext(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		return a.audit(ctx, c, actor, "payment.fulfill_review", ident, "matching plan only; verified receipts applied once")
	})
	return result, err
}

// ---------- update banner (read-only kv cache) ----------

// admParseVersion mirrors update.parse_version (ok=false where Python's
// int() would raise on a non-ASCII digit; the banner then stays off as
// _render's except branch does).
func admParseVersion(v any) ([]int64, bool) {
	s := ""
	if v != nil {
		s = pyStr(v)
	}
	s = strings.TrimLeft(admStrip(s), "v")
	var parts []int64
	for _, chunk := range strings.Split(s, ".") {
		var digits strings.Builder
		for _, r := range chunk {
			if unicode.IsDigit(r) || admIsDigit(r) {
				if r > 127 {
					return nil, false
				}
				digits.WriteRune(r)
			}
		}
		n := int64(0)
		if digits.Len() > 0 {
			var err error
			if n, err = strconv.ParseInt(digits.String(), 10, 64); err != nil {
				return nil, false
			}
		}
		parts = append(parts, n)
	}
	return parts, true
}

func admTupleLess(a, b []int64) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

func (a *App) admIsNewer(candidate any) (bool, bool) {
	c, ok := admParseVersion(candidate)
	if !ok {
		return false, false
	}
	cur, _ := admParseVersion(a.UIVersion)
	return admTupleLess(cur, c), true
}

// admUpdateBanner mirrors the _render block: (update_rel, update_pending).
func (a *App) admUpdateBanner(ctx context.Context) (any, any) {
	raw, ok, err := a.Store.KVGet(ctx, "update_state")
	if err != nil {
		return nil, nil
	}
	var st any = NewOMap()
	if ok && raw != "" {
		if v, err := parsePyJSON([]byte(raw)); err == nil {
			st = v
		}
	}
	m, isMap := st.(*OMap)
	if !isMap {
		return nil, nil // st.get raises -> except
	}
	var rel any
	if r := m.Value("available"); truthy(r) {
		rm, ok := r.(*OMap)
		if !ok {
			return nil, nil // rel.get raises
		}
		newer, ok := a.admIsNewer(rm.Value("version"))
		if !ok {
			return nil, nil
		}
		if newer {
			rel = rm.Map()
		}
	}
	var pend any
	if p := m.Value("pending_restart"); truthy(p) {
		newer, ok := a.admIsNewer(p)
		if !ok {
			return nil, nil
		}
		if newer {
			pend = p
		}
	}
	return rel, pend
}

// ---------- gateway statistics seam (/admin/status) ----------

// AdmUsageSummary is gateway.UsageSummary (pilot node shape: available and
// unknown_cost_requests, as web.py and admin_status.html read it).
type AdmUsageSummary struct {
	Requests, Tokens    int64
	Cost                float64
	UnknownCostRequests int64
	Available           bool
}

func (u AdmUsageSummary) templateMap() map[string]any {
	return map[string]any{"requests": u.Requests, "tokens": u.Tokens, "cost": u.Cost,
		"unknown_cost_requests": u.UnknownCostRequests, "available": u.Available}
}

// AdmDailyRow is one gateway.usage_daily tuple (date, requests, tokens, cost).
type AdmDailyRow struct {
	Day              string
	Requests, Tokens int64
	Cost             float64
}

// AdmKeyWindow / AdmKeyUsage are gateway.key_usage_all entries as
// _key_usage_windows.html reads them. TokensCap is int64 or nil, CostCap
// float64 or nil.
type AdmKeyWindow struct {
	PeriodCode, Period, Window string
	TokensUsed                 int64
	TokensCap                  any
	CostUsed                   float64
	CostCap                    any
}

type AdmKeyUsage struct {
	Name, MeasurementState string
	Windows                []AdmKeyWindow
}

// AdmGatewayStats is the gateway CLI surface /admin/status reads (owner:
// the gateway/ops agent). Any error stands for gateway.GatewayError and
// takes Python's _safe fallback.
type AdmGatewayStats interface {
	Healthy(ctx context.Context) bool
	Providers(ctx context.Context) (string, error)
	UsageSummary(ctx context.Context, period string) (AdmUsageSummary, error)
	// UsageDaily returns the rows and the optional per-day unknown-cost
	// counts (nil when the gateway does not report them).
	UsageDaily(ctx context.Context, days int) ([]AdmDailyRow, map[string]int64, error)
	KeyUsageAll(ctx context.Context) ([]AdmKeyUsage, error)
}

// admUnwiredStats is the default: an unreachable gateway (healthy false,
// every read takes its _safe fallback).
type admUnwiredStats struct{}

func (admUnwiredStats) Healthy(context.Context) bool { return false }
func (admUnwiredStats) Providers(context.Context) (string, error) {
	return "", ErrGatewayUnavailable
}
func (admUnwiredStats) UsageSummary(context.Context, string) (AdmUsageSummary, error) {
	return AdmUsageSummary{}, ErrGatewayUnavailable
}
func (admUnwiredStats) UsageDaily(context.Context, int) ([]AdmDailyRow, map[string]int64, error) {
	return nil, nil, ErrGatewayUnavailable
}
func (admUnwiredStats) KeyUsageAll(context.Context) ([]AdmKeyUsage, error) {
	return nil, ErrGatewayUnavailable
}

// ---------- i18n.translate_audit_detail ----------

var admAuditRules = []struct {
	re  *regexp.Regexp
	out string
}{
	{regexp.MustCompile(`^从环境变量 (.+) 导入\n?\z`), "Imported from environment variable {0}"},
	{regexp.MustCompile(`^\+(\d+)天\n?\z`), "+{0} days"},
	{regexp.MustCompile(`^org=\(个人\)\n?\z`), "org=(personal)"},
	{regexp.MustCompile(`^(.+), (\d+)天, 到期 (.+)\n?\z`), "{0}, {1} days, expires {2}"},
	{regexp.MustCompile(`^延长 (\d+) 天，到期 (.+)\n?\z`), "Extended by {0} days, new expiry {1}"},
}

// admTranslateAuditDetail mirrors i18n.translate_audit_detail.
func (a *App) admTranslateAuditDetail(detail any, lang string) any {
	s, ok := detail.(string)
	if !ok || s == "" || lang != "en" {
		return detail
	}
	if hit := a.Trans.tables["en"][s]; hit != "" {
		return hit
	}
	for _, rule := range admAuditRules {
		m := rule.re.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		out := rule.out
		for i, g := range m[1:] {
			out = strings.ReplaceAll(out, fmt.Sprintf("{%d}", i), g)
		}
		return out
	}
	s = strings.ReplaceAll(s, "=套餐", "=plan")
	s = strings.ReplaceAll(s, " · 删除 key 失败，将重试：", " · Failed to delete the key, will retry: ")
	s = strings.ReplaceAll(s, " · SSH 中断失败：", " · Failed to disconnect SSH: ")
	s = strings.ReplaceAll(s, " · IDE 停止失败：", " · Failed to stop the IDE: ")
	return s
}

// ---------- config.hook_cmd (shlex.split) ----------

// admShlexSplit mirrors shlex.split(s) (POSIX mode, no comments).
func admShlexSplit(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inWord := false
	r := []rune(s)
	for i := 0; i < len(r); i++ {
		c := r[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		case c == '\\':
			inWord = true
			if i+1 >= len(r) {
				return nil, errors.New("No escaped character")
			}
			i++
			cur.WriteRune(r[i])
		case c == '\'':
			inWord = true
			j := i + 1
			for j < len(r) && r[j] != '\'' {
				cur.WriteRune(r[j])
				j++
			}
			if j >= len(r) {
				return nil, errors.New("No closing quotation")
			}
			i = j
		case c == '"':
			inWord = true
			j := i + 1
			for ; j < len(r) && r[j] != '"'; j++ {
				if r[j] == '\\' && j+1 < len(r) && (r[j+1] == '"' || r[j+1] == '\\') {
					j++
				}
				cur.WriteRune(r[j])
			}
			if j >= len(r) {
				return nil, errors.New("No closing quotation")
			}
			i = j
		default:
			inWord = true
			cur.WriteRune(c)
		}
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out, nil
}
