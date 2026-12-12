package instanceweb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Read-side ports of the small Python modules the slice-1 pages consult:
// login_security (Passkey switch + Turnstile), mailer.configured,
// payments (offers/orders/subscriptions display), profiles.get.

// ---------- login_security ----------

func (a *App) lsValue(ctx context.Context, key string) (string, bool) {
	return a.Store.kvValue(ctx, key)
}

// passkeyEnabled: passkeys live in the OpenWises account only (owner
// 2026-11-12); the node offers no passkey sign-in or management.
func (a *App) passkeyEnabled(ctx context.Context) bool { return false }

func (a *App) loginSecurityPublic(ctx context.Context) map[string]any {
	en, _ := a.lsValue(ctx, "turnstile_enabled")
	site, _ := a.lsValue(ctx, "turnstile_site_key")
	secret, _ := a.lsValue(ctx, "turnstile_secret")
	return map[string]any{"passkey_enabled": a.passkeyEnabled(ctx), "enabled": en == "1",
		"site_key": site, "secret_set": secret != ""}
}

func loginProtected(path string) bool {
	switch path {
	case "/portal/recovery/reset", "/portal/recovery/verify", "/help/admin-password/request",
		"/help/admin-password/reset", "/help/admin-password/verify", "/admin/login", "/portal/login",
		"/portal/register", "/portal/forgot", "/portal/passkeys/login-options":
		return true
	}
	return strings.HasPrefix(path, "/portal/oauth/") && strings.HasSuffix(path, "/start")
}

// errPermission is web.py's PermissionError: rendered as a translated
// 403 text/plain body.
type errPermission struct{ msg string }

func (e errPermission) Error() string { return e.msg }

// verifyTurnstile mirrors login_security.verify.
func (a *App) verifyTurnstile(ctx context.Context, token string) error {
	pub := a.loginSecurityPublic(ctx)
	if !truthy(pub["enabled"]) {
		return nil
	}
	if token == "" || len(token) > 2048 {
		return errPermission{"请完成人机验证"}
	}
	secret, _ := a.lsValue(ctx, "turnstile_secret")
	if secret == "" {
		return errPermission{"Turnstile configuration unavailable"}
	}
	unavailable := errPermission{"人机验证暂不可用，请重试"}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	form := url.Values{"secret": {secret}, "response": {token}}
	req, _ := http.NewRequestWithContext(cctx, http.MethodPost,
		"https://challenges.cloudflare.com/turnstile/v0/siteverify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return unavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return unavailable
	}
	var result map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return unavailable
	}
	host := ""
	if u, err := url.Parse(a.Settings.BaseURL); err == nil {
		host = strings.ToLower(u.Hostname())
	}
	if result["success"] != true || result["hostname"] != host || result["action"] != "auth" {
		return errPermission{"人机验证失败或已过期，请刷新"}
	}
	return nil
}

// ---------- mailer.configured ----------

func (a *App) mailPick(ctx context.Context, key, envName, def string) string {
	if v, ok, _ := a.Store.KVGet(ctx, key); ok {
		return mailValue(key, v)
	}
	if old, ok := legacyMailKey(key); ok {
		if v, ok, _ := a.Store.KVGet(ctx, old); ok {
			return v
		}
	}
	if v := a.Settings.Env(envName); v != "" {
		return mailValue(key, v)
	}
	if old, ok := legacyMailEnv(envName); ok {
		if v := a.Settings.Env(old); v != "" {
			return v
		}
	}
	return def
}

// mailValue maps the pre-rename provider value to the current one.
func mailValue(key, v string) string {
	if key == "mail_provider" && v == legacyMailProviderID {
		return mailProviderID
	}
	return v
}

// legacyMailKey is the pre-rename kv key of an OpenWises Mail setting.
func legacyMailKey(key string) (string, bool) {
	if rest, ok := strings.CutPrefix(key, mailProviderPrefix+"_"); ok {
		return legacyMailProviderPrefix + "_" + rest, true
	}
	return "", false
}

// legacyMailEnv is the pre-rename env name of an OpenWises Mail setting.
func legacyMailEnv(name string) (string, bool) {
	cur := "PLATFORM_" + strings.ToUpper(mailProviderPrefix) + "_"
	if rest, ok := strings.CutPrefix(name, cur); ok {
		return "PLATFORM_" + strings.ToUpper(legacyMailProviderPrefix) + "_" + rest, true
	}
	return "", false
}

// MigrateMailNames moves stored OpenWises Mail settings from the pre-rename
// kv names once (decrypt, write under the new key unless it exists, delete
// the old key) and rewrites the pre-rename mail_provider value. Idempotent.
func (a *App) MigrateMailNames(ctx context.Context) error {
	now := a.nowUnix()
	for _, suffix := range []string{"url", "api_key", "from"} {
		old, cur := legacyMailProviderPrefix+"_"+suffix, mailProviderPrefix+"_"+suffix
		v, ok, err := a.Store.KVGet(ctx, old)
		if err != nil || !ok {
			if err != nil {
				return err
			}
			continue
		}
		if _, has, err := a.Store.KVGet(ctx, cur); err != nil {
			return err
		} else if !has {
			if err := a.Store.KVSet(ctx, cur, v, now); err != nil {
				return err
			}
		}
		if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM kv_store WHERE key=?", old); err != nil {
			return err
		}
	}
	if v, ok, err := a.Store.KVGet(ctx, "mail_provider"); err != nil {
		return err
	} else if ok && v == legacyMailProviderID {
		return a.Store.KVSet(ctx, "mail_provider", mailProviderID, now)
	}
	return nil
}

func validMailEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || strings.ContainsAny(raw, "\r\n") {
		return false
	}
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

// mailConfigured mirrors mailer.configured.
func (a *App) mailConfigured(ctx context.Context) bool {
	if v, ok, _ := a.Store.KVGet(ctx, "mail_delivery_enabled"); ok && v == "0" {
		return false
	}
	switch kind := a.mailPick(ctx, "mail_provider", "PLATFORM_MAIL_PROVIDER", "smtp"); kind {
	case "smtp":
		return a.mailPick(ctx, "smtp_host", "PLATFORM_SMTP_HOST", "") != "" &&
			a.mailPick(ctx, "smtp_from", "PLATFORM_SMTP_FROM", "") != ""
	case "resend", mailProviderID:
		prefix := "resend"
		if kind != "resend" {
			prefix = mailProviderPrefix
		}
		env := "PLATFORM_" + strings.ToUpper(prefix)
		endpoint := "https://api.resend.com/emails"
		if kind != "resend" {
			endpoint = a.mailPick(ctx, prefix+"_url", env+"_URL", "")
		}
		return a.mailPick(ctx, prefix+"_api_key", env+"_API_KEY", "") != "" &&
			a.mailPick(ctx, prefix+"_from", env+"_FROM", "") != "" && validMailEndpoint(endpoint)
	}
	return false
}

// ---------- payments (display side) ----------

var payProviders = []string{"stripe", "nowpayments"}

func (a *App) payValue(ctx context.Context, key string) (string, bool) {
	return a.Store.kvValue(ctx, "pay_"+key)
}

// paymentsPublic mirrors payments.public().
func (a *App) paymentsPublic(ctx context.Context) map[string]any {
	out := map[string]any{}
	for _, p := range payProviders {
		en, _ := a.payValue(ctx, p+"_enabled")
		key, _ := a.payValue(ctx, p+"_api_key")
		wh, _ := a.payValue(ctx, p+"_webhook_secret")
		envv, _ := a.payValue(ctx, p+"_environment")
		out[p] = map[string]any{"enabled": en == "1", "api_set": key != "", "webhook_set": wh != "",
			"test": envv != "live"}
	}
	return out
}

// planVisibility mirrors payments.plan_visibility().
func (a *App) planVisibility(ctx context.Context) string {
	v, _ := a.payValue(ctx, "plan_visibility")
	if v == "entrance" || v == "after_login" {
		return v
	}
	return "after_login"
}

var optionalPlanCols = []string{"name_en", "name_zh", "ai_category_en", "ai_category_zh", "desc_en", "desc_zh"}

// offers mirrors payments.offers(). The pilot node payments.py selects six
// localized plan columns that no captured Python migration creates; when
// a database lacks them they read as NULL instead of failing.
func (a *App) offers(ctx context.Context) ([]map[string]any, error) {
	cols, err := a.Store.Columns(ctx, "plans")
	if err != nil {
		return nil, err
	}
	sel := []string{"o.*", "p.name"}
	for _, c := range optionalPlanCols {
		if cols[c] {
			sel = append(sel, "p."+c)
		} else {
			sel = append(sel, "NULL AS "+c)
		}
	}
	sel = append(sel, "p.duration_days")
	rows, err := a.Store.Rows(ctx, "SELECT "+strings.Join(sel, ",")+
		" FROM payment_offers o JOIN plans p ON p.id=o.plan_id ORDER BY o.id")
	if err != nil && strings.Contains(err.Error(), "no such table") {
		return nil, nil
	}
	return rows, err
}

func strip(v any) string { return strings.TrimSpace(pyStr(v)) }

// withDisplayNames mirrors payments.with_display_names.
func withDisplayNames(rows []map[string]any, lang string) []any {
	out := make([]any, 0, len(rows))
	for _, r := range rows {
		m := make(map[string]any, len(r)+3)
		for k, v := range r {
			m[k] = v
		}
		name, cat, desc := pyStr(r["name"]), "", ""
		switch lang {
		case "en":
			if s := strip(r["name_en"]); s != "" {
				name = s
			}
			cat, desc = strip(r["ai_category_en"]), strip(r["desc_en"])
		case "zh":
			if s := strip(r["name_zh"]); s != "" {
				name = s
			}
			cat, desc = strip(r["ai_category_zh"]), strip(r["desc_zh"])
		}
		m["display_name"], m["display_category"], m["display_desc"] = name, cat, desc
		out = append(out, m)
	}
	return out
}

func (a *App) enabledOffers(ctx context.Context) ([]map[string]any, error) {
	all, err := a.offers(ctx)
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for _, o := range all {
		if truthy(o["enabled"]) {
			out = append(out, o)
		}
	}
	sortOffersBySeats(out)
	return out, nil
}

// offerSeatsRE finds a seat count in a plan name: "3 Seats", "1 seat",
// "3席位", "2 席", "5人".
var offerSeatsRE = regexp.MustCompile(`(?i)(\d+)\s*(?:seats?\b|席|座|人)`)

// offerSeats is the seat count named in the plan (name, name_en, name_zh,
// first match wins); ok=false when none names one.
func offerSeats(o map[string]any) (int64, bool) {
	for _, k := range []string{"name", "name_en", "name_zh"} {
		if m := offerSeatsRE.FindStringSubmatch(pyStr(o[k])); m != nil {
			if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

// sortOffersBySeats orders the customer-facing offers (landing page,
// billing) by seat count ascending, then price, then offer id; plans
// without a seat count come after those with one. The admin list keeps
// the id order.
func sortOffersBySeats(offers []map[string]any) {
	sort.SliceStable(offers, func(i, j int) bool {
		a, b := offers[i], offers[j]
		sa, oka := offerSeats(a)
		sb, okb := offerSeats(b)
		if oka != okb {
			return oka
		}
		if sa != sb {
			return sa < sb
		}
		pa, _ := toInt64(a["amount"])
		pb, _ := toInt64(b["amount"])
		if pa != pb {
			return pa < pb
		}
		ia, _ := toInt64(a["id"])
		ib, _ := toInt64(b["id"])
		return ia < ib
	})
}

func (a *App) orders(ctx context.Context, uid int64) ([]any, error) {
	rows, err := a.Store.Rows(ctx, "SELECT o.*,u.username FROM payment_orders o LEFT JOIN users u ON u.id=o.user_id"+
		" WHERE o.user_id=? ORDER BY o.created_at DESC LIMIT 100", uid)
	return asList(rows), err
}

func (a *App) subscriptions(ctx context.Context, uid int64) ([]any, error) {
	// plan_name: the page names a subscription by its plan, never by its id.
	rows, err := a.Store.Rows(ctx, "SELECT s.*,o.plan_name FROM payment_subscriptions s LEFT JOIN payment_orders o ON o.id=s.order_id WHERE s.user_id=? ORDER BY s.updated_at DESC", uid)
	return asList(rows), err
}

func asList(rows []map[string]any) []any {
	out := make([]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, r)
	}
	return out
}

// buyOfferID mirrors web._buy_offer_id: an enabled offer id, else 0.
func (a *App) buyOfferID(ctx context.Context, value any) int64 {
	var text string
	switch v := value.(type) {
	case nil:
		text = ""
	case bool:
		// int(str(True)) raises ValueError in Python.
		return 0
	default:
		text = pyStr(v)
	}
	id, ok := pyInt(strings.TrimSpace(text))
	if !ok || id <= 0 {
		return 0
	}
	offers, err := a.offers(ctx)
	if err != nil {
		return 0
	}
	for _, o := range offers {
		if n, _ := toInt64(o["id"]); n == id && truthy(o["enabled"]) {
			return id
		}
	}
	return 0
}

var pyIntPattern = regexp.MustCompile(`^[+-]?\d+(_\d+)*$`)

// pyInt mirrors int(str) for decimal text (sign, underscores between
// digits, surrounding whitespace already stripped by callers).
func pyInt(s string) (int64, bool) {
	if !pyIntPattern.MatchString(s) {
		return 0, false
	}
	var n int64
	neg := false
	for i, c := range strings.ReplaceAll(s, "_", "") {
		if i == 0 && (c == '+' || c == '-') {
			neg = c == '-'
			continue
		}
		if n > (1<<62)/10 {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	if neg {
		n = -n
	}
	return n, true
}

// buyTarget mirrors web._buy_target.
func (a *App) buyTarget(ctx context.Context, value any) string {
	if id := a.buyOfferID(ctx, value); id > 0 {
		return fmt.Sprintf("/portal/billing?offer=%d", id)
	}
	return ""
}

// ---------- profiles.get ----------

func (a *App) profileMeta(ctx context.Context, uid any) map[string]any {
	user, err := a.Store.Row(ctx, "SELECT id,username,email,lang FROM users WHERE id=?", uid)
	if err != nil || user == nil {
		return map[string]any(nil)
	}
	row, err := a.Store.Row(ctx, "SELECT * FROM user_profiles WHERE user_id=?", uid)
	if err != nil {
		return map[string]any(nil)
	}
	v := map[string]any{"display_name": "", "timezone": "UTC", "avatar_file": "", "updated_at": int64(0)}
	if row != nil {
		v = row
	}
	v["user_id"], v["username"], v["email"], v["lang"] = user["id"], user["username"], user["email"], user["lang"]
	if s := pyStr(v["display_name"]); s != "" {
		v["name"] = s
	} else {
		v["name"] = user["username"]
	}
	v["has_avatar"] = truthy(v["avatar_file"])
	return v
}

var errNotFound = errors.New("not found")
