package instanceweb

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Port of platform/app/portal_login.py (the pilot node copy; the only delta
// from the repository copy is the User-Agent string). Portal identity
// login only: never creates, activates or elevates accounts.

// LoginError carries a Chinese message template that the caller
// translates (I18n-style), as portal_identity.LoginError does.
type LoginError struct{ Msg string }

func (e LoginError) Error() string { return e.Msg }

type oauthProvider struct{ auth, token, scope string }

var oauthProviders = map[string]oauthProvider{
	"google": {"https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token", "openid email profile"},
	"github": {"https://github.com/login/oauth/authorize", "https://github.com/login/oauth/access_token", "read:user user:email"},
}

var oauthOrder = []string{"google", "github"}

func (a *App) loginValue(ctx context.Context, key, def string) string {
	if v, ok, _ := a.Store.KVGet(ctx, "portal_login_"+key); ok {
		return v
	}
	return def
}

// oauthConfig mirrors portal_login.config.
func (a *App) oauthConfig(ctx context.Context, provider string) (client, secret, callback string, err error) {
	if _, ok := oauthProviders[provider]; !ok {
		return "", "", "", LoginError{"不支持的登录方式"}
	}
	base := strings.TrimRight(a.Settings.BaseURL, "/")
	u, perr := url.Parse(base)
	if perr != nil || u.Scheme != "https" || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", "", "", LoginError{"第三方登录需要固定 HTTPS 站点地址"}
	}
	env := a.Settings.OAuthClient[provider]
	client = strings.TrimSpace(a.loginValue(ctx, provider+"_client_id", env[0]))
	secret = strings.TrimSpace(a.loginValue(ctx, provider+"_client_secret", env[1]))
	if a.loginValue(ctx, provider+"_enabled", "1") != "1" {
		return "", "", "", LoginError{"此登录方式尚未启用"}
	}
	if client == "" || secret == "" {
		return "", "", "", LoginError{"此登录方式尚未配置"}
	}
	return client, secret, base + "/portal/oauth/" + provider + "/callback", nil
}

// oauthAvailable mirrors portal_login.available.
func (a *App) oauthAvailable(ctx context.Context) []any {
	out := []any{}
	for _, p := range oauthOrder {
		if _, _, _, err := a.oauthConfig(ctx, p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// registrationEnabled is public_settings()["registration_enabled"].
func (a *App) registrationEnabled(ctx context.Context) bool {
	return a.loginValue(ctx, "registration_enabled", "") == "1"
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// tokenURLSafe mirrors secrets.token_urlsafe(n).
func tokenURLSafe(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

const oauthStateDDL = `CREATE TABLE IF NOT EXISTS portal_oauth_states (
      state_hash TEXT PRIMARY KEY, provider TEXT NOT NULL,
      browser_hash TEXT NOT NULL, verifier TEXT NOT NULL,
      nonce TEXT NOT NULL, expires_at INTEGER NOT NULL)`

// oauthBegin mirrors portal_login.begin: returns the provider URL and the
// browser-binding secret for the apl_oauth_browser cookie.
func (a *App) oauthBegin(ctx context.Context, provider string) (string, string, error) {
	client, _, callback, err := a.oauthConfig(ctx, provider)
	if err != nil {
		return "", "", err
	}
	state, browser, verifier, nonce := a.Token(32), a.Token(32), a.Token(32), a.Token(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	now := a.Now().Unix()
	err = a.Store.withTx(ctx, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, oauthStateDDL); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, "DELETE FROM portal_oauth_states WHERE expires_at<=?", now); err != nil {
			return err
		}
		row, err := connRow(ctx, c, "SELECT COUNT(*) AS n FROM portal_oauth_states")
		if err != nil {
			return err
		}
		if n, _ := toInt64(row["n"]); n >= 1024 {
			return LoginError{"请稍后重试"}
		}
		_, err = c.ExecContext(ctx, "INSERT INTO portal_oauth_states VALUES (?,?,?,?,?,?)",
			sha256hex(state), provider, sha256hex(browser), verifier, nonce, now+600)
		return err
	})
	if err != nil {
		return "", "", err
	}
	// urlencode(dict) keeps insertion order in Python; url.Values sorts,
	// so the query is assembled by hand in Python's order.
	pairs := [][2]string{{"client_id", client}, {"redirect_uri", callback}, {"response_type", "code"},
		{"scope", oauthProviders[provider].scope}, {"state", state}, {"code_challenge", challenge},
		{"code_challenge_method", "S256"}}
	if provider == "google" {
		pairs = append(pairs, [2]string{"nonce", nonce})
	}
	return oauthProviders[provider].auth + "?" + pyURLEncode(pairs), browser, nil
}

// pyURLEncode mirrors urllib.parse.urlencode (quote_plus, safe="").
func pyURLEncode(pairs [][2]string) string {
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = url.QueryEscape(p[0]) + "=" + url.QueryEscape(p[1])
	}
	return strings.Join(parts, "&")
}

// oauthConsume mirrors portal_login.consume.
func (a *App) oauthConsume(ctx context.Context, provider, state, browser string) (map[string]any, error) {
	expired := LoginError{"登录请求已失效，请重新开始"}
	if state == "" || browser == "" || len(state) > 256 || len(browser) > 256 {
		return nil, expired
	}
	var saved map[string]any
	err := a.Store.withTx(ctx, func(c *sql.Conn) error {
		if _, err := c.ExecContext(ctx, oauthStateDDL); err != nil {
			return err
		}
		row, err := connRow(ctx, c, "SELECT * FROM portal_oauth_states WHERE state_hash=?", sha256hex(state))
		if err != nil {
			return err
		}
		exp, _ := toInt64(row["expires_at"])
		if row == nil || pyStr(row["provider"]) != provider || pyStr(row["browser_hash"]) != sha256hex(browser) ||
			exp <= a.Now().Unix() {
			return expired
		}
		if _, err := c.ExecContext(ctx, "DELETE FROM portal_oauth_states WHERE state_hash=?", sha256hex(state)); err != nil {
			return err
		}
		saved = row
		return nil
	})
	return saved, err
}

// oauthJSON mirrors portal_login._json: no redirects, 15 s, 1 MiB cap,
// any failure is one generic LoginError.
func (a *App) oauthJSON(ctx context.Context, endpoint string, data [][2]string, token string) (any, error) {
	fail := LoginError{"第三方登录验证失败，请重新尝试"}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	method, body := http.MethodGet, io.Reader(nil)
	if data != nil {
		method, body = http.MethodPost, strings.NewReader(pyURLEncode(data))
	}
	req, err := http.NewRequestWithContext(cctx, method, endpoint, body)
	if err != nil {
		return nil, fail
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "OpenWises-Portal-Login")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if data != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	client := *a.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, fail
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// urllib raises HTTPError for >= 400 and leaves 3xx unfollowed
		// (NoRedirect returns None -> HTTPError as well).
		return nil, fail
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1048577))
	if err != nil || len(raw) > 1048576 {
		return nil, fail
	}
	v, err := parsePyJSON(raw)
	if err != nil {
		return nil, fail
	}
	return v, nil
}

// existingUser mirrors portal_login.existing_user.
func (a *App) existingUser(ctx context.Context, email any) (map[string]any, error) {
	s, ok := email.(string)
	if !ok || len([]rune(s)) > 254 || strings.Count(s, "@") != 1 {
		return nil, LoginError{"未找到可登录账户，请联系管理员"}
	}
	rows, err := a.Store.Rows(ctx, "SELECT * FROM users WHERE lower(trim(email))=? AND status!='invited'",
		pyLower(strings.TrimSpace(s)))
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 || !truthy(rows[0]["password_hash"]) {
		return nil, LoginError{"未找到唯一的已开通账户，请联系管理员"}
	}
	return rows[0], nil
}

func omStr(v any, k string) any {
	if m, ok := v.(*OMap); ok {
		return m.Value(k)
	}
	return nil
}

// oauthFinish mirrors portal_login.finish.
func (a *App) oauthFinish(ctx context.Context, provider, code, state, browser string, codeSet bool) (map[string]any, error) {
	client, secret, callback, err := a.oauthConfig(ctx, provider)
	if err != nil {
		return nil, err
	}
	saved, err := a.oauthConsume(ctx, provider, state, browser)
	if err != nil {
		return nil, err
	}
	failed := LoginError{"登录授权失败"}
	if !codeSet || code == "" || len([]rune(code)) > 4096 {
		return nil, failed
	}
	resp, err := a.oauthJSON(ctx, oauthProviders[provider].token, [][2]string{{"client_id", client},
		{"client_secret", secret}, {"redirect_uri", callback}, {"code", code},
		{"code_verifier", pyStr(saved["verifier"])}, {"grant_type", "authorization_code"}}, "")
	if err != nil {
		return nil, err
	}
	token, _ := omStr(resp, "access_token").(string)
	if token == "" || len([]rune(token)) > 16384 {
		return nil, failed
	}
	var email any
	if provider == "google" {
		idt, _ := omStr(resp, "id_token").(string)
		if idt == "" {
			return nil, failed
		}
		info, err := a.oauthJSON(ctx, "https://oauth2.googleapis.com/tokeninfo?"+pyURLEncode([][2]string{{"id_token", idt}}), nil, "")
		if err != nil {
			return nil, err
		}
		im, ok := info.(*OMap)
		if !ok {
			// info.get on a non-dict raises AttributeError in Python (a 500).
			return nil, errors.New("tokeninfo: not an object")
		}
		iss := im.Value("iss")
		if !pyEq(im.Value("aud"), client) || !(pyEq(iss, "accounts.google.com") || pyEq(iss, "https://accounts.google.com")) ||
			!pyEq(im.Value("nonce"), saved["nonce"]) || strings.ToLower(pyStrRepr(im.Value("email_verified"))) != "true" {
			return nil, LoginError{"邮箱尚未通过第三方验证"}
		}
		exp, ok := pyIntOf(im.Value("exp"))
		if _, present := im.Get("exp"); !present {
			exp, ok = 0, true
		}
		if !ok {
			return nil, LoginError{"登录授权已失效"}
		}
		if exp <= a.Now().Unix() {
			return nil, LoginError{"登录授权已失效"}
		}
		email = im.Value("email")
	} else {
		info, err := a.oauthJSON(ctx, "https://api.github.com/user/emails", nil, token)
		if err != nil {
			return nil, err
		}
		var emails []string
		if list, ok := info.([]any); ok {
			for _, x := range list {
				m, ok := x.(*OMap)
				if !ok {
					continue
				}
				e, isStr := m.Value("email").(string)
				if m.Value("primary") == true && m.Value("verified") == true && isStr {
					emails = append(emails, e)
				}
			}
		}
		if len(emails) != 1 {
			return nil, LoginError{"GitHub 需要已验证的主邮箱"}
		}
		email = emails[0]
	}
	return a.existingUser(ctx, email)
}

// pyStrRepr mirrors str(x) for JSON-decoded values (str(True) == "True").
func pyStrRepr(v any) string {
	if v == nil {
		return "None"
	}
	return pyStr(v)
}

// pyIntOf mirrors int(x) for JSON-decoded values.
func pyIntOf(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case float64:
		return int64(x), true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case string:
		return pyInt(strings.TrimSpace(x))
	}
	return 0, false
}

// pyLower lower-cases like str.lower for the ASCII/Unicode range used in
// e-mail addresses.
func pyLower(s string) string { return strings.ToLower(s) }

var _ = strconv.Itoa
