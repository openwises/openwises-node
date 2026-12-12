package instanceweb

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"sort"
	"sync"

	"golang.org/x/crypto/bcrypt"

	"openwises/platform/internal/nodepaymentprotocol"
)

// Shared helpers for the slice-2 areas (account flows, admin core, user
// lifecycle). Area code lives in files prefixed acct_, adm_ and usr_
// and registers its routes with registerRoutes from an init function.

var routesMu sync.Mutex

// registerRoutes appends routes; call from init() in area files. Routes
// are matched in registration order after the slice-1 table.
func registerRoutes(rs ...route) {
	routesMu.Lock()
	defer routesMu.Unlock()
	routes = append(routes, rs...)
}

// I18nError mirrors I18nErrorMixin errors (UserError, AdminError,
// GatewayError, ...): a Chinese message template plus str.format params.
// Error() is the formatted Chinese text (Python str(e)); the HTTP layer
// translates Template and then applies Params (web._emsg).
type I18nError struct {
	Kind     string // "UserError", "AdminError", "GatewayError", ...
	Template string
	Params   map[string]string
}

func (e *I18nError) Error() string {
	if len(e.Params) == 0 {
		return e.Template
	}
	if s, ok := pyFormatNamed(e.Template, e.Params); ok {
		return s
	}
	return e.Template
}

// userErr builds a UserError-style I18nError.
func userErr(template string, kv ...string) *I18nError {
	return kindErr("UserError", template, kv...)
}

func kindErr(kind, template string, kv ...string) *I18nError {
	var p map[string]string
	if len(kv) > 0 {
		p = map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			p[kv[i]] = kv[i+1]
		}
	}
	return &I18nError{Kind: kind, Template: template, Params: p}
}

// emsgI18n mirrors web._emsg for any error: I18nError template+params are
// translated, other errors translate their message.
func (a *App) emsgAny(r *http.Request, err error) string {
	var ie *I18nError
	if errors.As(err, &ie) {
		return a.trp(r, ie.Template, ie.Params)
	}
	return a.tr(r, err.Error())
}

// trf mirrors web.tr(request, template, **kwargs).
func (a *App) trf(r *http.Request, key string, kv ...string) string {
	p := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		p[kv[i]] = kv[i+1]
	}
	return a.trp(r, key, p)
}

// needAdmin mirrors web._need_admin. resp is non-nil when the caller must
// return it (the sign-in redirect).
func (a *App) needAdmin(r *http.Request) (*OMap, *response) {
	s := a.admin(r)
	if s == nil {
		return nil, redirectResponse("/admin/login", 303)
	}
	// No node passwords (owner 2026-11-12): a session from the retired
	// initial-password sign-in that still had to change it is signed out.
	if truthy(s.Value("must_change")) {
		return nil, redirectResponse("/admin/login", 303)
	}
	return s, nil
}

// actorOf mirrors web._actor.
func actorOf(s *OMap) string {
	if s != nil {
		if v := s.Str("admin_user"); v != "" {
			return v
		}
	}
	return "admin"
}

// execer is satisfied by *sql.DB, *sql.Conn and *sql.Tx.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// audit mirrors db.audit.
func (a *App) audit(ctx context.Context, c execer, actor, action, target, detail string) error {
	if c == nil {
		c = a.Store.DB
	}
	_, err := c.ExecContext(ctx, "INSERT INTO audit_log (actor, action, target, detail, created_at) VALUES (?,?,?,?,?)",
		actor, action, target, detail, a.nowUnix())
	return err
}

// hashPassword mirrors users.hash_password (bcrypt.gensalt() = cost 12,
// $2b$ prefix as Python's bcrypt emits).
func hashPassword(pw string) (string, error) {
	b := []byte(pw)
	if len(b) > 72 {
		b = b[:72]
	}
	h, err := bcrypt.GenerateFromPassword(b, 12)
	if err != nil {
		return "", err
	}
	if len(h) > 3 && string(h[:4]) == "$2a$" {
		h[2] = 'b'
	}
	return string(h), nil
}

// HashPassword is replaceable in tests (cost 12 is slow).
var HashPassword = hashPassword

// MailSender mirrors mailer.send(to, subject, text, html=None) ->
// (ok, error_text). Implemented by the account area (acct_mailer.go).
type MailSender interface {
	Send(ctx context.Context, to, subject, text, html string) (bool, string)
}

// newDefaultMailer is set by the mailer port; nil keeps mail disabled.
var newDefaultMailer func(a *App) MailSender

// ---------- payments provider plumbing (payments.config / _api) ----------

// payConfig mirrors payments.config(provider).
func (a *App) payConfig(ctx context.Context, provider string) (map[string]any, error) {
	known := false
	for _, p := range payProviders {
		known = known || p == provider
	}
	if !known {
		return nil, kindErr("PaymentError", "Unsupported payment provider")
	}
	en, _ := a.payValue(ctx, provider+"_enabled")
	key, _ := a.payValue(ctx, provider+"_api_key")
	wh, _ := a.payValue(ctx, provider+"_webhook_secret")
	env, _ := a.payValue(ctx, provider+"_environment")
	return map[string]any{"enabled": en == "1", "api_key": key, "webhook_secret": wh, "test": env != "live"}, nil
}

// payAPI mirrors payments._api: one provider request through
// paymentprotocol with a.PayTransport (tests inject a mock; production
// uses the default transport).
func (a *App) payAPI(ctx context.Context, provider, method, path string, data paymentprotocol.Object, idempotency string) (paymentprotocol.Object, error) {
	cfg, err := a.payConfig(ctx, provider)
	if err != nil {
		return nil, err
	}
	return paymentprotocol.APIRequest(provider, method, path, paymentprotocol.NewConfig(cfg), data, idempotency, a.PayTransport)
}

// isPaymentError reports Python PaymentError semantics for both local
// I18nError{Kind:"PaymentError"} and paymentprotocol source errors.
func isPaymentError(err error) bool {
	var ie *I18nError
	if errors.As(err, &ie) {
		return ie.Kind == "PaymentError"
	}
	var se *paymentprotocol.SourceError
	return errors.As(err, &se) && se.Kind == "PaymentError"
}

// rowsList converts rows for templates.
func rowsList(rows []map[string]any) []any { return asList(rows) }

// sortedStrings is a small helper.
func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
