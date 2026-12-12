package instanceweb

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"sync"
)

// Account flows (slice 2, area "acct"): self-service registration and
// password-recovery requests, the registration e-mail verification link,
// the user profile (details, password, avatar), user Passkeys, billing
// checkout/cancel and the payment-provider webhook, plus mailer.send.

func init() {
	registerRoutes(
		route{methods("GET"), exact("/portal/register"), (*App).acctSelfServicePage},
		route{methods("POST"), exact("/portal/register"), (*App).acctSelfServiceSubmit},
		route{methods("GET"), pattern("/portal/register/verify/{token}"), (*App).acctRegistrationVerify},
		route{methods("GET"), exact("/portal/profile"), (*App).acctProfilePage},
		route{methods("GET"), exact("/portal/profile/avatar"), (*App).acctAvatarGet},
		route{methods("POST"), exact("/portal/profile/avatar"), (*App).acctAvatarSave},
		route{methods("POST"), pattern("/portal/profile/{action}"), (*App).acctProfileSave},
		// Seats are sold only on openwises.com (owner 2026-11-13): old links
		// and forms go to this node's page on the main site.
		route{methods("GET", "POST"), exact("/portal/billing/checkout"), (*App).acctCheckoutMoved},
		route{methods("GET"), exact("/portal/billing/platform-return"), (*App).handlePlatformReturn},
		route{methods("POST"), exact("/portal/billing/cancel"), (*App).acctCancel},
		route{methods("POST"), pattern("/payments/webhook/{provider}"), (*App).acctWebhook},
	)
	newDefaultMailer = func(a *App) MailSender { return &AcctMailer{App: a} }
	appInits = append(appInits, func(a *App) {
		if a.PayTransport == nil {
			// payments.api_request: httpx.Client(trust_env=False) -- no
			// proxy from the environment, one attempt, no redirects
			// (redirects are refused by paymentprotocol's client).
			t := http.DefaultTransport.(*http.Transport).Clone()
			t.Proxy = nil
			a.PayTransport = t
		}
	})
}

// AcctHooks are the account area's injectable seams, kept per App because
// app.go is shared (see acctHooksOf). Tests replace them; nil fields use
// the production defaults.
type AcctHooks struct {
	// Background runs the forgot-password request after the response
	// (Starlette BackgroundTask). Default: a new goroutine.
	Background func(fn func())
	// RandBytes is secrets.token_bytes (Passkey challenges).
	RandBytes func(n int) []byte
	// TokenHex is secrets.token_hex (avatar file names).
	TokenHex func(n int) string
}

var (
	acctHooksMu  sync.Mutex
	acctHooksMap = map[*App]*AcctHooks{}
)

// AcctHooksOf returns the (mutable) hook set of a.
func AcctHooksOf(a *App) *AcctHooks {
	acctHooksMu.Lock()
	defer acctHooksMu.Unlock()
	h := acctHooksMap[a]
	if h == nil {
		h = &AcctHooks{}
		acctHooksMap[a] = h
	}
	return h
}

func (a *App) acctBackground(fn func()) {
	if h := AcctHooksOf(a); h.Background != nil {
		h.Background(fn)
		return
	}
	go func() {
		defer func() {
			if v := recover(); v != nil {
				a.logf("instanceweb: background task panic: %v", v)
			}
		}()
		fn()
	}()
}

func (a *App) acctRandBytes(n int) []byte {
	if h := AcctHooksOf(a); h.RandBytes != nil {
		return h.RandBytes(n)
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func (a *App) acctTokenHex(n int) string {
	if h := AcctHooksOf(a); h.TokenHex != nil {
		return h.TokenHex(n)
	}
	return hex.EncodeToString(a.acctRandBytes(n))
}

// acctJSON is JSONResponse(content, status_code) with optional headers.
func acctJSON(status int, kv ...any) *response {
	m := NewOMap()
	for i := 0; i+1 < len(kv); i += 2 {
		m.Set(kv[i].(string), kv[i+1])
	}
	return jsonResponse(status, m)
}

// acctEmpty is Response(status_code=n) with no body and no media type.
func acctEmpty(status int) *response { return newResponse(status) }
