package instanceweb

import (
	"context"
	"errors"
	"os"
	"sync"
	"unicode/utf8"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/modproxy"
)

// Dependencies of the moderation / review / request-log admin pages
// (area mdp: /admin/moderation*, /admin/review/{kind},
// /admin/prompt-record/{id}, /admin/requests).
//
// - prompt_audit (config/save/purge/page/text) is modproxy.PromptAudit
//   over the instance platform DB (a.Store.DB) with the platform master
//   key (the Store's AES-GCM, AAD "gateway-key": the same crypto as
//   Python crypto.py, so kv values written here are what kv_set writes).
// - gateway.request_logs is the MdpGateway seam. Unwired it fails like an
//   unreachable gateway (Python's GatewayError branch: the page shows the
//   "request log unavailable" notice, never invented rows).

// MdpGateway is gateway.request_logs(days=days) (account unset).
type MdpGateway interface {
	RequestLogs(ctx context.Context, days int64) ([]gateway.LogRow, error)
}

// errMdpGatewayUnwired is the unwired seam's GatewayError.
var errMdpGatewayUnwired = errors.New("gateway: request logs not wired")

type mdpUnwiredGateway struct{}

func (mdpUnwiredGateway) RequestLogs(context.Context, int64) ([]gateway.LogRow, error) {
	return nil, errMdpGatewayUnwired
}

// mdpClientGateway adapts *gateway.Client (its errors are all the static
// GatewayError "Gateway usage could not be verified.").
type mdpClientGateway struct{ c *gateway.Client }

func (g mdpClientGateway) RequestLogs(_ context.Context, days int64) ([]gateway.LogRow, error) {
	return g.c.RequestLogs(gateway.Int(days), "")
}

type mdpDeps struct {
	gw MdpGateway
	// envMode is os.environ.get('MODPROXY_MODE', 'shadow') of the web
	// process (prompt_audit.config's legacy fallback).
	envMode func() string
}

var (
	mdpMu       sync.Mutex
	mdpRegistry = map[*App]*mdpDeps{}
)

func mdpOf(a *App) *mdpDeps {
	mdpMu.Lock()
	defer mdpMu.Unlock()
	d := mdpRegistry[a]
	if d == nil {
		d = &mdpDeps{gw: mdpUnwiredGateway{}, envMode: mdpOSEnvMode}
		mdpRegistry[a] = d
	}
	return d
}

func mdpOSEnvMode() string {
	if v, ok := os.LookupEnv("MODPROXY_MODE"); ok {
		return v
	}
	return "shadow"
}

// MdpSetGateway wires /admin/requests to the gateway CLI client (nil:
// unwired, the page shows the unavailable notice).
func MdpSetGateway(a *App, c *gateway.Client) {
	if c == nil {
		mdpSetGateway(a, nil)
		return
	}
	mdpSetGateway(a, mdpClientGateway{c})
}

func mdpSetGateway(a *App, g MdpGateway) {
	d := mdpOf(a)
	mdpMu.Lock()
	defer mdpMu.Unlock()
	if g == nil {
		g = mdpUnwiredGateway{}
	}
	d.gw = g
}

// MdpSetEnvMode replaces the MODPROXY_MODE lookup (tests, or a service
// whose environment differs from the Python web's).
func MdpSetEnvMode(a *App, f func() string) {
	d := mdpOf(a)
	mdpMu.Lock()
	defer mdpMu.Unlock()
	if f == nil {
		f = mdpOSEnvMode
	}
	d.envMode = f
}

func (a *App) mdpGateway() MdpGateway {
	d := mdpOf(a)
	mdpMu.Lock()
	defer mdpMu.Unlock()
	return d.gw
}

// mdpCipher is crypto.encrypt/decrypt over the Store's master key, with
// decrypt's strict .decode() (invalid UTF-8 plaintext is an error).
type mdpCipher struct{ st *Store }

func (c mdpCipher) Encrypt(plain string) ([]byte, error) {
	if !utf8.ValidString(plain) {
		return nil, errors.New("crypto: plaintext not UTF-8")
	}
	return c.st.Encrypt(plain)
}

func (c mdpCipher) Decrypt(blob []byte) (string, error) {
	s, err := c.st.Decrypt(blob)
	if err != nil {
		return "", err
	}
	if !utf8.ValidString(s) {
		return "", errors.New("crypto: plaintext not UTF-8")
	}
	return s, nil
}

// mdpAudit is prompt_audit bound to this App's DB, key, env and clock.
func (a *App) mdpAudit() *modproxy.PromptAudit {
	d := mdpOf(a)
	mdpMu.Lock()
	env := d.envMode
	mdpMu.Unlock()
	return &modproxy.PromptAudit{DB: a.Store.DB, Cipher: mdpCipher{a.Store}, EnvMode: env(), Now: a.nowUnix}
}
