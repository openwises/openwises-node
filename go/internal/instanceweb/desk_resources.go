package instanceweb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/apiregion"
	"openwises/platform/internal/nodeidentity"
	"os"
)

// Optional native resources (desktop_resources.py): /desktop/v1/models,
// /desktop/v1/chat/completions and /desktop/v1/usage. They reuse the
// pairing authority (DPoP-bound access tokens) and the existing
// server-side gateway key; no route can mint a key or choose another
// account. Runtime enablement stays OFF by default
// (PLATFORM_DESKTOP_RESOURCES_ENABLED).

var deskResourcePaths = map[string]string{"models": "/desktop/v1/models", "chat": "/desktop/v1/chat/completions",
	"usage": "/desktop/v1/usage"}

const (
	deskMaxResourceBody = 256 * 1024
	deskMaxUpstreamBody = 2 * 1024 * 1024
)

// DeskLimit is one gateway.LimitUsage as /desktop/v1/usage reports it.
type DeskLimit struct {
	Period, Window string
	TokensUsed     int64
	TokensCap      *int64
	CostUsed       float64
	CostCap        *float64
	Spent          bool
}

// DeskGatewayUsage is gateway.usage(key_id, strict=True) (owner: gateway
// agent). Any error stands for gateway.GatewayError. Unwired (nil), the
// usage payload is {"available": false, "limits": null}, exactly what
// Python reports when the gateway cannot be read.
type DeskGatewayUsage interface {
	UsageStrict(ctx context.Context, keyID string) ([]DeskLimit, error)
}

// deskLoopbackTransport is the default modproxy transport: direct
// loopback HTTP (no proxy from the environment), 5 s connect timeout,
// like httpx.AsyncClient(trust_env=False, timeout=Timeout(120, connect=5)).
func deskLoopbackTransport() http.RoundTripper {
	return &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		DisableCompression: true}
}

func deskResReply(status int, body any, extra ...string) *response {
	return deskReply(status, body, extra...)
}

func (a *App) deskResource(w http.ResponseWriter, r *http.Request, op string) (*response, error) {
	ctx, err := a.deskAvailable()
	if err != nil {
		return nil, err
	}
	if ctx == nil || !a.deskResourcesEnabled() {
		return deskResReply(404, deskErrBody("not_found")), nil
	}
	resp, err := a.deskResourceInner(w, r, ctx, op)
	var pr *identity.ProofError
	var pe *identity.PairingError
	switch {
	case errors.As(err, &pr):
		extra := []string{"WWW-Authenticate", `DPoP error="` + pr.Code + `"`}
		if pr.Code == "use_dpop_nonce" {
			nonce, err := ctx.nonces.Issue(pr.Thumbprint, a.nowUnix())
			if err != nil {
				return nil, err
			}
			extra = append(extra, "DPoP-Nonce", nonce)
		}
		return deskResReply(401, deskErrBody(pr.Code), extra...), nil
	case errors.As(err, &pe):
		return deskResReply(pe.Status, deskErrBody(pe.Code)), nil
	case err != nil:
		// No request body, token, upstream text or error is logged/echoed.
		return deskResReply(503, deskErrBody("service_unavailable")), nil
	}
	return resp, nil
}

func (a *App) deskResourceInner(w http.ResponseWriter, r *http.Request, ctx *deskCtx, op string) (*response, error) {
	store := ctx.store
	if err := store.Limit("resource", clientIP(r)); err != nil {
		return nil, err
	}
	dpop := r.Header.Values("Dpop")
	if r.URL.RawQuery != "" || len(dpop) != 1 {
		return nil, deskPairingErr("invalid_request", 400)
	}
	access, err := deskAccessToken(r)
	if err != nil {
		return nil, err
	}
	proof, err := identity.Verify(dpop[0], r.Method, store.Origin+deskResourcePaths[op], a.nowUnix(), ctx.nonces, &access)
	if err != nil {
		return nil, err
	}
	scope := "ai:chat"
	if op == "usage" {
		scope = "billing"
	}
	value, err := store.Authorize(access, proof, scope, false)
	if err != nil {
		return nil, err
	}
	raw, tooLarge, err := deskReadBody(r, deskMaxResourceBody)
	if err != nil {
		return nil, err
	}
	if tooLarge {
		return nil, deskPairingErr("invalid_request", 413)
	}
	if op == "chat" {
		if strings.ToLower(deskMediaType(r)) != "application/json" {
			return nil, deskPairingErr("invalid_request", 400)
		}
		payload, err := deskChatPayload(raw)
		if err != nil {
			return nil, err
		}
		// Claude only where Anthropic supports it (owner 2026-11-14).
		if strings.HasPrefix(strings.ToLower(payload.Str("model")), "claude") && !apiregion.FromEnv(os.Getenv).Allowed(r.Header.Get("Cf-Ipcountry")) {
			m := NewOMap()
			m.Set("error", "region_not_supported")
			m.Set("message", apiregion.Refusal(false)+" / "+apiregion.Refusal(true))
			return deskResReply(http.StatusUnavailableForLegalReasons, m), nil
		}
		return a.deskForward(w, r, value, "chat", payload)
	}
	if len(raw) > 0 {
		return nil, deskPairingErr("invalid_request", 400)
	}
	if op == "usage" {
		payload, err := a.deskUsage(r.Context(), value)
		if err != nil {
			return nil, err
		}
		m := NewOMap()
		m.Set("site", store.Origin)
		m.Set("site_id", store.SiteID)
		m.Set("subject", value.Subject)
		m.Set("usage", payload)
		return deskResReply(200, m), nil
	}
	return a.deskForward(w, r, value, "models", nil)
}

// deskUsage mirrors PlatformBackend.usage.
func (a *App) deskUsage(ctx context.Context, value *identity.Authorized) (*OMap, error) {
	unavailable := NewOMap()
	unavailable.Set("available", false)
	unavailable.Set("limits", nil)
	row, err := a.Store.Row(ctx, "SELECT key_id FROM gateway_keys WHERE user_id=?", value.UserID)
	if err != nil {
		return nil, err
	}
	if row == nil || !truthy(row["key_id"]) {
		return unavailable, nil
	}
	gw := a.desk().gateway
	if gw == nil {
		return unavailable, nil
	}
	limits, err := gw.UsageStrict(ctx, pyStr(row["key_id"]))
	if err != nil {
		return unavailable, nil
	}
	list := make([]any, 0, len(limits))
	for _, v := range limits {
		m := NewOMap()
		m.Set("period", v.Period)
		m.Set("window", v.Window)
		if v.TokensCap != nil || v.TokensUsed != 0 {
			m.Set("tokens_used", v.TokensUsed)
		} else {
			m.Set("tokens_used", nil)
		}
		m.Set("tokens_cap", deskIntPtr(v.TokensCap))
		if v.CostCap != nil || v.CostUsed != 0 {
			m.Set("cost_used", v.CostUsed)
		} else {
			m.Set("cost_used", nil)
		}
		m.Set("cost_cap", deskFloatPtr(v.CostCap))
		m.Set("spent", v.Spent)
		list = append(list, m)
	}
	out := NewOMap()
	out.Set("available", true)
	out.Set("limits", list)
	return out, nil
}

func deskIntPtr(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func deskFloatPtr(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

// deskModproxyPort mirrors int(os.environ.get("PLATFORM_DESKTOP_MODPROXY_PORT", "3426")):
// operators may move the local moderation listener, never its host, and
// never onto the unmoderated gateway port 3425.
func (a *App) deskModproxyPort() (int, error) {
	// An empty value counts as unset (Python's int("") would refuse it).
	raw := a.deskEnv("PLATFORM_DESKTOP_MODPROXY_PORT")
	if raw == "" {
		raw = "3426"
	}
	n, valid := pyInt(strings.TrimSpace(raw))
	if !valid {
		return 0, fmt.Errorf("invalid modproxy port")
	}
	if n < 1 || n > 65535 || n == 3425 {
		return 0, fmt.Errorf("moderated listener required")
	}
	return int(n), nil
}

// deskForward mirrors PlatformBackend.forward: the existing key stays
// server side and only the loopback moderation API is called.
func (a *App) deskForward(w http.ResponseWriter, r *http.Request, value *identity.Authorized, op string, payload *OMap) (*response, error) {
	ctx := r.Context()
	var model *string
	if payload != nil {
		m := payload.Str("model")
		model = &m
	}
	secret, err := a.deskCredential(ctx, value, model)
	switch {
	case errors.Is(err, errDeskModelDenied):
		return deskResReply(403, deskErrBody("model_not_allowed")), nil
	case errors.Is(err, errDeskAccessDenied):
		return deskResReply(403, deskErrBody("insufficient_entitlement")), nil
	case err != nil:
		return nil, err
	}
	port, err := a.deskModproxyPort()
	if err != nil {
		return nil, err
	}
	origin := identity.CanonicalHTTPSOrigin(a.Settings.BaseURL)
	if origin == "" {
		return nil, errors.New("configured site origin required")
	}
	host := strings.TrimPrefix(origin, "https://")
	path, method := "/v1/chat/completions", http.MethodPost
	var body io.Reader
	if op == "models" {
		path, method = "/v1/models", http.MethodGet
	} else {
		raw, err := pyJSON(payload, false)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	req, err := http.NewRequestWithContext(reqCtx, method, "http://127.0.0.1:"+strconv.Itoa(port)+path, body)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Host = host
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Transport: a.desk().modproxy,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	up, err := client.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	streaming := false
	defer func() {
		if !streaming {
			up.Body.Close()
			cancel()
		}
	}()
	if up.StatusCode != 200 {
		status := up.StatusCode
		if status != 400 && status != 401 && status != 403 && status != 429 {
			return deskResReply(503, deskErrBody("service_unavailable")), nil
		}
		return deskResReply(status, deskErrBody("gateway_request_denied")), nil
	}
	media := strings.ToLower(strings.TrimSpace(strings.SplitN(up.Header.Get("Content-Type"), ";", 2)[0]))
	if op == "models" {
		raw, err := deskBoundedRead(up.Body)
		if err != nil {
			return nil, err
		}
		data, err := parsePyJSON(raw)
		if err != nil {
			return nil, err
		}
		dm, ok := data.(*OMap)
		if !ok {
			return nil, errors.New("models: not an object")
		}
		items, ok := dm.Value("data").([]any)
		if !ok {
			return nil, errors.New("models: data is not a list")
		}
		plan, err := a.Store.Row(ctx, "SELECT p.models FROM plans p JOIN users u ON u.plan_id=p.id WHERE u.id=?", value.UserID)
		if err != nil {
			return nil, err
		}
		if plan == nil {
			return nil, errors.New("models: no plan")
		}
		models := []any{}
		for _, it := range items {
			im, ok := it.(*OMap)
			if !ok {
				continue
			}
			id, ok := im.Value("id").(string)
			if !ok {
				continue
			}
			allowed, err := deskModelAllowed(plan["models"], id)
			if err != nil {
				return nil, err
			}
			if allowed {
				m := NewOMap()
				m.Set("id", id)
				m.Set("object", "model")
				models = append(models, m)
			}
		}
		out := NewOMap()
		out.Set("object", "list")
		out.Set("data", models)
		return deskResReply(200, out), nil
	}
	if v, _ := payload.Get("stream"); v == true {
		if media != "text/event-stream" {
			return nil, errors.New("chat: stream media")
		}
		streaming = true
		head := newResponse(200)
		head.header.Set("Content-Type", "text/event-stream; charset=utf-8")
		head.header.Set("Cache-Control", "no-store")
		head.header.Set("Pragma", "no-cache")
		head.header.Set("X-Accel-Buffering", "no")
		a.securityHeaders(r, head)
		a.deskStream(w, head, up, cancel)
		return nil, nil
	}
	if media != "application/json" {
		return nil, errors.New("chat: media")
	}
	raw, err := deskBoundedRead(up.Body)
	if err != nil {
		return nil, err
	}
	data, err := parsePyJSON(raw)
	if err != nil {
		return nil, err
	}
	return deskResReply(200, data), nil
}

// deskStream relays the upstream event stream (StreamingResponse): headers
// first, then every chunk as it arrives.
func (a *App) deskStream(w http.ResponseWriter, head *response, up *http.Response, cancel context.CancelFunc) {
	defer cancel()
	defer up.Body.Close()
	h := w.Header()
	for k, vs := range head.header {
		h[k] = vs
	}
	for _, c := range head.cookies {
		h.Add("Set-Cookie", c)
	}
	w.WriteHeader(head.status)
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := up.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func deskBoundedRead(rd io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(rd, deskMaxUpstreamBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > deskMaxUpstreamBody {
		return nil, errors.New("gateway response too large")
	}
	return raw, nil
}
