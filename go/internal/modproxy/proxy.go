// Package modproxy is the Go port of platform/app/modproxy.py (the
// content-moderation proxy in front of the gateway), moderation.py and
// prompt_audit.py, from the live pilot node lineage (modproxy.py md5 8bd5f37f).
//
// The proxy authenticates every API request against the platform DB through
// internal/aiaccess (fail closed), authorizes the requested model from the
// same fresh plan snapshot, optionally scans chat-shaped bodies (fail open),
// enforces the per-user in-flight cap, and streams everything else to the
// gateway, the platform web app or a user's IDE instance. Behaviour is
// replayed against fixtures generated from the Python implementation
// (go/fixtures/generate_modproxy_golden.py).
//
// Deliberate divergences from the Python process (documented, tested):
//   - No upstream cookie jar. The source's module-level httpx.AsyncClient
//     keeps one shared jar, so a Set-Cookie from the gateway or the platform
//     is replayed on later cookie-less requests of other callers; fixtures
//     are generated with that jar disabled.
//   - No User-Agent is invented when the client sent none (httpx adds
//     "python-httpx/0.28.1"); Accept and Accept-Encoding defaults are kept.
//   - The WebSocket bridge relays the handshake and frames end to end
//     instead of re-terminating both sides (see ws.go).
//   - net/http rejects malformed request targets (e.g. "%zz") with 400
//     before the handler; uvicorn passes them through.
//   - The JSON nesting limit (9990) approximates CPython's C-stack-dependent
//     RecursionError threshold (9994-9998 in the reference interpreter).
package modproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/aiaccess"
	"openwises/platform/internal/codexmodels"
	"openwises/platform/internal/metering"
)

// MaxScanBody is MAX_SCAN_BODY.

// ServiceName is reported on the root document of the public entry. The Python
// proxy answered with the legacy brand name; the Go entry uses the OpenWises name.
const ServiceName = "openwises"

const MaxScanBody = 512 * 1024

// MaxAPIBody is the 64 MiB public-API body cap.
const MaxAPIBody = 64 * 1024 * 1024

var (
	scanPaths = map[string]bool{"/v1/chat/completions": true, "/v1/messages": true, "/v1/responses": true,
		"/v1/completions": true}
	modelJSONPaths = map[string]bool{"/v1/chat/completions": true, "/v1/messages": true, "/v1/responses": true,
		"/v1/completions": true, "/v1/embeddings": true, "/v1/images/generations": true, "/v1/rerank": true,
		"/v1/audio/speech": true}
	modelListPaths = map[string]bool{"/v1/models": true, "/v1beta/models": true}
	geminiRoute    = regexp.MustCompile(`^/v1beta/models/([A-Za-z0-9][A-Za-z0-9_.-]{0,199}):(generateContent|streamGenerateContent|embedContent|batchEmbedContents)$`)
	geminiName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$`)
	// PublicPrefixes is PUBLIC_PREFIXES.
	PublicPrefixes = []string{"/v1/models", "/v1/chat/", "/v1/messages", "/v1/responses", "/v1/completions",
		"/v1/embeddings", "/v1/images/", "/v1/audio/", "/v1/videos", "/v1/rerank", "/v1beta/"}
	hop = map[string]bool{"host": true, "content-length": true, "connection": true, "transfer-encoding": true,
		"keep-alive": true, "proxy-connection": true, "te": true, "trailer": true, "upgrade": true,
		"x-forwarded-for": true, "x-forwarded-host": true, "x-forwarded-proto": true, "x-forwarded-port": true,
		"x-real-ip": true, "forwarded": true, "via": true, "true-client-ip": true, "cdn-loop": true,
		"cf-connecting-ip": true, "cf-connecting-ipv6": true, "cf-ipcountry": true, "cf-visitor": true,
		"cf-ray": true, "cf-worker": true}
	routeMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
		"OPTIONS": true, "HEAD": true}
)

// upstreamNames are the white-label scrubbed spellings of the gateway
// program's name (lower case): an upstream body or header naming it is not
// passed to clients.
var upstreamNames = []string{"openwises-gateway", "openwises gateway", "openwises_gateway"}

// namesUpstream reports whether s names the gateway program.
// gatewayBusyMessage: the OpenWises gateway's own 429 text (node busy /
// owner reserve), which names no upstream and tells the buyer when
// capacity returns.
func gatewayBusyMessage(s string) bool {
	return !namesUpstream(s) && (strings.Contains(s, "The node is busy; capacity returns at") || strings.Contains(s, "Owner use paused: the rest is kept for paid seats"))
}

func namesUpstream(s string) bool {
	low := strings.ToLower(s)
	for _, n := range upstreamNames {
		if strings.Contains(low, n) {
			return true
		}
	}
	return false
}

// apiNamespace reports whether a decoded request path is, or resolves into,
// the API namespace (/v1, /v1beta).
func apiNamespace(p string) bool {
	for _, q := range []string{p, path.Clean("/" + p)} {
		if q == "/v1" || q == "/v1beta" || strings.HasPrefix(q, "/v1/") || strings.HasPrefix(q, "/v1beta/") {
			return true
		}
	}
	return false
}

// requestPath is the path of the request target as the client sent it.
func requestPath(r *http.Request) string {
	t := r.RequestURI
	if t == "" || !strings.HasPrefix(t, "/") {
		return r.URL.EscapedPath()
	}
	p, _, _ := strings.Cut(t, "?")
	return p
}

// CleanPath reports whether raw is a plain, normalized absolute path:
// no encoded "/", "\", "%" or NUL, no dot or empty segments after decoding,
// no backslash or control byte. A single trailing slash is allowed.
func CleanPath(raw string) bool {
	if !strings.HasPrefix(raw, "/") || len(raw) > 2048 {
		return false
	}
	low := strings.ToLower(raw)
	for _, bad := range []string{"%2f", "%5c", "%25", "%00"} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	dec, err := url.PathUnescape(raw)
	if err != nil {
		return false
	}
	for i := 0; i < len(dec); i++ {
		if c := dec[i]; c < 0x20 || c == 0x7f || c == '\\' {
			return false
		}
	}
	trimmed := dec
	if len(trimmed) > 1 {
		trimmed = strings.TrimSuffix(trimmed, "/")
	}
	return path.Clean(dec) == trimmed
}

func hasPublicPrefix(p string) bool {
	for _, pre := range PublicPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// Proxy is the modproxy ASGI app as an http.Handler.
type Proxy struct {
	// active counts proxied requests in flight, streams included (node
	// 1.0.40). Only the service account and root read it, on the admin
	// socket (cmd/modproxy, MODPROXY_ADMIN_SOCKET): a node update restarts
	// the proxy and the gateway only when no seat stream would break
	// (install-node.sh wait_streams_idle). Seats never see it.
	active atomic.Int64
	cfg    Config
	db     *sql.DB
	cipher Cipher
	client *http.Client
	audit  *PromptAudit
	// Scan is scan_payload (replaceable by tests, like the source's
	// monkeypatched scan_payload).
	Scan func(any) (Verdict, error)
	// Now is the clock (time.time()).
	Now func() time.Time
	// Logf receives the source's stderr diagnostics.
	Logf func(format string, args ...any)

	// Meter is the dollar meter (Q34); nil meters nothing.
	Meter *metering.Meter
	// PeerAccount names the local account owning a connecting socket
	// (workspace-only access); ProcPeerAccount by default.
	PeerAccount func(remote, local netip.AddrPort) (string, bool)

	wsMu    sync.Mutex
	wsMode  string
	wsAt    float64
	origins originCounter

	keysMu sync.Mutex
	keys   map[string]int64
	// ended: keys of users whose plan ended (status expired), so the
	// refusal can say so (seat_expiry.go).
	ended    map[string]int64
	keysAt   float64
	Inflight *Inflight

	effMu sync.Mutex
	eff   effective

	// seatErr: the latest refused/failed API call per account (seat_error.go)
	seatErr seatErrors

	// codex: which ChatGPT-login Codex models the upstream accepts (codex_support.go)
	codex codexSupport
}

type effective struct {
	mode        string
	block, flag *big.Int
	at          float64
}

// Options configures New.
type Options struct {
	// Client sends upstream requests; nil uses NewUpstreamClient().
	Client *http.Client
	Now    func() time.Time
	Logf   func(format string, args ...any)
	// Meter meters LLM spend per user (nil: off, the historical behaviour).
	Meter *metering.Meter
}

// NewUpstreamClient is the source's httpx.AsyncClient(timeout=Timeout(600,
// connect=10), trust_env=False): no environment proxy, no transparent
// decompression (raw bytes are relayed), no cookie jar.
func NewUpstreamClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			DisableCompression:    true,
			ResponseHeaderTimeout: 600 * time.Second,
			MaxIdleConnsPerHost:   64,
			IdleConnTimeout:       90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// New builds the proxy over the platform DB and master-key cipher.
func New(cfg Config, db *sql.DB, c Cipher, opt Options) *Proxy {
	p := &Proxy{cfg: cfg, db: db, cipher: c, client: opt.Client, Now: opt.Now, Logf: opt.Logf,
		Inflight: NewInflight(), keys: map[string]int64{}, Meter: opt.Meter}
	if p.client == nil {
		p.client = NewUpstreamClient()
	}
	if p.Now == nil {
		p.Now = time.Now
	}
	if p.Logf == nil {
		p.Logf = func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
	}
	p.Scan = ScanPayload
	p.PeerAccount = ProcPeerAccount
	p.eff = effective{mode: cfg.Mode, block: cfg.Block, flag: cfg.Flag}
	p.audit = &PromptAudit{DB: db, Cipher: c, EnvMode: cfg.RawMode, Now: p.nowTS}
	return p
}

// Audit exposes the prompt_audit port for the admin pages.
func (p *Proxy) Audit() *PromptAudit { return p.audit }

func (p *Proxy) nowTS() int64 { return p.Now().Unix() }

func (p *Proxy) nowF() float64 { return float64(p.Now().UnixNano()) / 1e9 }

// Startup is the startup hook: _ensure_schema() + prompt_audit.init();
// failures are logged and not fatal, as in the source.
func (p *Proxy) Startup(ctx context.Context) {
	if _, err := p.db.ExecContext(ctx, ModerationSchema); err != nil {
		p.Logf("modproxy: schema init failed: %v", err)
		return
	}
	if err := p.audit.Init(ctx); err != nil {
		p.Logf("modproxy: schema init failed: %v", err)
	}
}

// ResetKVCache forces the next _effective() call to re-read kv_store.
func (p *Proxy) ResetKVCache() { p.effMu.Lock(); p.eff.at = 0; p.effMu.Unlock() }

// Effective is _effective(): kv_store overrides over the environment,
// refreshed after KVTTL seconds; partial updates persist on a read error.
func (p *Proxy) Effective(ctx context.Context) Legacy {
	p.effMu.Lock()
	defer p.effMu.Unlock()
	if p.nowF()-p.eff.at > p.cfg.KVTTL {
		kv := KV{DB: p.db, Cipher: p.cipher}
		err := func() error {
			mode, _, err := kv.Get(ctx, "mod_mode")
			if err != nil {
				return err
			}
			if mode == "shadow" || mode == "enforce" {
				p.eff.mode = mode
			}
			for _, f := range []struct {
				key string
				dst **big.Int
			}{{"mod_block_score", &p.eff.block}, {"mod_flag_score", &p.eff.flag}} {
				raw, _, err := kv.Get(ctx, f.key)
				if err != nil {
					return err
				}
				if raw != "" && PyIsDigit(raw) {
					v, err := PyInt(raw)
					if err != nil {
						return fmt.Errorf("invalid literal for int() with base 10: %q", raw)
					}
					*f.dst = v
				}
			}
			return nil
		}()
		if err != nil {
			p.Logf("modproxy: kv read failed: %v", err)
		}
		p.eff.at = p.nowF()
	}
	return Legacy{Mode: p.eff.mode, Flag: p.eff.flag, Block: p.eff.block}
}

// ---------------------------------------------------------------- key index

const (
	keySQL = "SELECT g.user_id, g.secret_enc, u.concurrency AS u_conc, p.concurrency AS p_conc" +
		" FROM gateway_keys g JOIN users u ON u.id = g.user_id LEFT JOIN plans p ON p.id = u.plan_id" +
		" WHERE u.status = 'active'"
	keySQLFallback = "SELECT g.user_id, g.secret_enc FROM gateway_keys g JOIN users u ON u.id = g.user_id" +
		" WHERE u.status = 'active'"
)

func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// lookup is _KeyIndex.lookup: (user_id or 0, fingerprint). The map is an
// identity hint only; it is rebuilt after 60 s and never reused after a
// failed rebuild (aiaccess.ErrUnavailable).
func (p *Proxy) lookup(ctx context.Context, presented string) (int64, string, error) {
	if presented == "" {
		return 0, "", nil
	}
	fp := sha256hex([]byte(presented))
	p.keysMu.Lock()
	defer p.keysMu.Unlock()
	if p.nowF()-p.keysAt > 60 {
		if err := p.rebuild(ctx); err != nil {
			return 0, "", aiaccess.ErrUnavailable
		}
	}
	return p.keys[fp], fp[:12], nil
}

func (p *Proxy) rebuild(ctx context.Context) error {
	rows, err := p.db.QueryContext(ctx, keySQL)
	if err != nil {
		rows, err = p.db.QueryContext(ctx, keySQLFallback)
		if err != nil {
			return err
		}
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return err
	}
	fresh := map[string]int64{}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		for _, v := range vals {
			if s, ok := v.(string); ok && !utf8.ValidString(s) {
				return errors.New("text decode")
			}
		}
		uid, ok := vals[0].(int64)
		if !ok {
			continue
		}
		blob, ok := vals[1].([]byte)
		if !ok || p.cipher == nil {
			continue
		}
		secret, err := p.cipher.Decrypt(blob)
		if err != nil {
			continue
		}
		fresh[sha256hex([]byte(secret))] = uid
	}
	if err := rows.Err(); err != nil {
		return err
	}
	p.keys = fresh
	p.ended = p.endedKeys(ctx)
	p.keysAt = p.nowF()
	return nil
}

// endedKeys indexes the keys of expired users (best effort: an error
// only loses the clearer message).
func (p *Proxy) endedKeys(ctx context.Context) map[string]int64 {
	out := map[string]int64{}
	if p.cipher == nil {
		return out
	}
	rows, err := p.db.QueryContext(ctx, "SELECT g.user_id, g.secret_enc FROM gateway_keys g JOIN users u ON u.id = g.user_id WHERE u.status = 'expired'")
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var uid int64
		var blob []byte
		if rows.Scan(&uid, &blob) != nil {
			continue
		}
		if secret, err := p.cipher.Decrypt(blob); err == nil && secret != "" {
			out[sha256hex([]byte(secret))] = uid
		}
	}
	return out
}

// Plan-ended refusals (owner 2026-11-12).
const (
	PlanExpiredMessage = "套餐已到期，请续费 / Your plan has expired, please renew"
	// PlanRefundedMessage: the seat was revoked with a refund (users.reason
	// refunded); PlanEndedMessage: revoked without one (reason revoked, e.g.
	// an administrator's 立即结束). Node 1.0.27: never the old combined line.
	PlanRefundedMessage = "订阅已退款，服务已停止 / This subscription was refunded; the service has stopped"
	PlanEndedMessage    = "订阅已结束，服务已停止 / This subscription has ended; the service has stopped"
)

// planEnded writes the 403 for a key whose plan ended and reports
// whether it did: an expired user's key, or an active user past the
// access end (before the cutoff pass marks it).
func (p *Proxy) planEnded(w http.ResponseWriter, ctx context.Context, presented string, uid int64, err error) bool {
	if presented == "" {
		return false
	}
	var de *aiaccess.DeniedError
	if uid != 0 {
		if !errors.As(err, &de) || de.Reason != "expired" {
			return false
		}
	} else {
		p.keysMu.Lock()
		uid = p.ended[sha256hex([]byte(presented))]
		p.keysMu.Unlock()
		if uid == 0 {
			return false
		}
	}
	var reason, renew sql.NullString
	_ = p.db.QueryRowContext(ctx, "SELECT reason FROM users WHERE id=?", uid).Scan(&reason)
	_ = p.db.QueryRowContext(ctx, "SELECT value FROM kv_store WHERE key='seat_renew_url'").Scan(&renew)
	msg, typ := PlanExpiredMessage, "plan_expired"
	switch reason.String {
	case "refunded":
		msg, typ = PlanRefundedMessage, "subscription_revoked"
	case "revoked":
		msg, typ = PlanEndedMessage, "subscription_revoked"
	}
	body := `{"error":{"message":` + pyJSONString(msg) + `,"type":` + pyJSONString(typ) + `,"renew_url":` + pyJSONString(renew.String) + `}}`
	p.noteSeatError(uid, SeatErrExpired, 403, "", "")
	writeJSON(w, 403, body, hdr{"X-Should-Retry", "false"})
	return true
}

// InvalidateKeys forces the next lookup to rebuild the identity map.
func (p *Proxy) InvalidateKeys() { p.keysMu.Lock(); p.keysAt = 0; p.keysMu.Unlock() }

// ---------------------------------------------------------------- inflight

// Inflight is _Inflight: per-user in-flight mutating requests.
type Inflight struct {
	mu     sync.Mutex
	counts map[int64]int64
}

// NewInflight returns an empty tracker.
func NewInflight() *Inflight { return &Inflight{counts: map[int64]int64{}} }

// Acquire takes a slot unless cap > 0 and the user is at cap.
func (f *Inflight) Acquire(uid, cap int64) bool {
	if cap <= 0 {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.counts[uid] >= cap {
		return false
	}
	f.counts[uid]++
	return true
}

// Release returns one slot.
func (f *Inflight) Release(uid int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.counts[uid] <= 1 {
		delete(f.counts, uid)
	} else {
		f.counts[uid]--
	}
}

// Set forces a count (tests and fixture replay).
func (f *Inflight) Set(uid, n int64) { f.mu.Lock(); f.counts[uid] = n; f.mu.Unlock() }

// Snapshot copies the counts.
func (f *Inflight) Snapshot() map[int64]int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[int64]int64, len(f.counts))
	for k, v := range f.counts {
		out[k] = v
	}
	return out
}

// ---------------------------------------------------------------- helpers

// pyJSONString is json.dumps(str, ensure_ascii=False).
func pyJSONString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func errorJSON(msg, typ string) string {
	return `{"error":{"message":` + pyJSONString(msg) + `,"type":` + pyJSONString(typ) + `}}`
}

type hdr struct{ k, v string }

func writeJSON(w http.ResponseWriter, status int, body string, extra ...hdr) {
	h := w.Header()
	for _, e := range extra {
		h.Set(e.k, e.v)
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func serverError(w http.ResponseWriter) {
	h := w.Header()
	for k := range h {
		delete(h, k)
	}
	h.Set("Content-Length", "21")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = io.WriteString(w, "Internal Server Error")
}

// rawTarget returns the raw path and raw query of the request target.
func rawTarget(r *http.Request) (string, string) {
	t := r.RequestURI
	if t == "" {
		t = r.URL.RequestURI()
	}
	if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
		if u := r.URL; u != nil {
			t = u.RequestURI()
		}
	}
	path, query, _ := strings.Cut(t, "?")
	return path, query
}

// headerLast is Starlette headers.get(name): the first raw value. Go keeps
// values in order, so the first is [0].
func headerFirst(r *http.Request, name string) (string, bool) {
	if strings.EqualFold(name, "host") {
		if r.Host == "" && len(r.Header.Values("Host")) == 0 {
			return "", r.Host != ""
		}
		return r.Host, true
	}
	v := r.Header.Values(name)
	if len(v) == 0 {
		return "", false
	}
	return v[0], true
}

// presentedKey is _presented_key, returned as the UTF-8 encoding of the
// latin-1 decoded Python str.
func presentedKey(r *http.Request) string {
	auth, _ := headerFirst(r, "authorization")
	if len(auth) >= 7 && strings.EqualFold(auth[:7], "bearer ") {
		return pyStripLatin1(auth[7:])
	}
	x, _ := headerFirst(r, "x-api-key")
	return pyStripLatin1(x)
}

// ---------------------------------------------------------------- handler

type reqInfo struct {
	rawPath, rawQuery string
	scopePath         string
	stPath, stQuery   string
	queryErr          error
	host              string
}

func (p *Proxy) info(r *http.Request) reqInfo {
	var ri reqInfo
	ri.rawPath, ri.rawQuery = rawTarget(r)
	ri.scopePath = ScopePath(ri.rawPath)
	ri.stPath = StarlettePath(ri.scopePath)
	ri.stQuery, ri.queryErr = StarletteQuery(ri.rawQuery)
	h, _ := headerFirst(r, "host")
	ri.host = latin1Lower(h)
	return ri
}

// retiredIDEHostRE matches the retired cloud IDE hostnames: ide-<n>.<suffix>
// and ide-<24 hex>.<suffix>, optional port.
var retiredIDEHostRE = regexp.MustCompile(`^ide-(?:[1-9][0-9]*|[0-9a-f]{24})\.[a-z0-9.-]+(?::[0-9]+)?$`)

func isRetiredIDEHost(h string) bool { return retiredIDEHostRE.MatchString(latin1Lower(h)) }

// ServeHTTP is the FastAPI app: health route, catch-all HTTP proxy and the
// WebSocket bridge.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isWebSocketUpgrade(r) {
		// WebSockets served only the retired cloud IDE hosts.
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if h, _ := headerFirst(r, "host"); isRetiredIDEHost(h) {
		// The cloud IDE is retired (node 1.0.27): its hosts answer 404 even
		// when the node has no MODPROXY_MAIN_HOST.
		writeJSON(w, http.StatusNotFound, `{"detail":"Not Found"}`)
		return
	}
	ri := p.info(r)
	if ri.scopePath == "/__modproxy/health" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		p.health(w, r)
		return
	}
	if ri.scopePath == UsagePath && r.Method == http.MethodGet && p.Meter != nil {
		p.usage(w, r)
		return
	}
	if ri.scopePath == DiagnosticsPath && r.Method == http.MethodPost {
		p.diagnostics(w, r)
		return
	}
	p.active.Add(1)
	defer p.active.Add(-1)
	if !routeMethods[r.Method] {
		w.Header().Set("Allow", "GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, `{"detail":"Method Not Allowed"}`)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return // client went away while sending the body
	}
	if ri.queryErr != nil {
		serverError(w)
		return
	}
	pth := ri.stPath
	if len(body) > MaxAPIBody && hasPublicPrefix(pth) {
		writeJSON(w, http.StatusRequestEntityTooLarge, errorJSON("request body too large", "invalid_request_error"))
		return
	}
	if apiNamespace(pth) && !CleanPath(requestPath(r)) {
		// /v1/models/../x would pass the prefix check below and be resolved
		// to another path upstream: refuse dot/empty segments and encoded
		// separators in the API namespace, as the node relay does.
		writeJSON(w, http.StatusBadRequest, errorJSON("invalid request path", "invalid_request_error"))
		return
	}
	if p.cfg.MainHost != "" {
		h, _, _ := strings.Cut(ri.host, ":")
		if _, _, local := localPeer(r); local && hasPublicPrefix(pth) && isIPHost(ri.host) {
			// a workspace on this server calling the local endpoint by address
			h = p.cfg.MainHost
		}
		if h != "" && h != p.cfg.MainHost {
			writeJSON(w, http.StatusNotFound, errorJSON("not found", "not_found"))
			return
		}
	}
	if hasPublicPrefix(pth) {
		p.proxyAPI(w, r, ri, body)
		return
	}
	if p.cfg.PlatformURL != "" {
		cf, _ := headerFirst(r, "cf-connecting-ip")
		cip := pyStripLatin1(cf)
		if cip == "" {
			if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				cip = host
			} else {
				cip = r.RemoteAddr
			}
		}
		p.forward(w, r, ri, body, p.cfg.PlatformURL, cip, nil, false)
		return
	}
	if pth == "" || pth == "/" {
		writeJSON(w, http.StatusOK, `{"service":"`+ServiceName+`","status":"ok"}`)
		return
	}
	writeJSON(w, http.StatusNotFound, errorJSON("not found", "not_found"))
}

func (p *Proxy) health(w http.ResponseWriter, r *http.Request) {
	e := p.Effective(r.Context())
	body := `{"ok":true,"mode":` + pyJSONString(e.Mode) + `,"block":` + e.Block.String() + `,"flag":` + e.Flag.String() +
		`,"upstream":` + pyJSONString(p.cfg.Upstream) + `,"default_concurrency":` +
		strconv.FormatInt(p.cfg.DefaultConcurrency, 10) + `,"inflight_users":` +
		strconv.Itoa(len(p.Inflight.Snapshot())) + `}`
	writeJSON(w, http.StatusOK, body)
}

// Active is the number of proxied requests in flight (streams included).
func (p *Proxy) Active() int64 { return p.active.Load() }

var errInvalidModel = aiaccess.ErrInvalidModel

func geminiModelName(v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", errInvalidModel
	}
	if err := aiaccess.ValidateModel(s); err != nil {
		return "", err
	}
	s = strings.TrimPrefix(s, "models/")
	if !geminiName.MatchString(s) {
		return "", errInvalidModel
	}
	return s, nil
}

// generationPayload is _generation_payload: (model or nil, payload to scan
// or nil); any failure is InvalidModel.
func (p *Proxy) generationPayload(r *http.Request, ri reqInfo, body []byte) (*string, *Object, error) {
	if strings.ContainsAny(ri.rawPath, "%\\") {
		return nil, nil, errInvalidModel
	}
	path := ModelPath(ri.stPath)
	if r.Method != http.MethodPost {
		return nil, nil, nil
	}
	gm := geminiRoute.FindStringSubmatch(path)
	if !modelJSONPaths[path] && gm == nil {
		return nil, nil, nil
	}
	for _, k := range QueryKeys(ri.rawQuery) {
		if l := lowerPy(k); l == "model" || l == "models" {
			return nil, nil, errInvalidModel
		}
	}
	v, err := LoadsJSON(body)
	if err != nil {
		return nil, nil, errInvalidModel
	}
	payload, ok := v.(*Object)
	if !ok {
		return nil, nil, errInvalidModel
	}
	var model string
	if gm != nil {
		if model, err = geminiModelName(gm[1]); err != nil {
			return nil, nil, errInvalidModel
		}
		if bm, ok := payload.Get("model"); ok {
			n, err := geminiModelName(bm)
			if err != nil || n != model {
				return nil, nil, errInvalidModel
			}
		}
		if gm[2] == "batchEmbedContents" {
			reqs, _ := payload.Get("requests")
			list, ok := reqs.([]any)
			if !ok || len(list) < 1 || len(list) > 100 {
				return nil, nil, errInvalidModel
			}
			for _, it := range list {
				o, ok := it.(*Object)
				if !ok {
					return nil, nil, errInvalidModel
				}
				im, _ := o.Get("model")
				n, err := geminiModelName(im)
				if err != nil || n != model {
					return nil, nil, errInvalidModel
				}
			}
		}
	} else {
		mv, _ := payload.Get("model")
		s, ok := mv.(string)
		if !ok || aiaccess.ValidateModel(s) != nil {
			return nil, nil, errInvalidModel
		}
		model = s
	}
	if scanPaths[path] {
		return &model, payload, nil
	}
	return &model, nil, nil
}

func requiresUnrestricted(r *http.Request, ri reqInfo, requested *string) bool {
	if requested != nil || r.Method == http.MethodOptions {
		return false
	}
	path := ModelPath(ri.stPath)
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && modelListPaths[path] {
		return false
	}
	return true
}

func (p *Proxy) proxyAPI(w http.ResponseWriter, r *http.Request, ri reqInfo, body []byte) {
	ctx := r.Context()
	presented := presentedKey(r)
	var (
		uid   int64
		keyFP string
		model *string
		gen   *Object
		cap   int64
	)
	err := func() error {
		var err error
		uid, keyFP, err = p.lookup(ctx, presented)
		if err != nil {
			return err
		}
		if uid == 0 {
			return aiaccess.ErrAccessDenied
		}
		model, gen, err = p.generationPayload(r, ri, body)
		if err != nil {
			return err
		}
		d, err := aiaccess.AssertCurrentKey(ctx, p.db, uid, presented, model,
			requiresUnrestricted(r, ri, model), p.decrypt, p.nowTS())
		if err != nil {
			return err
		}
		cap = p.cfg.DefaultConcurrency
		if d.Concurrency != nil && *d.Concurrency != 0 {
			cap = *d.Concurrency
		}
		return nil
	}()
	switch {
	case err == nil:
	case errors.Is(err, aiaccess.ErrInvalidModel):
		writeJSON(w, 400, errorJSON("A valid model is required.", "invalid_request_error"))
		return
	case errors.Is(err, aiaccess.ErrModelDenied):
		p.noteSeatError(uid, SeatErrModelDenied, 403, "", "")
		writeJSON(w, 403, errorJSON("The requested model is not available for this account.", "permission_error"))
		return
	case errors.Is(err, aiaccess.ErrAccessDenied):
		if p.planEnded(w, ctx, presented, uid, err) {
			return
		}
		writeJSON(w, 401, errorJSON("Invalid API key.", "authentication_error"))
		return
	default:
		p.noteSeatError(uid, SeatErrUnavailable, 503, "", "")
		writeJSON(w, 503, errorJSON("AI access verification is temporarily unavailable.", "service_unavailable"))
		return
	}
	if p.apiAccessGate(w, r, uid) {
		return
	}
	if p.originGate(w, r, uid, keyFP) {
		return
	}
	if r.Method == http.MethodPost && gen != nil && len(body) > 0 && len(body) <= MaxScanBody {
		if p.moderate(w, ctx, ri, uid, keyFP, gen) {
			p.noteSeatError(uid, SeatErrBlocked, 403, "", "")
			return
		}
	}
	counted := r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" || r.Method == "DELETE"
	if counted && !p.Inflight.Acquire(uid, cap) {
		p.noteSeatError(uid, SeatErrConcurrency, 429, "", "")
		writeJSON(w, 429, errorJSON("Too many concurrent requests. Please retry shortly.", "rate_limit_error"),
			hdr{"Retry-After", "5"})
		return
	}
	var release func()
	if counted {
		release = func() { p.Inflight.Release(uid) }
	}
	// test builds only (build tag ow_teststub, stub_teststub.go): a fake
	// streaming completion instead of the upstream; nil in release builds
	if testStub != nil && testStub(w, r, ri.stPath, body) {
		if release != nil {
			release()
		}
		return
	}
	var run *metering.Run
	if p.Meter != nil && r.Method == http.MethodPost && model != nil {
		var refused *metering.Refusal
		run, refused = p.Meter.Begin(ctx, uid, *model, body)
		if refused != nil {
			if release != nil {
				release()
			}
			p.noteSeatError(uid, refusalClass(refused), refused.Status, refused.Family, refused.Window)
			extra := []hdr{{"X-Should-Retry", "false"}}
			if ra := refused.RetryAfterHeader(); ra != "" {
				extra = append(extra, hdr{"Retry-After", ra})
			}
			writeJSON(w, refused.Status, errorJSON(refused.Message, refused.Type), extra...)
			return
		}
	}
	if r.Method == http.MethodGet && ModelPath(ri.stPath) == "/v1/models" {
		// node 1.0.39: without the Codex models the upstream refuses
		p.forwardModelList(w, r, ri, body, presented)
		if release != nil {
			release()
		}
		return
	}
	r, call := withSeatCall(r)
	sw := &statusWriter{ResponseWriter: w}
	p.forwardMetered(sw, r, ri, body, p.cfg.Upstream, "", release, true, run)
	if call.codexRefused && model != nil {
		p.codexRefused(*model, presented)
	}
	if class := forwardClass(sw.status, call); class != "" {
		status := sw.status
		if class == SeatErrAllowance {
			status = 429 // cut mid-stream: the client saw 200 and then the limit event
		}
		p.noteSeatError(uid, class, status, call.family, call.window)
	} else if run != nil && sw.status >= 200 && sw.status < 400 {
		// only a model call ends an error (a models list or token count
		// going through says nothing about the allowance)
		p.seatErr.success(uid, p.Now().Unix())
		p.persistSeatError(uid, nil)
	}
}

// refusalClass maps a meter refusal to a seat error class.
func refusalClass(r *metering.Refusal) string {
	switch {
	case r.Type == "node_paused":
		return SeatErrNodePaused
	case r.Type == "usage_limit_reached":
		return SeatErrAllowance
	case r.Status == 503:
		return SeatErrUnavailable
	case r.Status == 403:
		return SeatErrModelDenied
	}
	return SeatErrUpstreamError
}

func (p *Proxy) decrypt(b []byte) (string, error) {
	if p.cipher == nil {
		return "", errCrypto
	}
	return p.cipher.Decrypt(b)
}

// moderate runs prompt capture, the scan and both review policies; it
// reports true when a 403 was written.
func (p *Proxy) moderate(w http.ResponseWriter, ctx context.Context, ri reqInfo, uid int64, keyFP string, payload *Object) bool {
	var verdict *Verdict
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				p.Logf("modproxy: scan failed: %v", rec)
				verdict = nil
			}
		}()
		if err := p.audit.Capture(ctx, payload, uid, ri.stPath, objGet(payload, "conversation_id", "")); err != nil {
			p.Logf("modproxy: optional prompt capture unavailable")
		}
		v, err := p.Scan(payload)
		if err != nil {
			p.Logf("modproxy: scan failed: %v", err)
			return
		}
		verdict = &v
	}()
	eff := p.Effective(ctx)
	var independent []Decision
	haveIndependent := false
	if verdict != nil {
		ds, ok, err := p.audit.Decisions(ctx, *verdict, eff)
		if err == nil && ok {
			err = p.audit.RecordDecisions(ctx, ds, uid, objGet(payload, "model", ""))
		}
		if err != nil {
			p.Logf("modproxy: independent review unavailable; legacy rules retained")
		} else if ok {
			independent, haveIndependent = ds, true
		}
	}
	if haveIndependent {
		for _, d := range independent {
			if d.Blocked {
				writeJSON(w, 403, errorJSON(ReviewBlockedMessage, "content_policy_violation"))
				return true
			}
		}
		return false
	}
	if verdict == nil {
		return false
	}
	score := big.NewInt(int64(verdict.Score))
	if !(verdict.Severe() || score.Cmp(eff.Flag) >= 0) {
		return false
	}
	blocked := eff.Mode == "enforce" && (verdict.Severe() || score.Cmp(eff.Block) >= 0)
	if err := p.record(ctx, uid, keyFP, ri.stPath, wtf8(PyStr(objGet(payload, "model", ""))), *verdict, blocked, eff.Mode); err != nil {
		p.Logf("modproxy: record failed: %v", err)
	}
	if blocked {
		writeJSON(w, 403, errorJSON(ContentBlockedMessage, "content_policy_violation"))
		return true
	}
	return false
}

// record is _record into moderation_events.
func (p *Proxy) record(ctx context.Context, uid int64, keyFP, path, model string, v Verdict, blocked bool, mode string) error {
	snippet := ""
	if len(v.Hits) > 0 {
		s := v.Hits[0].Snippet
		if len(s) > 300 {
			s = s[:300]
		}
		snippet = wtf8(s)
	}
	for _, s := range []string{path, model, snippet, mode} {
		if !utf8.ValidString(s) {
			return errors.New("surrogates not allowed")
		}
	}
	rules := make([]string, len(v.Hits))
	for i, h := range v.Hits {
		rules[i] = h.RuleID
	}
	b := 0
	if blocked {
		b = 1
	}
	_, err := p.db.ExecContext(ctx, "INSERT INTO moderation_events (created_at, user_id, key_fp,"+
		" path, model, score, categories, rules, blocked, mode, snippet) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
		p.nowTS(), uid, keyFP, path, model, v.Score, strings.Join(v.Categories, ","), strings.Join(rules, ","), b, mode, snippet)
	return err
}

// ---------------------------------------------------------------- forward

func lowerASCII(s string) string { return strings.ToLower(s) }

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// forward is _forward: release (when non-nil) is called exactly once.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, ri reqInfo, body []byte, base, clientIP string,
	release func(), neutralize bool) {
	p.forwardMetered(w, r, ri, body, base, clientIP, release, neutralize, nil)
}

// forwardMetered is forward with a metered run (nil: not metered). Every
// path records the run exactly once: what the upstream reported, an
// estimate for a stream that ended early, nothing billed for errors.
func (p *Proxy) forwardMetered(w http.ResponseWriter, r *http.Request, ri reqInfo, body []byte, base, clientIP string,
	release func(), neutralize bool, run *metering.Run) {
	outcome := metering.OutcomeFailed
	defer func() { run.Finish(r.Context(), outcome) }()
	var once sync.Once
	done := func() {
		if release != nil {
			once.Do(release)
		}
	}
	defer done()
	scheme, hostport, _ := strings.Cut(base, "://")
	hostport, basePath, hasBase := strings.Cut(hostport, "/")
	fullPath := ri.stPath
	if hasBase {
		fullPath = "/" + basePath + ri.stPath
	}
	target, err := HTTPXTarget(fullPath, ri.stQuery)
	if err != nil {
		serverError(w)
		return
	}
	out := map[string]string{}
	var order []string
	for name, vals := range r.Header {
		l := lowerASCII(name)
		if hop[l] || (clientIP != "" && l == "x-platform-client-ip") {
			continue
		}
		if _, seen := out[l]; !seen {
			order = append(order, l)
		}
		out[l] = vals[len(vals)-1]
	}
	if clientIP != "" {
		if _, seen := out["x-platform-client-ip"]; !seen {
			order = append(order, "x-platform-client-ip")
		}
		out["x-platform-client-ip"] = clientIP
	}
	for _, k := range order {
		if !isASCII(k) || !isASCII(out[k]) {
			serverError(w) // httpx encodes header values as ASCII
			return
		}
	}
	if _, ok := out["accept"]; !ok {
		out["accept"] = "*/*"
	}
	if _, ok := out["accept-encoding"]; !ok {
		out["accept-encoding"] = "gzip, deflate"
	}
	opaque := target
	if strings.HasPrefix(target, "//") {
		opaque = "//" + hostport + target
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, scheme+"://"+hostport+"/", nil)
	if err != nil {
		serverError(w)
		return
	}
	pathPart, queryPart, _ := strings.Cut(opaque, "?")
	req.URL.Opaque = pathPart
	req.URL.RawQuery = queryPart
	req.URL.ForceQuery = false
	req.Header = http.Header{}
	for k, v := range out {
		req.Header[http.CanonicalHeaderKey(k)] = []string{v}
	}
	if _, ok := out["user-agent"]; !ok {
		req.Header["User-Agent"] = []string{""} // Go would otherwise add its own
	}
	if len(body) > 0 {
		req.Body = io.NopCloser(strings.NewReader(string(body)))
		req.ContentLength = int64(len(body))
		b := body
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(string(b))), nil }
	}
	resp, err := p.client.Do(req)
	if err != nil {
		serverError(w)
		return
	}
	defer resp.Body.Close()
	run.Response(resp.StatusCode, resp.Header)
	joined := func() ([]string, map[string]string) {
		m := map[string]string{}
		var keys []string
		for k, vs := range resp.Header {
			l := lowerASCII(k)
			if _, ok := m[l]; !ok {
				keys = append(keys, l)
				m[l] = strings.Join(vs, ", ")
			} else {
				m[l] += ", " + strings.Join(vs, ", ")
			}
		}
		sort.Strings(keys)
		return keys, m
	}
	sec := func(h http.Header, present map[string]bool) {
		if !present["x-content-type-options"] {
			h.Set("X-Content-Type-Options", "nosniff")
		}
		if !present["strict-transport-security"] {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
	}
	ownBusy := false
	if neutralize && resp.StatusCode == 429 {
		// The node's own gateway busy/limit message (bilingual, names no
		// upstream) is shown to the buyer as is; any other 429 is replaced.
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if err != nil {
			serverError(w)
			done()
			return
		}
		ownBusy = gatewayBusyMessage(string(raw))
		resp.Body = io.NopCloser(bytes.NewReader(raw))
	}
	if ownBusy {
		if c := seatCallOf(r.Context()); c != nil {
			c.class = SeatErrNodeBusy
		}
	}
	if neutralize && resp.StatusCode == 429 && !ownBusy {
		outcome = metering.OutcomeUpstream
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		done()
		_, m := joined()
		extra := []hdr{{"X-Content-Type-Options", "nosniff"}, {"Strict-Transport-Security", "max-age=31536000"}}
		if ra := m["retry-after"]; ra != "" {
			extra = append(extra, hdr{"Retry-After", ra})
		}
		writeJSON(w, 429, errorJSON("Rate limit exceeded. Please retry later.", "rate_limit_error"), extra...)
		return
	}
	if neutralize && resp.StatusCode >= 400 {
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		done()
		if err != nil {
			serverError(w)
			return
		}
		outcome = metering.OutcomeUpstream
		run.Observe(raw)
		if resp.StatusCode == 400 && codexmodels.IsChatGPTUnsupported(raw) {
			if c := seatCallOf(r.Context()); c != nil {
				c.codexRefused = true
			}
		}
		if resp.StatusCode == 404 && gatewayUnknownModel(raw) {
			if ref := run.NoUpstream(); ref != nil {
				if c := seatCallOf(r.Context()); c != nil {
					c.class, c.family, c.window = SeatErrNodePaused, ref.Family, ref.Window
				}
				extra := []hdr{{"X-Should-Retry", "false"}, {"X-Content-Type-Options", "nosniff"}, {"Strict-Transport-Security", "max-age=31536000"}}
				if ra := ref.RetryAfterHeader(); ra != "" {
					extra = append(extra, hdr{"Retry-After", ra})
				}
				writeJSON(w, ref.Status, errorJSON(ref.Message, ref.Type), extra...)
				return
			}
		}
		if namesUpstream(string(raw)) {
			msg := "The request could not be completed."
			if resp.StatusCode == 404 {
				msg = "The requested model is not available."
			}
			writeJSON(w, resp.StatusCode, errorJSON(msg, "upstream_error"),
				hdr{"X-Content-Type-Options", "nosniff"}, hdr{"Strict-Transport-Security", "max-age=31536000"})
			return
		}
		keys, m := joined()
		h := w.Header()
		present := map[string]bool{}
		for _, k := range keys {
			if hop[k] || neutralize && upstreamOnlyHeader(k) {
				continue
			}
			h[http.CanonicalHeaderKey(k)] = []string{m[k]}
			present[k] = true
		}
		sec(h, present)
		if resp.StatusCode >= 200 && resp.StatusCode != 204 && resp.StatusCode != 304 {
			h.Set("Content-Length", strconv.Itoa(len(raw)))
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
		return
	}
	keys, m := joined()
	h := w.Header()
	present := map[string]bool{}
	for _, k := range keys {
		if hop[k] {
			continue
		}
		present[k] = true
		if neutralize && (namesUpstream(m[k]) || upstreamOnlyHeader(k)) {
			continue
		}
		h[http.CanonicalHeaderKey(k)] = []string{m[k]}
	}
	sec(h, present)
	w.WriteHeader(resp.StatusCode)
	fl, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			cut := run.Observe(buf[:n])
			out := buf[:n]
			if p := run.Pending(); cut != nil && p <= n {
				out = buf[:n-p] // end on a whole event before the cut notice
			}
			if _, werr := w.Write(out); werr != nil {
				// The client went away: closing the upstream stops the
				// generation; what was produced so far is recorded.
				outcome = metering.OutcomeCancelled
				return
			}
			if fl != nil {
				fl.Flush()
			}
			if cut != nil {
				if c := seatCallOf(r.Context()); c != nil {
					c.class = SeatErrAllowance
					c.family, c.window = cutWindow(cut.Window.Period)
				}
				_, _ = io.WriteString(w, cutEvent(ri.stPath, cut.Message))
				if fl != nil {
					fl.Flush()
				}
				outcome = metering.OutcomeCut
				return // the deferred Close drops the upstream connection
			}
		}
		if rerr != nil {
			switch {
			case rerr == io.EOF:
				outcome = metering.OutcomeComplete
			case r.Context().Err() != nil:
				outcome = metering.OutcomeCancelled
			}
			return
		}
	}
}

// upstreamOnlyHeaders are the prefixes (lower case) of response headers that
// describe the upstream account behind the gateway, not the client's call:
// the subscription's rate-limit windows and their utilisation (Anthropic's
// anthropic-ratelimit-unified-5h-utilization and the rest, OpenAI/Codex
// x-ratelimit-* and x-codex-*, RFC ratelimit-*) and the gateway's own
// X-Openwises-Gateway-* (account, provider, route). None reaches API clients.
var upstreamOnlyHeaders = []string{"anthropic-ratelimit-", "x-ratelimit-", "ratelimit-", "ratelimit", "x-codex-", "x-openwises-gateway-"}

// upstreamOnlyHeader reports whether the lower-case header name k is one.
func upstreamOnlyHeader(k string) bool {
	for _, p := range upstreamOnlyHeaders {
		if k == p || strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}
