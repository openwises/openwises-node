package instanceweb

// Node owner API v1 (node 1.0.15, owner-api-spec.md): a loopback-only JSON
// API on its own port for OpenWises Desktop on the same machine, so the
// sharer can list and sign in the node's AI accounts without the admin
// pages. Auth is one owner secret (32 random bytes, base64url) in a file
// that the host script creates and both sides read; it is compared in
// constant time and never printed or logged. Requests that came through a
// proxy (Cf-Connecting-Ip / X-Forwarded-For) or from a non-loopback peer
// are refused. Sign-ins reuse the admin page's native AuthFlows: tokens go
// straight into the gateway store, only account metadata comes back.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/upstreamauth"
	"openwises/platform/internal/upstreamseats"
)

const (
	ownerAPIOwner     = "owner-api"
	ownerAPIMaxBody   = 16 << 10
	ownerAPIPerMinute = 30
	ownerAPIPoll      = 25 * time.Second
)

// OwnerAPI serves /owner/v1/… (see NewOwnerAPI).
type OwnerAPI struct {
	App     *App
	KeyFile string
	Version string
	Now     func() time.Time

	mu      sync.Mutex
	key     []byte
	keyMod  time.Time
	window  time.Time
	count   int
	lastFP  string
	changed time.Time
	flows   map[string]string // flow id -> family
	// PagePort is the port Desktop reaches the page on (host side: 18768)
	PagePort string
	page     *ownerPageState
	stub     *ownerStub // test-only provider (OPENWISES_TEST_UPSTREAM_STUB=1)
}

// NewOwnerAPI returns the handler; keyFile holds the owner secret.
func NewOwnerAPI(a *App, keyFile, version string) *OwnerAPI {
	o := &OwnerAPI{App: a, KeyFile: keyFile, Version: version, Now: time.Now, flows: map[string]string{}, stub: newOwnerStub()}
	marketOwnerAPIs.Store(a, o) // the centre-signed owner operations use the same flows (market_owner.go)
	if o.stub != nil {
		log.Printf("instance: owner API test stub provider ON (%s=1): no real upstream sign-in, test use only", ownerStubEnv)
	}
	return o
}

func ownerJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

func ownerErr(w http.ResponseWriter, status int, code, zh, en string) {
	ownerJSON(w, status, map[string]any{"error": code, "message_zh": zh, "message_en": en})
}

// secret reads the key file again when it changed (rotation needs no restart).
func (o *OwnerAPI) secret() []byte {
	st, err := os.Stat(o.KeyFile)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || st.Size() > 256 {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.key != nil && st.ModTime().Equal(o.keyMod) {
		return o.key
	}
	raw, err := os.ReadFile(o.KeyFile)
	if err != nil {
		return nil
	}
	k := []byte(strings.TrimSpace(string(raw)))
	if len(k) < 32 {
		return nil
	}
	o.key, o.keyMod = k, st.ModTime()
	return o.key
}

func (o *OwnerAPI) allow() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.Now()
	if now.Sub(o.window) >= time.Minute {
		o.window, o.count = now, 0
	}
	o.count++
	return o.count <= ownerAPIPerMinute
}

func loopbackPeer(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (o *OwnerAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Cf-Connecting-Ip") != "" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Forwarded") != "" {
		ownerErr(w, 403, "forbidden", "仅限本机访问。", "Local access only.")
		return
	}
	// The container edition publishes the port to the host loopback only;
	// inside the container the peer is Docker's gateway address, which the
	// published port already restricts. Native: loopback only.
	if os.Getenv("OPENWISES_OWNER_API_ANY_PEER") != "1" && !loopbackPeer(r) {
		ownerErr(w, 403, "forbidden", "仅限本机访问。", "Local access only.")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/owner/") && !strings.HasPrefix(r.URL.Path, "/owner/v1/") {
		if r.Method == http.MethodPost && !o.allow() {
			w.Header().Set("Retry-After", "60")
			ownerErr(w, 429, "rate_limited", "请求过于频繁，请稍后再试。", "Too many requests; try again shortly.")
			return
		}
		o.servePage(w, r)
		return
	}
	if !o.allow() {
		w.Header().Set("Retry-After", "60")
		ownerErr(w, 429, "rate_limited", "请求过于频繁，请稍后再试。", "Too many requests; try again shortly.")
		return
	}
	key := o.secret()
	auth := r.Header.Get("Authorization")
	if key == nil || len(auth) < 7 || !strings.EqualFold(auth[:7], "bearer ") ||
		subtle.ConstantTimeCompare([]byte(strings.TrimSpace(auth[7:])), key) != 1 {
		ownerErr(w, 401, "unauthorized", "节点主密钥无效。", "Invalid owner key.")
		return
	}
	var body map[string]string
	if r.Method == http.MethodPost {
		raw, err := io.ReadAll(io.LimitReader(r.Body, ownerAPIMaxBody+1))
		if err != nil || len(raw) > ownerAPIMaxBody || (len(raw) > 0 && json.Unmarshal(raw, &body) != nil) {
			ownerErr(w, 400, "invalid_request", "请求格式无效。", "Invalid request.")
			return
		}
		if body == nil {
			body = map[string]string{}
		}
	}
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == "/owner/v1/upstream":
		o.list(w, r)
	case r.Method == http.MethodGet && p == "/owner/v1/upstream/events":
		o.events(w, r)
	case r.Method == http.MethodPost && p == "/owner/v1/upstream/auth/start":
		o.start(w, r, body)
	case r.Method == http.MethodPost && p == "/owner/v1/upstream/auth/finish":
		o.finish(w, r, body)
	case r.Method == http.MethodPost && p == "/owner/v1/upstream/auth/cancel":
		o.cancel(w, r, body)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/owner/v1/upstream/"):
		o.remove(w, r, strings.TrimPrefix(p, "/owner/v1/upstream/"))
	case r.Method == http.MethodPost && p == "/owner/v1/session":
		o.session(w, r)
	default:
		ownerErr(w, 404, "not_found", "没有这个接口。", "Not found.")
	}
}

// ownerTier maps the gateway's raw plan (or an owner-declared catalog tier
// key such as "claude-max-5x" / "claude-ultra") to the agreed upstream_state
// tier words. Bare Claude "max" maps conservatively to "max_5x" (matching
// upstreamseats / nodedirectory.TierKey) unless overridden by a declaration.
func ownerTier(agent, plan string) string {
	p := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(plan, " ", ""), "-", "_"))
	switch agent {
	case "claude":
		switch {
		case strings.Contains(p, "20x") || strings.Contains(p, "ultra"):
			return "ultra"
		case strings.Contains(p, "5x") || p == "max" || strings.HasSuffix(p, "_max") || strings.Contains(p, "claude_max"):
			return "max_5x"
		case strings.Contains(p, "pro"):
			return "pro"
		}
	case "codex":
		switch {
		case strings.Contains(p, "prolite") || strings.Contains(p, "pro_lite"):
			return "prolite"
		case strings.Contains(p, "pro"):
			return "pro"
		case strings.Contains(p, "team") || strings.Contains(p, "business"):
			return "team"
		case strings.Contains(p, "plus"):
			return "plus"
		}
	}
	return ""
}

// effectiveOwnerTier resolves the tier from an owner declaration first
// (upstreamseats.DeclaredKey, e.g. when the gateway omits Claude's plan or
// reports bare "max"), then falls back to the gateway's raw plan.
func effectiveOwnerTier(agent, rawPlan, declared string) string {
	if t := ownerTier(agent, declared); t != "" {
		return t
	}
	return ownerTier(agent, rawPlan)
}

type ownerAccount struct {
	Ref    string `json:"ref"`
	Family string `json:"family"`
	Tier   string `json:"tier"`
	Status string `json:"status"`
	Hint   string `json:"hint"`
}

func ownerAccounts(list []upstreamseats.Account, declared map[string]string) []ownerAccount {
	out := []ownerAccount{}
	for _, a := range list {
		st := "ok"
		if a.Lapsed {
			st = "needs_login"
		}
		hint := a.Label
		if _, rest, ok := strings.Cut(a.Label, " · "); ok {
			hint = rest // "Claude lu***@gmail.com" -> masked user only
		}
		out = append(out, ownerAccount{Ref: a.ID, Family: a.Agent, Tier: effectiveOwnerTier(a.Agent, a.Plan, declared[a.ID]), Status: st, Hint: hint})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Family+out[i].Ref < out[j].Family+out[j].Ref })
	return out
}

func (o *OwnerAPI) accounts(ctx context.Context, fresh bool) ([]ownerAccount, error) {
	if o.stub != nil {
		return o.stub.list(), nil
	}
	src := gwaSeats(o.App)
	if src == nil {
		return []ownerAccount{}, nil
	}
	list, err := src.accounts(ctx, fresh)
	if err != nil {
		return nil, err
	}
	stored, _ := o.App.Store.kvValue(ctx, upstreamseats.DeclaredKey)
	acc := ownerAccounts(list, upstreamseats.ParseDeclared(stored))
	b, _ := json.Marshal(acc)
	h := sha256.Sum256(b)
	fp := hex.EncodeToString(h[:])
	o.mu.Lock()
	if fp != o.lastFP {
		if o.lastFP != "" {
			o.changed = o.Now()
		}
		o.lastFP = fp
	}
	o.mu.Unlock()
	return acc, nil
}

func (o *OwnerAPI) nodeInfo(ctx context.Context) map[string]any {
	id := ""
	if v, ok, _ := o.App.Store.KVGet(ctx, kvNodeSSOInstance); ok {
		id = v
	}
	return map[string]any{"version": o.Version, "id": id}
}

func (o *OwnerAPI) list(w http.ResponseWriter, r *http.Request) {
	acc, err := o.accounts(r.Context(), false)
	if err != nil {
		ownerErr(w, 503, "gateway_unavailable", "暂时读不到网关账号，请稍后再试。", "The gateway accounts cannot be read right now; try again shortly.")
		return
	}
	ownerJSON(w, 200, map[string]any{"accounts": acc, "node": o.nodeInfo(r.Context())})
}

func (o *OwnerAPI) events(w http.ResponseWriter, r *http.Request) {
	since := int64(0)
	if s := r.URL.Query().Get("since"); s != "" {
		if n, err := json.Number(s).Int64(); err == nil {
			since = n
		}
	}
	deadline := o.Now().Add(ownerAPIPoll)
	for {
		acc, err := o.accounts(r.Context(), true)
		if err != nil {
			ownerErr(w, 503, "gateway_unavailable", "暂时读不到网关账号，请稍后再试。", "The gateway accounts cannot be read right now; try again shortly.")
			return
		}
		o.mu.Lock()
		changed := o.changed
		o.mu.Unlock()
		if !changed.IsZero() && changed.Unix() > since || !o.Now().Before(deadline) {
			ownerJSON(w, 200, map[string]any{"at": o.Now().Unix(), "changed": !changed.IsZero() && changed.Unix() > since, "accounts": acc})
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func (o *OwnerAPI) authFail(w http.ResponseWriter, err error) {
	if msg, ok := gwaIsAuthErr(err); ok {
		ownerJSON(w, 400, map[string]any{"error": "auth_failed", "message_zh": msg, "message_en": "The sign-in could not continue; start it again."})
		return
	}
	ownerErr(w, 503, "unavailable", "登录服务暂不可用，请稍后再试。", "Sign-in is unavailable right now; try again shortly.")
}

func viewState(v *upstreamauth.View) string {
	if v == nil {
		return ""
	}
	s, _ := v.State.(string)
	return s
}

func redirectOf(authURL string) string {
	u, err := url.Parse(authURL)
	if err != nil {
		return ""
	}
	return u.Query().Get("redirect_uri")
}

func (o *OwnerAPI) start(w http.ResponseWriter, r *http.Request, body map[string]string) {
	fam := body["family"]
	if fam != "claude" && fam != "codex" {
		ownerErr(w, 400, "invalid_family", "只支持 Claude 或 Codex。", "Only claude or codex.")
		return
	}
	if o.stub != nil {
		ownerJSON(w, 200, o.stub.start(fam, o.pagePort(), o.Now()))
		return
	}
	auth := o.App.gwaAuth()
	if auth.flows == nil {
		ownerErr(w, 503, "unavailable", "登录服务暂不可用，请稍后再试。", "Sign-in is unavailable right now; try again shortly.")
		return
	}
	if auth.start != nil {
		if err := auth.start(); err != nil {
			o.authFail(w, err)
			return
		}
	}
	fid, err := auth.flows.Prepare(ownerAPIOwner, "native:"+fam)
	if err != nil {
		o.authFail(w, err)
		return
	}
	v, err := auth.flows.Advance(ownerAPIOwner, fid, nil, nil)
	if err != nil {
		o.authFail(w, err)
		return
	}
	// the sign-in link can take a moment to appear
	for i := 0; i < 20 && v != nil && v.URL == "" && viewState(v) != "failed"; i++ {
		time.Sleep(500 * time.Millisecond)
		if v, err = auth.flows.Poll(ownerAPIOwner, fid); err != nil {
			o.authFail(w, err)
			return
		}
	}
	if v == nil || v.URL == "" {
		_ = auth.flows.Cancel(ownerAPIOwner, fid)
		ownerErr(w, 503, "no_link", "暂时拿不到登录链接，请重试。", "No sign-in link yet; try again.")
		return
	}
	o.mu.Lock()
	o.flows[fid] = fam
	o.mu.Unlock()
	mode := "code"
	if v.PasteCallback {
		mode = "loopback"
	}
	_ = o.App.audit(r.Context(), nil, ownerAPIOwner, "owner.upstream.auth.start", fam, "owner api")
	ownerJSON(w, 200, map[string]any{"flow": fid, "authorize_url": v.URL, "mode": mode, "redirect": redirectOf(v.URL),
		"user_code": v.Code, "expires_in": int(upstreamauth.FlowTTL)})
}

func (o *OwnerAPI) finish(w http.ResponseWriter, r *http.Request, body map[string]string) {
	fid := body["flow"]
	if o.stub != nil {
		code := strings.TrimSpace(body["code"])
		if code == "" {
			code = strings.TrimSpace(body["callback"])
		}
		a, ok := o.stub.finish(fid, code, o.Now())
		if !ok {
			ownerErr(w, 400, "invalid_code", "登录未完成：代码无效或已过期，请重新开始。", "Sign-in not completed: the code is invalid or expired; start again.")
			return
		}
		ownerJSON(w, 200, map[string]any{"account": a})
		return
	}
	o.mu.Lock()
	fam, ok := o.flows[fid]
	o.mu.Unlock()
	if !ok {
		ownerErr(w, 404, "expired", "登录已过期，请重新开始。", "The sign-in expired; start again.")
		return
	}
	flows := o.App.gwaAuth().flows
	code, state, cb := strings.TrimSpace(body["code"]), strings.TrimSpace(body["state"]), strings.TrimSpace(body["callback"])
	var v *upstreamauth.View
	var err error
	switch {
	case cb != "":
		v, err = flows.Callback(ownerAPIOwner, fid, cb)
	case code == "":
		ownerErr(w, 400, "invalid_code", "请填写登录代码。", "Enter the sign-in code.")
		return
	default:
		cur, verr := flows.View(ownerAPIOwner, fid)
		if verr != nil {
			o.authFail(w, verr)
			return
		}
		if cur.PasteCallback {
			// loopback flow: Desktop received code+state on the host
			red := redirectOf(cur.URL)
			if red == "" {
				ownerErr(w, 400, "mismatch", "登录信息不匹配，请重新开始。", "The sign-in does not match; start again.")
				return
			}
			q := url.Values{"code": {code}, "state": {state}}
			v, err = flows.Callback(ownerAPIOwner, fid, red+"?"+q.Encode())
		} else {
			answer, empty := code, ""
			if state != "" && !strings.Contains(code, "#") {
				answer = code + "#" + state
			}
			v, err = flows.Advance(ownerAPIOwner, fid, &answer, &empty)
		}
	}
	if err != nil {
		o.authFail(w, err)
		return
	}
	for i := 0; i < 40 && viewState(v) != "done" && viewState(v) != "failed"; i++ {
		time.Sleep(500 * time.Millisecond)
		if v, err = flows.Poll(ownerAPIOwner, fid); err != nil {
			o.authFail(w, err)
			return
		}
	}
	_ = o.App.audit(r.Context(), nil, ownerAPIOwner, "owner.upstream.auth.finish", fam, viewState(v))
	if viewState(v) != "done" {
		ownerErr(w, 400, "invalid_code", "登录未完成：代码无效或已过期，请重新开始。", "Sign-in not completed: the code is invalid or expired; start again.")
		return
	}
	o.mu.Lock()
	delete(o.flows, fid)
	o.mu.Unlock()
	acc, err := o.accounts(r.Context(), true)
	if err != nil {
		ownerJSON(w, 200, map[string]any{"account": nil})
		return
	}
	var pick *ownerAccount
	for i := range acc {
		if acc[i].Family == fam && (pick == nil || acc[i].Status == "ok") {
			pick = &acc[i]
		}
	}
	ownerJSON(w, 200, map[string]any{"account": pick})
}

func (o *OwnerAPI) cancel(w http.ResponseWriter, r *http.Request, body map[string]string) {
	fid := body["flow"]
	if o.stub != nil {
		o.stub.cancel(fid)
		ownerJSON(w, 200, map[string]any{})
		return
	}
	o.mu.Lock()
	_, ok := o.flows[fid]
	delete(o.flows, fid)
	o.mu.Unlock()
	if ok {
		if err := o.App.gwaAuth().flows.Cancel(ownerAPIOwner, fid); err != nil && !errors.Is(err, context.Canceled) {
			_ = err // already gone: nothing to cancel
		}
		_ = o.App.audit(r.Context(), nil, ownerAPIOwner, "owner.upstream.auth.cancel", fid, "owner api")
	}
	ownerJSON(w, 200, map[string]any{})
}
