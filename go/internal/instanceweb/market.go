package instanceweb

// market.go — central marketplace phase 1, node side (owner
// 2026-11-11). A buyer with an OpenWises (centre) account buys a seat
// of this node on the main site; the centre delivers the paid order
// through the agent like every platform seat (platform_checkout.go),
// with two differences:
//
//   - buyer_ref is a pseudonymous centre ref "cb_<24 hex>" (no e-mail,
//     no centre id). The first grant of such a seat provisions a local
//     user for it, with no administrator step: username mk_<12 hex of
//     the seat>, no e-mail (this node sends such users no mail), the
//     plan of the bought offer, the existing create + activate path
//     (gateway key, limits, models, SSH account when the plan needs it)
//     and a random password nobody knows. The seat <-> user binding is
//     market_seats. Renewal, revoke and cancel_renewal then apply to
//     that user through the unchanged #39 paths.
//   - the delivery carries "market":{"secret":"<64 hex>"}: the per-seat
//     secret the centre signs key links with.
//
// Key access. The key stays here (gateway_keys, encrypted as for every
// user) and is never sent to the centre. The buyer's 「我的订阅」 page on
// the centre sends them to
//
//	GET  /market/key?seat=&act=reveal|rotate&exp=&n=&sig=
//
// sig = HMAC-SHA256(secret, "v1\n"+seat+"\n"+act+"\n"+exp+"\n"+n), the
// link valid until exp (<= 10 minutes ahead). The page shows one button;
// its POST checks the link again, uses up the nonce (market_nonces) and
// shows the key (act reveal) or makes a new one and shows it (act
// rotate, the old key stops working). act=sshkey (OpenWises Desktop,
// market_workspace.go) shows only the SSH public key form of the seat's
// workspace and never the API key. A plan that needs the node's SSH
// route first asks for the buyer's SSH public key on the same page
// (node security rule, as for every user). Every reveal/rotate is in the
// audit log.
//
// Announcement. While platform checkout is on, RunPlatformOrders writes
// market.json {"schema_version":1,"endpoint":"<gateway public URL>"} in
// the hand-off directory (https endpoints only); the agent forwards it
// in its orders poll, which is how the centre knows this node can take
// main-site seats.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"html"
	"net/http"
	"net/url"
	"openwises/platform/internal/apiregion"
	"openwises/platform/internal/nodesitekit"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// MarketKeyPath is the node page behind the centre's signed key links.
const MarketKeyPath = "/market/key"

// marketLinkMaxTTL bounds how far ahead a link's exp may be.
const marketLinkMaxTTL = 600

const platformMarketName = "market.json"

var (
	marketBuyerRe  = regexp.MustCompile(`^cb_[0-9a-f]{24}$`)
	marketSecretRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	marketNonceRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// PlatformMarket is the market part of a delivery.
type PlatformMarket struct {
	Secret string `json:"secret"`
	// Manual: assigned by the platform admin or the node owner without
	// payment (no renewal; access up to period_end).
	Manual bool `json:"manual,omitempty"`
}

func init() {
	registerRoutes(route{methods("GET", "POST"), exact(MarketKeyPath), (*App).handleMarketKey})
}

// marketTables creates the marketplace tables (additive, on first use;
// in schema mode verify EnsureNodeTables created them at start).
func marketTables(ctx context.Context, c interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}) error {
	for _, q := range []string{marketSeatsSchema, marketNoncesSchema} {
		if _, err := c.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// marketSeatUser returns the user bound to a market seat (0 = none).
func (a *App) marketSeatUser(ctx context.Context, seat, buyer string) (int64, string, error) {
	if err := marketTables(ctx, a.Store.DB); err != nil {
		return 0, "", err
	}
	row, err := a.Store.Row(ctx, "SELECT user_id,buyer_ref,secret FROM market_seats WHERE seat_ref=?", seat)
	if err != nil || row == nil {
		return 0, "", err
	}
	if pyStr(row["buyer_ref"]) != buyer {
		return -1, "", nil
	}
	uid, _ := toInt64(row["user_id"])
	return uid, pyStr(row["secret"]), nil
}

// marketGroup picks the user group for a plan's models: one vendor's
// models only -> that group (openai / gemini need no SSH route), else
// "all" with the SSH route the node requires for Claude models.
func marketGroup(models string) (string, bool) {
	group := ""
	for _, m := range strings.Fields(strings.ReplaceAll(models, ",", " ")) {
		m = strings.ToLower(m)
		g := "all"
		switch {
		case strings.Contains(m, "claude"):
			g = "claude"
		case strings.Contains(m, "gemini"):
			g = "gemini"
		case strings.Contains(m, "gpt"), strings.HasPrefix(m, "o1"), strings.HasPrefix(m, "o3"), strings.Contains(m, "openai"):
			g = "openai"
		}
		if group == "" {
			group = g
		} else if group != g {
			group = "all"
		}
	}
	switch group {
	case "openai", "gemini":
		return group, false
	case "claude":
		return "claude", true
	}
	return "all", true
}

// marketProvision creates and activates the local user of a market seat
// on plan planID and binds it; it returns the user id.
func (a *App) marketProvision(ctx context.Context, o PlatformOrder, planID int64) (int64, error) {
	plan, err := usrGetPlan(ctx, a.Store.DB, planID)
	if err != nil {
		return 0, err
	}
	if plan == nil {
		return 0, nil
	}
	group, ssh := marketGroup(pyStr(plan["models"]))
	username := "mk_" + o.SeatRef[4:16]
	actor := "platform-market"
	link, err := a.usrCreateUser(ctx, username, "", strconv.FormatInt(planID, 10), "", actor, group, ssh)
	if err != nil {
		return 0, err
	}
	token := link[strings.LastIndex(link, "/")+1:]
	var pw [18]byte
	if _, err := rand.Read(pw[:]); err != nil {
		return 0, err
	}
	uid, err := a.usrActivate(ctx, token, hex.EncodeToString(pw[:]), "zh")
	if err != nil {
		return 0, err
	}
	// Access comes from the paid period only: the grant's settle sets
	// expires_at = max(this, period end).
	now := a.nowUnix()
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE users SET expires_at=? WHERE id=?", now+60, uid); err != nil {
		return 0, err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO market_seats(seat_ref,buyer_ref,user_id,secret,created_at) VALUES(?,?,?,?,?)",
		o.SeatRef, o.BuyerRef, uid, o.Market.Secret, now); err != nil {
		return 0, err
	}
	if err := a.sharedWorkspaceAttach(ctx, uid, username); err != nil {
		// the pass retries every sharedWSEvery; the seat works meanwhile
		_ = a.audit(ctx, nil, actor, "market.shared_workspace_pending", username, err.Error())
	}
	return uid, a.audit(ctx, nil, actor, "market.user_provisioned", username, "main-site seat "+o.SeatRef+"; no e-mail, no password shared")
}

// marketBuyerUID resolves a market delivery's buyer to the local user,
// provisioning on the first grant. 0 = cannot apply (rejected).
func (a *App) marketBuyerUID(ctx context.Context, o PlatformOrder) (int64, error) {
	uid, secret, err := a.marketSeatUser(ctx, o.SeatRef, o.BuyerRef)
	if err != nil || uid < 0 {
		return 0, err
	}
	if uid > 0 {
		if o.Market != nil && marketSecretRe.MatchString(o.Market.Secret) && o.Market.Secret != secret {
			if _, err := a.Store.DB.ExecContext(ctx, "UPDATE market_seats SET secret=? WHERE seat_ref=?", o.Market.Secret, o.SeatRef); err != nil {
				return 0, err
			}
		}
		return uid, nil
	}
	if o.Kind != "grant" || o.Market == nil || !marketSecretRe.MatchString(o.Market.Secret) {
		return 0, nil
	}
	planID := o.PlanID
	if offer, err := a.Store.Row(ctx, "SELECT plan_id FROM payment_offers WHERE id=?", o.OfferID); err != nil {
		return 0, err
	} else if offer != nil {
		planID, _ = toInt64(offer["plan_id"])
	}
	// Renewal within the 30-day retention as a new main-site purchase:
	// the buyer's expired user on this node gets the new seat (same key,
	// same files; seat_expiry.go).
	if uid, err = a.marketRelink(ctx, o, planID); err != nil || uid > 0 {
		return uid, err
	}
	uid, err = a.marketProvision(ctx, o, planID)
	if err != nil {
		if _, ok := err.(*I18nError); ok {
			a.logf("instance: market seat %s: %v", o.SeatRef, err)
			return 0, nil
		}
		return 0, err
	}
	return uid, nil
}

// writeMarketAnnouncement writes market.json while platform checkout is
// on, the cloud workspace (PLATFORM_IDE_ENABLED) is on and the gateway
// endpoint is https; otherwise removes it. Main-site buyers get a cloud
// workspace with their seat (API calls are made from inside it), so a
// node without one never sells on the main site (owner 2026-11-11).
func (a *App) writeMarketAnnouncement() error {
	path := filepath.Join(a.PlatformOrdersDir, platformMarketName)
	ep := strings.TrimRight(a.Settings.GatewayPublicURL, "/")
	u, err := url.Parse(ep)
	if a.PlatformCheckout != PlatformCheckoutAuto || !a.Settings.IDEEnabled || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(ep) > 300 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return writePrivateJSON(path, map[string]any{"schema_version": 1, "endpoint": ep})
}

// marketLink is a parsed, signature-checked key link.
type marketLink struct {
	seat, act, nonce string
	exp, uid         int64
}

func marketSig(secret, seat, act string, exp int64, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("v1\n" + seat + "\n" + act + "\n" + strconv.FormatInt(exp, 10) + "\n" + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

// checkMarketLink validates the link parameters against the bound seat
// (without using up the nonce).
func (a *App) checkMarketLink(ctx context.Context, get func(string) string) (*marketLink, bool) {
	l := &marketLink{seat: get("seat"), act: get("act"), nonce: get("n")}
	exp, err := strconv.ParseInt(get("exp"), 10, 64)
	now := a.nowUnix()
	if err != nil || !platformRefRe.MatchString(l.seat) || (l.act != "reveal" && l.act != "rotate" && l.act != marketActSSHKey && l.act != marketActChannel) || !marketNonceRe.MatchString(l.nonce) ||
		exp <= now || exp > now+marketLinkMaxTTL {
		return nil, false
	}
	l.exp = exp
	if err := marketTables(ctx, a.Store.DB); err != nil {
		return nil, false
	}
	row, err := a.Store.Row(ctx, "SELECT user_id,secret FROM market_seats WHERE seat_ref=?", l.seat)
	if err != nil || row == nil {
		return nil, false
	}
	want := marketSig(pyStr(row["secret"]), l.seat, l.act, exp, l.nonce)
	if !hmac.Equal([]byte(want), []byte(strings.ToLower(get("sig")))) {
		return nil, false
	}
	l.uid, _ = toInt64(row["user_id"])
	used, err := a.Store.Row(ctx, "SELECT 1 FROM market_nonces WHERE nonce=?", l.nonce)
	if err != nil || used != nil {
		return nil, false
	}
	return l, true
}

// marketNeedsPubkey reports whether uid must submit an SSH public key
// before the key is shown (the node's rule for Claude-capable users).
func (a *App) marketNeedsPubkey(ctx context.Context, uid int64) bool {
	u, err := a.usrGetUser(ctx, a.Store.DB, uid)
	if err != nil || u == nil {
		return false
	}
	plan, _ := usrGetPlan(ctx, a.Store.DB, u["plan_id"])
	g := pyStr(u["ugroup"])
	return a.Settings.SSHEnabled && effectiveSSH(u, plan) && (g == "all" || g == "claude") && usrPyStrip(pyStr(u["ssh_pubkey"])) == ""
}

func marketPage(en bool, body string) *response {
	return marketPageTitled(en, "你的 API 密钥", "Your API key", body)
}

// marketPageTitled is the node page behind a centre-signed link, inside the
// one OpenWises header and footer (owner 2026-11-14: no bare pages).
func marketPageTitled(en bool, zhTitle, enTitle, body string) *response {
	title := zhTitle
	lang := "zh"
	if en {
		title, lang = enTitle, "en"
	}
	ch := nodeChrome(map[string]any{"lang": lang, "path": MarketKeyPath})
	r := htmlResponse(`<!doctype html><html lang="` + lang + `"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<meta name="robots" content="noindex"><title>` + title + ` - OpenWises</title>` + sitekit.ChromeHead() + `<style>` + marketKeyCSS + `</style></head><body class="ow-market-page">` +
		ch.Header() + `<main class="mk-main"><section class="mk-card"><h1>` + title + `</h1>` + body + `</section></main>` + ch.Footer() + marketKeyJS + `</body></html>`)
	r.header.Set("Cache-Control", "no-store")
	r.header.Set("Referrer-Policy", "no-referrer")
	r.header.Set("X-Robots-Tag", "noindex")
	return r
}

const marketKeyCSS = `body{margin:0;font:15px/1.65 system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:var(--owc-text,#12384e);background:var(--owc-bg,#fffdf6)}` +
	`.mk-main{max-width:760px;margin:28px auto 56px;padding:0 16px}.mk-card{background:var(--owc-surface,#fff);border:1px solid var(--owc-line,#eadfbd);border-radius:18px;padding:28px}` +
	`.mk-card h1{font-size:24px;margin:0 0 14px}.mk-card h2{font-size:17px;margin:26px 0 8px}.mk-card ol{padding-left:20px;margin:8px 0}.mk-card li{margin:10px 0}` +
	`code,pre{font:13px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace}.mk-key{display:flex;gap:8px;align-items:stretch;flex-wrap:wrap}` +
	`.mk-key code,.mk-pre{flex:1 1 280px;display:block;padding:12px;background:rgba(15,118,110,.06);border:1px solid rgba(15,118,110,.18);border-radius:10px;overflow-wrap:anywhere;white-space:pre-wrap;margin:0}` +
	`.mk-btn,button{display:inline-block;padding:9px 16px;border:0;border-radius:10px;background:#0f766e;color:#fff;font:inherit;font-size:14px;cursor:pointer;text-decoration:none}` +
	`.mk-btn.ghost{background:none;color:#0f766e;border:1px solid #0f766e}.mk-pre-wrap{position:relative}.mk-pre-wrap .mk-copy{position:absolute;top:8px;right:8px;padding:4px 10px;font-size:12px}` +
	`.muted{color:var(--owc-muted,#64748b);font-size:13px}.error{color:#b42318}.mk-note{margin-top:22px;padding:12px 14px;border-radius:10px;background:rgba(180,35,24,.05);font-size:13px}` +
	`textarea{width:100%;min-height:90px;box-sizing:border-box}`

const marketKeyJS = `<script>document.addEventListener("click",function(e){var b=e.target.closest("[data-copy]");if(!b)return;` +
	`var el=document.getElementById(b.getAttribute("data-copy"));if(!el)return;var txt=el.textContent;var done=function(){var o=b.textContent;b.textContent=b.getAttribute("data-done")||"OK";setTimeout(function(){b.textContent=o},1500)};` +
	`if(navigator.clipboard){navigator.clipboard.writeText(txt).then(done)}else{var r=document.createRange();r.selectNodeContents(el);var s=getSelection();s.removeAllRanges();s.addRange(r);document.execCommand("copy");done()}});</script>`

// marketKeyGuide is the revealed key with plain-words ways to use it
// (owner 2026-11-14: 很多人不知道如何使用).
func (a *App) marketKeyGuide(ctx context.Context, en bool, uid any, secret string, apiOn bool) string {
	t := func(zh, e string) string {
		if en {
			return e
		}
		return zh
	}
	done := t("已复制", "Copied")
	model := "claude-sonnet-4-5"
	if u, err := a.usrGetUser(ctx, a.Store.DB, uid); err == nil && u != nil {
		if plan, _ := usrGetPlan(ctx, a.Store.DB, u["plan_id"]); plan != nil {
			for _, m := range strings.FieldsFunc(pyStr(plan["models"]), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
				if m = strings.TrimSpace(m); m != "" && m != "*" {
					model = m
					break
				}
			}
		}
	}
	center := strings.TrimRight(a.accountCenterURL(ctx, ""), "/")
	k := html.EscapeString(secret)
	curl := "curl " + marketWorkspaceAPI + "/responses \\\n  -H \"Authorization: Bearer " + k + "\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{\"model\": \"" + html.EscapeString(model) + "\", \"input\": \"" + t("你好", "Hello") + "\"}'"
	py := "from openai import OpenAI\n\nclient = OpenAI(base_url=\"" + marketWorkspaceAPI + "\", api_key=\"" + k + "\")\nr = client.responses.create(model=\"" + html.EscapeString(model) + "\", input=\"" + t("你好", "Hello") + "\")\nprint(r.output_text)"
	var b strings.Builder
	if apiOn {
		b.WriteString(regionNoticeHTML(en))
	}
	b.WriteString(`<p>` + t("这是你在本节点的密钥。", "This is your key on this node.") + `</p>`)
	b.WriteString(`<div class="mk-key"><code id="market-key">` + k + `</code><button type="button" class="mk-copy" data-copy="market-key" data-done="` + done + `">` + t("复制", "Copy") + `</button></div>`)
	b.WriteString(`<h2>` + t("怎么用", "How to use it") + `</h2><ol>`)
	b.WriteString(`<li><strong>` + t("网页 IDE（最简单）", "Web IDE (easiest)") + `</strong>：` + t("Claude 和 Codex 已经配好，不用粘贴密钥。", "Claude and Codex are already set up; no need to paste the key.") +
		` <a class="mk-btn" href="/portal">` + t("打开工作台", "Open workspace") + `</a></li>`)
	b.WriteString(`<li><strong>` + t("桌面端", "Desktop app") + `</strong>：` + t("下载后用你的 OpenWises 账号登录，选择这个节点即可，不需要密钥。", "Download it, sign in with your OpenWises account and pick this node. No key needed.") +
		` <a class="mk-btn ghost" href="` + html.EscapeString(center) + `/desktop/">` + t("下载桌面端", "Get the desktop app") + `</a></li>`)
	b.WriteString(`<li><strong>VS Code / ` + t("终端（SSH）", "terminal (SSH)") + `</strong>：` + t("在「我的面板」→「开始使用」里有一步步的说明。", "Step-by-step instructions are in My panel → Getting started.") +
		` <a class="mk-btn ghost" href="/portal">` + t("查看步骤", "See the steps") + `</a></li>`)
	if apiOn {
		b.WriteString(`<li><strong>API</strong>：` + t("只能在你的云端工作区里调用（工作台的终端或程序里）；从工作区以外调用会被拒绝。复制下面任意一段，在工作区里运行：",
			"Works only from inside your cloud workspace (its terminal or your programs there); calls from outside the workspace are refused. Copy either snippet and run it in the workspace:") +
			`<div class="mk-pre-wrap"><pre class="mk-pre" id="mk-curl">` + curl + `</pre><button type="button" class="mk-copy" data-copy="mk-curl" data-done="` + done + `">` + t("复制", "Copy") + `</button></div>` +
			`<div class="mk-pre-wrap" style="margin-top:8px"><pre class="mk-pre" id="mk-py">` + py + `</pre><button type="button" class="mk-copy" data-copy="mk-py" data-done="` + done + `">` + t("复制", "Copy") + `</button></div></li>`)
	}
	b.WriteString(`</ol><p class="mk-note">` + t("请保管好密钥，不要发给别人。在 OpenWises「我的席位」里点「重新生成」会得到新密钥，旧密钥立即失效。这个链接只能用一次。",
		"Keep the key secret. 「Regenerate」 in My seats on OpenWises makes a new key and the old one stops working at once. This link works only once.") + `</p>`)
	b.WriteString(`<p><a class="mk-btn ghost" href="` + html.EscapeString(center) + `/account/subscriptions">` + t("回到我的席位", "Back to My seats") + `</a></p>`)
	return b.String()
}

// marketWorkspaceAPI is the AI endpoint inside a cloud workspace (the node's
// moderation proxy, as the installer wires workspace_gateway_url).
const marketWorkspaceAPI = "http://127.0.0.1:3427/v1"

// GET/POST /market/key — see the file comment.
func (a *App) handleMarketKey(_ http.ResponseWriter, r *http.Request, _ map[string]string) (*response, error) {
	ctx := r.Context()
	en := a.lang(r) == "en"
	t := func(zh, e string) string {
		if en {
			return html.EscapeString(e)
		}
		return html.EscapeString(zh)
	}
	invalid := func() *response {
		resp := marketPage(en, `<p class="error">`+t("链接已失效或已使用。请回到 OpenWises「我的席位」重新点击「查看密钥」。",
			"This link has expired or was already used. Go back to My seats on OpenWises and click Show key again.")+`</p>`+
			`<p><a class="mk-btn" href="`+html.EscapeString(a.accountCenterURL(ctx, "/account/subscriptions"))+`">`+t("回到我的席位", "Back to My seats")+`</a></p>`)
		resp.status = http.StatusForbidden
		return resp
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			return invalid(), nil
		}
		if o := r.Header.Get("Origin"); o != "" && o != canonicalOrigin(a.Settings.BaseURL) {
			return invalid(), nil
		}
	}
	get := func(k string) string {
		if r.Method == http.MethodPost {
			return r.PostForm.Get(k)
		}
		return r.URL.Query().Get(k)
	}
	link, ok := a.checkMarketLink(ctx, get)
	if !ok || link.act == marketActChannel { // a channel link opens only /market/channel
		return invalid(), nil
	}
	if link.act == marketActSSHKey {
		return a.marketSSHKeyPage(r, link, get, en)
	}
	needsKey := a.marketNeedsPubkey(ctx, link.uid)
	apiOn := a.userAPIAccess(ctx, marketUID(link.uid))
	endpoint := ""
	if apiOn { // API sections only for accounts the platform admin enabled
		endpoint = `<p>` + t("接口地址", "Endpoint") + `</p><code>` + html.EscapeString(a.Settings.GatewayPublicURL) + `</code>`
		endpoint = regionNoticeHTML(en) + endpoint
	}
	if r.Method == http.MethodGet {
		hidden := ""
		for _, k := range []string{"seat", "act", "exp", "n", "sig"} {
			hidden += `<input type="hidden" name="` + k + `" value="` + html.EscapeString(get(k)) + `">`
		}
		action := t("显示密钥", "Show key")
		note := ""
		if link.act == "rotate" {
			action = t("生成新密钥", "Create a new key")
			note = `<p class="muted">` + t("旧密钥会立即失效。", "The old key stops working immediately.") + `</p>`
		}
		pub := ""
		if needsKey {
			pub = `<p>` + t("先粘贴你的 SSH 公钥（本节点的 Claude 模型需要通过 SSH 使用）：", "First paste your SSH public key (this node serves Claude models over SSH):") +
				`</p><textarea name="pubkey" required placeholder="ssh-ed25519 AAAA..."></textarea>`
		}
		return marketPage(en, endpoint+`<form method="post" action="`+MarketKeyPath+`">`+hidden+pub+note+`<p><button type="submit">`+action+`</button></p></form>`), nil
	}
	// Claude keys only where Anthropic supports it (owner 2026-11-14): the
	// tunnel's CF-IPCountry; checked before the one-time link is used up.
	if !apiregion.FromEnv(os.Getenv).Allowed(r.Header.Get("Cf-Ipcountry")) && a.marketClaudeUser(ctx, link.uid) {
		resp := marketPage(en, regionNoticeHTML(en)+`<p class="error">`+html.EscapeString(apiregion.Refusal(en))+`</p>`)
		resp.status = http.StatusUnavailableForLegalReasons
		return resp, nil
	}
	// POST: use up the nonce first (a replayed form shows nothing).
	if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM market_nonces WHERE expires_at<?", a.nowUnix()); err != nil {
		return nil, err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO market_nonces(nonce,expires_at) VALUES(?,?)", link.nonce, link.exp); err != nil {
		return invalid(), nil
	}
	actor := "market:" + link.seat
	fail := func(err error) (*response, error) {
		if _, ok := err.(*I18nError); !ok {
			a.logf("instance: market key %s: %v", link.seat, err)
		}
		msg := t("暂时无法显示密钥，请稍后在「我的席位」重试；如仍失败请联系节点。", "The key cannot be shown right now; try again later from My seats, or contact the node.")
		if ie, ok := err.(*I18nError); ok && !en {
			msg = html.EscapeString(ie.Error())
		}
		resp := marketPage(en, `<p class="error">`+msg+`</p>`)
		resp.status = http.StatusConflict
		return resp, nil
	}
	if needsKey {
		if err := a.ideSubmitOwnPubkey(ctx, link.uid, r.PostForm.Get("pubkey"), actor); err != nil {
			return fail(err)
		}
	}
	var secret string
	var err error
	if link.act == "rotate" {
		if u, gerr := a.usrGetUser(ctx, a.Store.DB, link.uid); gerr != nil || u == nil || pyStr(u["status"]) != "active" ||
			(truthy(u["expires_at"]) && usrInt(u["expires_at"]) <= a.nowUnix()) {
			return fail(userErr("账号当前不可用，无法查看 Key。"))
		}
		secret, err = a.usrRotate(ctx, link.uid, actor)
	} else {
		secret, err = a.ideRevealOwnKey(ctx, link.uid)
	}
	if err != nil {
		return fail(err)
	}
	return marketPage(en, a.marketKeyGuide(ctx, en, link.uid, secret, apiOn)), nil
}

// regionNoticeHTML is the always-visible notice about where the API may be
// used (owner 2026-11-14; no close button).
func regionNoticeHTML(en bool) string {
	return `<p class="mk-region" role="note" style="margin:0 0 16px;padding:12px 14px;border-radius:10px;border:1px solid #e0a106;background:#fff6dc;color:#5a3e00;font-weight:600">` +
		html.EscapeString(apiregion.Notice(en)) + `</p>`
}

// marketClaudeUser reports a seat user whose plan includes Claude
// (group claude or all); an unknown user counts as Claude.
func (a *App) marketClaudeUser(ctx context.Context, uid any) bool {
	u, err := a.usrGetUser(ctx, a.Store.DB, uid)
	if err != nil || u == nil {
		return true
	}
	g := pyStr(u["ugroup"])
	return g == "" || g == "claude" || g == "all"
}

// marketUID is a market link's user id as an integer (0 when unknown).
func marketUID(v any) int64 {
	n, _ := toInt64(v)
	return n
}
