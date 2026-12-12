package hubroutes

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"openwises/platform/internal/i18n"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/sitekit"
)

// owner.go ports instance_owner_page.py (OwnerPages): thin browser
// forms over the recent-owner confirmation/consent APIs. Every
// failure lands on the same generic 403 sign-in page — no exception
// values, codes, credentials or foreign instance metadata leak.

const (
	ownerAuthorizePath = "/instances/v1/onboarding/authorize"
	ownerNetworkPath   = "/instances/v1/onboarding/network"
)

// OwnerShell renders a portal shell page with the owner pages'
// response headers (portal_web.shell via OwnerPages.response).
type OwnerShell interface {
	RenderOwnerPage(w http.ResponseWriter, r *http.Request, title, body string, status int)
}

var pyEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"'", "&#x27;",
)

func pyEsc(s string) string { return pyEscaper.Replace(s) }

func ownerFormStart(action, csrf string) string {
	return `<form method="post" action="` + action + `"><input type="hidden" name="csrf" value="` + pyEsc(csrf) + `">`
}

// ownerLang is the customer-plane language rule
// (sitekit.RequestLanguage), the same one the portal shell applies to
// these pages, so shell, title and body never mix languages. The body
// is zh or en (i18n.Base); the shell translates the other languages.
func ownerLang(r *http.Request) string {
	lang, _ := sitekit.RequestLanguage(r)
	return i18n.Base(lang)
}

var ownerLengthRe = regexp.MustCompile(`^[0-9]{1,4}$`)

// ownerFields parses a query string or form body the way
// OwnerPages.fields does: parse_qs with strict parsing, every key
// exactly one value.
func ownerFields(raw string) (map[string]string, error) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return nil, errRejected
	}
	out := map[string]string{}
	for k, vs := range values {
		if len(vs) != 1 {
			return nil, errRejected
		}
		out[k] = vs[0]
	}
	return out, nil
}

func ownerKeysAre(values map[string]string, keys ...string) bool {
	if len(values) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := values[k]; !ok {
			return false
		}
	}
	return true
}

func (rt *Runtime) ownerPage(w http.ResponseWriter, r *http.Request) {
	lang := ownerLang(r)
	en := lang == "en"
	text := func(zh, eng string) string {
		if en {
			return eng
		}
		return zh
	}
	title := text("软件实例绑定", "Software instance connection")
	// Why the page cannot show its button (owner 2026-11-13: a signed-in
	// owner saw no 同意 button and no way on): not signed in, signed in
	// longer ago than the 5-minute recent sign-in the consent needs, or
	// the request expired. The sign-in link returns to this page.
	reason := ""
	back := ownerReturnPath(r)
	signInPage := func() {
		login := "/account/login"
		if back != "" {
			login += "?" + url.Values{"next": {back}}.Encode()
		}
		var msg, button string
		switch reason {
		case "reauth":
			msg = text("为了安全，确认节点前需要在 5 分钟内重新登录一次。请点下面的按钮重新登录，登录后会自动回到本页。",
				"For safety, confirming a node needs a sign-in within the last 5 minutes. Sign in again below; you come straight back to this page.")
			button = text("重新登录并继续", "Sign in again and continue")
		case "expired":
			msg = text("这个确认链接已过期或已使用（链接 10 分钟内有效）。请回到节点，按提示重新获取确认链接。",
				"This confirmation link has expired or was already used (links are valid for 10 minutes). Get a new link from the node.")
		case "signin":
			msg = text("请先登录拥有这个节点的 OpenWises 账号，登录后会自动回到本页。",
				"Sign in with the OpenWises account that owns this node; you come straight back to this page.")
			button = text("登录", "Sign in")
		default:
			msg = text("请先用拥有这个节点的 OpenWises 账号登录，并在 5 分钟内完成登录后再确认。链接过期时，请回到节点重新获取。",
				"Sign in with the OpenWises account that owns this node within the last 5 minutes, then confirm. If the link expired, get a new one from the node.")
			button = text("登录", "Sign in")
		}
		body := `<h1>` + title + `</h1><div class="panel"><p id="owner-reason" data-reason="` + pyEsc(reason) + `">` + pyEsc(msg) + `</p>`
		if button != "" {
			body += `<p><a class="button" href="` + pyEsc(login) + `">` + pyEsc(button) + `</a></p>`
		}
		rt.Shell.RenderOwnerPage(w, r, title, body+`</div>`, http.StatusForbidden)
	}
	method := r.Method
	if method != http.MethodGet && method != http.MethodPost {
		rt.Shell.RenderOwnerPage(w, r, title, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	service := rt.Service
	handle := rt.OwnerHandle(r)
	session, err := service.LoadSession(handle)
	if err != nil || session == nil {
		reason = "signin"
		signInPage()
		return
	}
	if uid, _ := session["uid"].(string); uid == "" {
		reason = "signin"
	}
	csrf, _ := session["csrf"].(string)
	var origin string
	if method == http.MethodGet {
		origin = service.Store.Origin
	} else {
		origin = r.Header.Get("Origin")
	}
	owner, err := service.Owner(handle, origin, csrf)
	if err != nil {
		var pe *identity.PairingError
		if reason == "" && errors.As(err, &pe) && pe.Code == "recent_auth_required" {
			reason = "reauth"
		}
		signInPage()
		return
	}
	var values map[string]string
	if method == http.MethodGet {
		values, err = ownerFields(r.URL.RawQuery)
		if err != nil {
			signInPage()
			return
		}
		// ?lang= picks the page language only; it is not a form field.
		if v, ok := values["lang"]; ok && (v == "en" || v == "zh") {
			delete(values, "lang")
		}
	} else {
		if r.URL.RawQuery != "" ||
			strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/x-www-form-urlencoded" ||
			!ownerLengthRe.MatchString(effectiveContentLength(r)) {
			signInPage()
			return
		}
		raw, outcome := readBody(r, ownerLengthRe, 4096)
		if outcome != bodyOK {
			signInPage()
			return
		}
		for _, b := range raw {
			if b > 0x7f {
				signInPage()
				return
			}
		}
		values, err = ownerFields(string(raw))
		if err != nil || values["csrf"] != csrf {
			signInPage()
			return
		}
	}
	path := r.URL.Path
	if path == ownerAuthorizePath {
		rt.ownerAuthorize(w, r, values, handle, origin, csrf, owner, title, text, func() {
			if reason == "" {
				reason = "expired"
			}
			signInPage()
		}, &reason)
		return
	}
	rt.ownerNetwork(w, r, values, handle, origin, csrf, owner, title, text, signInPage)
}

func (rt *Runtime) ownerAuthorize(w http.ResponseWriter, r *http.Request, values map[string]string,
	handle, origin, csrf, owner, title string, text func(zh, eng string) string, expiredPage func(), reason *string) {
	signInPage := func() {
		*reason = "invalid"
		expiredPage()
	}
	service := rt.Service
	if r.Method == http.MethodGet {
		if !ownerKeysAre(values, "request_id") {
			signInPage()
			return
		}
	} else if !ownerKeysAre(values, "request_id", "csrf", "mode") && !ownerKeysAre(values, "request_id", "csrf", "mode", "auto_network") {
		signInPage()
		return
	}
	preview, err := service.Preview(handle, origin, csrf, values["request_id"])
	if err != nil {
		var pe *identity.PairingError
		if errors.As(err, &pe) && pe.Code == "invalid_grant" {
			*reason = ""
			expiredPage()
			return
		}
		signInPage()
		return
	}
	if r.Method == http.MethodGet {
		prior := false
		store := service.Store
		_ = store.WithConn(func(c *identity.Conn) error {
			row, err := c.QueryRow(`SELECT 1 AS one FROM instance_registrations WHERE issuer=? AND site_id=? AND instance_id=?`,
				store.Origin, store.SiteID, preview.InstanceID)
			prior = err == nil && row != nil
			return nil
		})
		mode := "connect"
		button := text("确认绑定", "Confirm connection")
		if prior {
			mode = "recover"
			button = text("确认替换已有连接", "Confirm replacement of existing connection")
		}
		body := `<h1>` + title + `</h1><div class="panel"><p>` + text(
			"确认将安装程序连接到当前官网账号。后续心跳和恢复由程序自动处理。",
			"Connect this installer to your current website account. Subsequent heartbeats and retries run automatically.") +
			`</p><p>` + text("实例：", "Instance: ") + pyEsc(preview.InstanceID) + `</p>` +
			ownerFormStart(ownerAuthorizePath, csrf) +
			`<input type="hidden" name="request_id" value="` + pyEsc(values["request_id"]) +
			`"><input type="hidden" name="mode" value="` + mode +
			`">` + ownerListingConsentHTML(text) +
			`<button type="submit">` + button + `</button></form></div>`
		rt.Shell.RenderOwnerPage(w, r, title, body, http.StatusOK)
		return
	}
	if values["mode"] != "connect" && values["mode"] != "recover" {
		signInPage()
		return
	}
	var result *identity.IssueResult
	if values["mode"] == "recover" {
		if rt.Recovery == nil {
			signInPage()
			return
		}
		result, err = rt.Recovery.Confirm(handle, origin, csrf, values["request_id"])
	} else {
		result, err = service.Confirm(handle, origin, csrf, values["request_id"])
	}
	if err != nil || rt.Handoff == nil {
		signInPage()
		return
	}
	auto, err := rt.approved(values["request_id"], preview.InstanceID, owner, result, values["auto_network"] == "1")
	if err != nil {
		signInPage()
		return
	}
	next := `<p><a href="` + ownerNetworkPath + `?instance_id=` + pyEsc(preview.InstanceID) + `">` + text(
		"安装程序连接成功后，确认自动接入与联盟展示",
		"After the installer connects, confirm automatic networking and public listing") + `</a></p>`
	if auto {
		next = `<p>` + text("节点连接后会自动接入网络、获得公网地址并在「全球节点列表」展示，不用再做别的。",
			"Once the node connects it joins the network, gets its public address and shows on Global Nodes List; nothing else to do.") + `</p>`
	}
	body := `<h1>` + text("已确认绑定", "Connection approved") + `</h1><div class="panel"><p>` + text(
		"安装程序将凭自己的私钥自动完成绑定，无需复制或发送授权码。",
		"The installer will finish using its private key. No authorization code needs to be copied or shared.") +
		`</p>` + next + `</div>`
	rt.Shell.RenderOwnerPage(w, r, title, body, http.StatusOK)
}

// ownerListingConsentHTML is the listing consent of 「确认绑定」, asked
// once in the bind step (Kris 11-22): visible, ticked by default. The
// ticked box records instance_network_consent_pending, which 我的节点
// counts as consent (「公开中」 until the node is online, then 「已公开」).
func ownerListingConsentHTML(text func(zh, eng string) string) string {
	return `<p><label><input type="checkbox" name="auto_network" value="1" checked> ` +
		text("接入网络并在「全球节点列表」公开展示这个节点", "Connect this node and show it publicly on the Global Nodes List") +
		`</label></p><p class="small">` + text("只公开节点网页，SSH 等其他服务不公开。开售套餐前不会卖出任何席位；之后可在节点页取消公开。",
		"Only the node's web pages are public; SSH and other services stay private. Nothing is sold until you put plans on sale; you can stop listing it on the node's page later.") + `</p>`
}

func (rt *Runtime) ownerNetwork(w http.ResponseWriter, r *http.Request, values map[string]string,
	handle, origin, csrf, owner, title string, text func(zh, eng string) string, signInPage func()) {
	service := rt.Service
	if r.Method == http.MethodGet {
		if !ownerKeysAre(values, "instance_id") {
			signInPage()
			return
		}
	} else if !ownerKeysAre(values, "instance_id", "csrf", "enabled") {
		signInPage()
		return
	}
	instanceID := values["instance_id"]
	requireActive := r.Method == http.MethodGet || values["enabled"] == "1"
	store := service.Store
	now := store.Now()
	enabled := false
	snapErr := store.WithConn(func(c *identity.Conn) error {
		snapshot, err := service.Snapshot(c, instanceID, now, requireActive)
		if err != nil {
			return err
		}
		if err := snapshot.Binding.RequireOwner(owner); err != nil {
			return err
		}
		if r.Method == http.MethodGet && rt.Reports != nil {
			// Current consent, counted only when it is bound to the device
			// the instance is registered with now (what network reports and
			// the connector accept; recovery carries an allowed policy to the
			// new device). An unreadable or stale policy shows "not enabled",
			// so the owner can turn it on again for the current device.
			if row, err := c.QueryRow(`SELECT p.allowed AS allowed FROM instance_network_policy p
                JOIN instance_registrations g ON g.instance_id=p.instance_id AND g.device_id=p.device_id AND g.owner_id=p.owner_id
                WHERE p.instance_id=? AND p.owner_id=?`,
				instanceID, owner); err == nil && row != nil {
				enabled = row.Int("allowed") == 1
			}
		}
		return nil
	})
	if snapErr != nil {
		signInPage()
		return
	}
	// -16: one reading of the networking state for this page and the
	// card's 自动联网 switch (nodeinstall AutoNetworkOn).
	if rt.Install != nil && r.Method == http.MethodGet {
		enabled = rt.Install.AutoNetworkOn(instanceID)
	}
	if r.Method == http.MethodPost {
		if values["enabled"] != "0" && values["enabled"] != "1" {
			signInPage()
			return
		}
		if rt.Reports == nil {
			signInPage()
			return
		}
		on := values["enabled"] == "1"
		if on && rt.Install != nil && rt.Install.Suspended(instanceID) {
			// An administrator's suspension stays authoritative.
			rt.Shell.RenderOwnerPage(w, r, title, `<h1>`+title+`</h1><p>`+text("这个节点已被平台暂停，暂时不能打开自动联网。",
				"This node is suspended by the platform, so auto networking can't be turned on for now.")+`</p>`, http.StatusForbidden)
			return
		}
		if _, err := rt.Reports.Consent(handle, origin, csrf, instanceID, on); err != nil {
			signInPage()
			return
		}
		// The card switch writes the same state (one source of truth).
		if rt.Install != nil {
			if err := rt.Install.SetAutoNetwork(owner, instanceID, on); err != nil {
				log.Printf("hubroutes: auto network switch not synced")
			}
		}
		body := `<h1>` + text("接入偏好已保存", "Networking preference saved") + `</h1><p>` + text(
			"程序将自动核验并处理；只有真实 HTTPS 和心跳通过后才展示节点。",
			"The program will reconcile this automatically. A node is listed only after real HTTPS and heartbeat verification.") + `</p>`
		rt.Shell.RenderOwnerPage(w, r, title, body, http.StatusOK)
		return
	}
	rt.Shell.RenderOwnerPage(w, r, title, ownerNetworkBody(text, csrf, instanceID, enabled), http.StatusOK)
}

// ownerNetworkStyle lays out the network consent page with the site
// tokens: one status line, one primary action, the withdraw action as a
// red-tinted outline button behind a confirm step; side by side on
// desktop, stacked full width on phones.
const ownerNetworkStyle = `<style>
.ow-net .ow-net-status{display:flex;align-items:center;gap:8px;margin:0 0 12px;font-weight:600}
.ow-net .ow-net-dot{flex:none;width:10px;height:10px;border-radius:50%;background:var(--openwises-faint,#8fa3ba)}
.ow-net .ow-net-dot.on{background:var(--openwises-success,#1d7a3a)}
.ow-net .ow-net-actions{display:flex;flex-wrap:wrap;align-items:flex-start;gap:12px;margin-top:18px}
.ow-net .ow-net-actions form{margin:0}
.ow-net .ow-net-actions button,.ow-net .ow-net-state,.ow-net .ow-net-withdraw>summary{display:inline-flex;align-items:center;justify-content:center;box-sizing:border-box;min-height:var(--openwises-control-height,44px);padding:8px 18px;border-radius:var(--openwises-radius-sm,10px);font:inherit;font-weight:600;line-height:1.3;margin:0}
.ow-net .ow-net-state{border:1px solid var(--openwises-border,#d2e5f4);background:var(--openwises-success-bg,#e7f6ec);color:var(--openwises-success,#1d7a3a)}
.ow-net .ow-net-withdraw{margin:0;padding:0;border:0;background:none;box-shadow:none}
.ow-net .ow-net-withdraw>summary{list-style:none;cursor:pointer;border:1px solid color-mix(in srgb,var(--openwises-danger,#a33d32) 45%,transparent);background:transparent;color:var(--openwises-danger,#a33d32)}
.ow-net .ow-net-withdraw>summary::-webkit-details-marker{display:none}
.ow-net .ow-net-withdraw[open]>summary{display:none}
.ow-net .ow-net-confirm{padding:14px 16px;border:1px solid color-mix(in srgb,var(--openwises-danger,#a33d32) 45%,transparent);border-radius:var(--openwises-radius-sm,10px);background:var(--openwises-danger-bg,#fff0ec)}
.ow-net .ow-net-confirm p{margin:0 0 10px}
.ow-net .ow-net-confirm .ow-net-row{display:flex;flex-wrap:wrap;gap:12px}
.ow-net button.ow-net-danger{border:1px solid var(--openwises-danger,#a33d32);background:var(--openwises-danger,#a33d32);color:#fff;cursor:pointer}
.ow-net a.ow-net-cancel{display:inline-flex;align-items:center;min-height:var(--openwises-control-height,44px)}
html[data-openwises-color-scheme="dark"] .ow-net .ow-net-dot.on{background:#57c98a}
html[data-openwises-color-scheme="dark"] .ow-net .ow-net-state{background:#183e35!important;color:#b6efcf!important;border-color:#57957d!important}
html[data-openwises-color-scheme="dark"] .ow-net .ow-net-withdraw{background:none!important;box-shadow:none!important}
html[data-openwises-color-scheme="dark"] .ow-net .ow-net-withdraw>summary{color:#ffccd3!important;border-color:#b96a79!important}
html[data-openwises-color-scheme="dark"] .ow-net .ow-net-confirm{background:#482830!important;border-color:#b96a79!important}
html[data-openwises-color-scheme="dark"] .ow-net .ow-net-confirm p{color:#ffccd3!important}
html[data-openwises-color-scheme="dark"] .ow-net button.ow-net-danger{background:#b96a79!important;border-color:#b96a79!important;color:#fff!important}
@media(max-width:600px){.ow-net .ow-net-actions{flex-direction:column;align-items:stretch}.ow-net .ow-net-actions form,.ow-net .ow-net-actions button,.ow-net .ow-net-state,.ow-net .ow-net-withdraw>summary,.ow-net .ow-net-confirm .ow-net-row button{width:100%}}
</style>`

// ownerNetworkBody is the consent page: status, plain copy, the one
// action that applies.
func ownerNetworkBody(text func(zh, eng string) string, csrf, instanceID string, enabled bool) string {
	form := func(value string) string {
		return ownerFormStart(ownerNetworkPath, csrf) + `<input type="hidden" name="instance_id" value="` + pyEsc(instanceID) +
			`"><input type="hidden" name="enabled" value="` + value + `">`
	}
	dot, state := `<span class="ow-net-dot" aria-hidden="true"></span>`, text("未启用", "Off")
	if enabled {
		dot, state = `<span class="ow-net-dot on" aria-hidden="true"></span>`, text("已启用", "On")
	}
	body := ownerNetworkStyle + `<h1>` + text("自动接入与联盟展示", "Automatic networking and listing") +
		`</h1><div class="panel ow-net"><p class="ow-net-status">` + dot + text("当前状态：", "Status: ") + state + `</p><p>` + text(
		"启用后，你的节点网页会通过 OpenWises 安全通道对外开放，并在全球节点列表中展示。SSH 和电脑上的其他服务不会公开。",
		"When on, your node's web pages are reachable through a secure OpenWises connection and listed in the Global Nodes List. SSH and other services on your computer stay private.") +
		`</p><div class="ow-net-actions">`
	if !enabled {
		body += form("1") + `<button type="submit">` + text("启用", "Turn on") + `</button></form>`
	} else {
		body += `<span class="ow-net-state">✓ ` + text("已启用", "On") + `</span>` +
			`<details class="ow-net-withdraw"><summary>` + text("撤回接入和节点展示", "Withdraw networking and listing") +
			`</summary><div class="ow-net-confirm"><p>` + text(
			"撤回后，节点网页不再对外开放，也不再在联盟中展示。确定撤回吗？",
			"Your node's web pages will no longer be reachable or listed. Withdraw?") +
			`</p><div class="ow-net-row">` + form("0") + `<button type="submit" class="ow-net-danger">` + text("确定撤回", "Withdraw") +
			`</button></form><a class="ow-net-cancel" href="` + ownerNetworkPath + `?instance_id=` + pyEsc(instanceID) + `">` +
			text("取消", "Cancel") + `</a></div></div></details>`
	}
	return body + `</div></div>`
}

var ownerReturnRequestRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ownerReturnPath is this page as a sign-in return path (only the
// request or instance id; "" when it is not one).
func ownerReturnPath(r *http.Request) string {
	q := r.URL.Query()
	switch r.URL.Path {
	case ownerAuthorizePath:
		if id := q.Get("request_id"); ownerReturnRequestRe.MatchString(id) {
			return ownerAuthorizePath + "?" + url.Values{"request_id": {id}}.Encode()
		}
	case ownerNetworkPath:
		if id := q.Get("instance_id"); ownerReturnRequestRe.MatchString(id) {
			return ownerNetworkPath + "?" + url.Values{"instance_id": {id}}.Encode()
		}
	}
	return ""
}
