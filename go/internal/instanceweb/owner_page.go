package instanceweb

// Local owner page (node 1.0.16, Desktop 「打开节点管理」 when the node runs on
// the same machine): OpenWises Desktop asks the owner API for a one-time
// URL (POST /owner/v1/session, owner key), opens it in the browser, and the
// page gets a loopback-only session cookie (12 h). The page shows the node
// status and its AI accounts and lets the owner connect (接入订阅) or remove
// an account, reusing the owner API flows. The owner key never reaches the
// page. Only Host 127.0.0.1/localhost is served (no DNS rebinding), POSTs
// must come from the page itself (Origin), cookies are HttpOnly and
// SameSite=Strict.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	ownerPageTicketTTL  = 60 * time.Second
	ownerPageSessionTTL = 12 * time.Hour
	ownerPageCookie     = "ow_owner"
)

type ownerPageState struct {
	tickets  map[string]time.Time // one-time URL token -> expiry
	sessions map[string]time.Time // cookie -> expiry
	csrf     map[string]string    // cookie -> csrf token
}

func ownerRandom() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (o *OwnerAPI) pageState() *ownerPageState {
	if o.page == nil {
		o.page = &ownerPageState{tickets: map[string]time.Time{}, sessions: map[string]time.Time{}, csrf: map[string]string{}}
	}
	return o.page
}

// ownerLocalHost reports whether the Host header names this machine's loopback.
func ownerLocalHost(r *http.Request) bool {
	h, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		h = r.Host
	}
	return h == "127.0.0.1" || h == "localhost" || h == "[::1]" || h == "::1"
}

// session (POST /owner/v1/session, owner key): a one-time page URL.
func (o *OwnerAPI) session(w http.ResponseWriter, r *http.Request) {
	tok := ownerRandom()
	o.mu.Lock()
	st := o.pageState()
	now := o.Now()
	for k, exp := range st.tickets {
		if now.After(exp) {
			delete(st.tickets, k)
		}
	}
	st.tickets[tok] = now.Add(ownerPageTicketTTL)
	o.mu.Unlock()
	port := o.pagePort()
	ownerJSON(w, 200, map[string]any{"url": "http://127.0.0.1:" + port + "/owner/?t=" + tok, "expires_in": int(ownerPageTicketTTL / time.Second)})
}

func (o *OwnerAPI) pagePort() string {
	if o.PagePort == "" {
		return "18768"
	}
	return o.PagePort
}

// OwnerPagePort is the port in the one-time page URL (1.0.16.1): an explicit
// OPENWISES_OWNER_PAGE_PORT wins; in a container (any-peer listener) the host
// publishes 18768; a native node is reached on its own listen port.
func OwnerPagePort(listen string, container bool, override string) string {
	if p, err := strconv.Atoi(strings.TrimSpace(override)); err == nil && p > 0 && p < 65536 {
		return strconv.Itoa(p)
	}
	if container {
		return "18768"
	}
	if _, port, err := net.SplitHostPort(listen); err == nil && port != "" && port != "0" {
		return port
	}
	return "18768"
}

// pageSession returns the signed-in cookie value ("" = none).
func (o *OwnerAPI) pageSession(r *http.Request) string {
	c, err := r.Cookie(ownerPageCookie)
	if err != nil || len(c.Value) != 48 {
		return ""
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	st := o.pageState()
	exp, ok := st.sessions[c.Value]
	if !ok || o.Now().After(exp) {
		delete(st.sessions, c.Value)
		delete(st.csrf, c.Value)
		return ""
	}
	return c.Value
}

// servePage handles /owner/… without the owner key (cookie session).
func (o *OwnerAPI) servePage(w http.ResponseWriter, r *http.Request) {
	if !ownerLocalHost(r) {
		ownerErr(w, 403, "forbidden", "仅限本机访问。", "Local access only.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	lang := ownerLang(r)
	if o.stub != nil && r.URL.Path == "/owner/stub-authorize" && r.Method == http.MethodGet {
		o.stub.authorizePage(w, r, o.Now())
		return
	}
	// one-time ticket -> session cookie
	if t := r.URL.Query().Get("t"); t != "" && r.Method == http.MethodGet {
		o.mu.Lock()
		st := o.pageState()
		exp, ok := st.tickets[t]
		delete(st.tickets, t)
		sid := ""
		if ok && !o.Now().After(exp) {
			sid = ownerRandom()
			st.sessions[sid] = o.Now().Add(ownerPageSessionTTL)
			st.csrf[sid] = ownerRandom()
		}
		o.mu.Unlock()
		if sid == "" {
			o.renderPage(w, r, lang, "", map[string]any{"expired": true})
			return
		}
		http.SetCookie(w, &http.Cookie{Name: ownerPageCookie, Value: sid, Path: "/owner/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(ownerPageSessionTTL / time.Second)})
		dest := "/owner/"
		if l := r.URL.Query().Get("lang"); l != "" {
			dest += "?lang=" + ownerPageLang(l) // Desktop passes its language
		}
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	sid := o.pageSession(r)
	if sid == "" {
		o.renderPage(w, r, lang, "", map[string]any{"expired": true})
		return
	}
	o.mu.Lock()
	csrf := o.pageState().csrf[sid]
	o.mu.Unlock()
	if r.Method == http.MethodPost {
		origin := r.Header.Get("Origin")
		if u, err := url.Parse(origin); origin != "" && (err != nil || u.Host != r.Host) || r.FormValue("csrf") != csrf {
			ownerErr(w, 403, "forbidden", "请从节点管理页操作。", "Use the node management page.")
			return
		}
		switch r.URL.Path {
		case "/owner/start":
			fam := r.FormValue("family")
			rec := &captureWriter{h: http.Header{}}
			o.start(rec, r, map[string]string{"family": fam})
			var out map[string]any
			_ = json.Unmarshal(rec.body, &out)
			o.renderPage(w, r, lang, csrf, map[string]any{"flow": out, "family": fam, "status": rec.status})
			return
		case "/owner/finish":
			rec := &captureWriter{h: http.Header{}}
			in := map[string]string{"flow": r.FormValue("flow")}
			if v := strings.TrimSpace(r.FormValue("code")); strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
				in["callback"] = v // the full address the sign-in sent the browser to
			} else {
				in["code"] = v
			}
			o.finish(rec, r, in)
			ok := rec.status == 200
			o.renderPage(w, r, lang, csrf, map[string]any{"done": ok, "failed": !ok})
			return
		case "/owner/remove":
			rec := &captureWriter{h: http.Header{}}
			o.remove(rec, r, r.FormValue("ref"))
			o.renderPage(w, r, lang, csrf, map[string]any{"removed": rec.status == 200, "failed": rec.status != 200})
			return
		case "/owner/logout":
			o.mu.Lock()
			delete(o.pageState().sessions, sid)
			delete(o.pageState().csrf, sid)
			o.mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: ownerPageCookie, Value: "", Path: "/owner/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			o.renderPage(w, r, lang, "", map[string]any{"expired": true})
			return
		}
	}
	o.renderPage(w, r, lang, csrf, nil)
}

// captureWriter records an inner handler's JSON answer.
type captureWriter struct {
	h      http.Header
	status int
	body   []byte
}

func (c *captureWriter) Header() http.Header { return c.h }
func (c *captureWriter) WriteHeader(s int)   { c.status = s }
func (c *captureWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = 200
	}
	c.body = append(c.body, b...)
	return len(b), nil
}

// remove takes an account off the gateway by its ref.
func (o *OwnerAPI) remove(w http.ResponseWriter, r *http.Request, ref string) {
	if o.stub != nil {
		if !o.stub.remove(ref) {
			ownerErr(w, 404, "not_found", "没有这个账号。", "No such account.")
			return
		}
		ownerJSON(w, 200, map[string]any{})
		return
	}
	src := gwaSeats(o.App)
	if src == nil || src.cli == nil {
		ownerErr(w, 503, "unavailable", "暂时无法删除账号，请稍后再试。", "Accounts cannot be removed right now; try again shortly.")
		return
	}
	out, err := src.raw(r.Context())
	if err != nil {
		ownerErr(w, 503, "gateway_unavailable", "暂时读不到网关账号，请稍后再试。", "The gateway accounts cannot be read right now; try again shortly.")
		return
	}
	var rows []struct {
		Agent string `json:"agent"`
		User  string `json:"user"`
	}
	_ = json.Unmarshal([]byte(strings.TrimSpace(out)), &rows)
	for _, a := range rows {
		if (a.Agent == "claude" || a.Agent == "codex") && a.User != "" && upstreamRef(a.Agent, a.User) == ref {
			if _, err := src.cli([]string{"accounts", "remove", a.Agent, a.User}); err != nil {
				ownerErr(w, 503, "unavailable", "删除失败，请稍后再试。", "The account could not be removed; try again shortly.")
				return
			}
			src.mu.Lock()
			src.at = time.Time{} // the next list reads the gateway again
			src.mu.Unlock()
			_ = o.App.audit(context.Background(), nil, ownerAPIOwner, "owner.upstream.remove", a.Agent, ref)
			ownerJSON(w, 200, map[string]any{})
			return
		}
	}
	ownerErr(w, 404, "not_found", "没有这个账号。", "No such account.")
}

func ownerLang(r *http.Request) string {
	if l := r.URL.Query().Get("lang"); l != "" {
		return ownerPageLang(l)
	}
	return ownerPageLang(r.Header.Get("Accept-Language"))
}

func ownerPageLang(s string) string {
	l := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(l, "zh") {
		return "zh"
	}
	if len(l) >= 2 {
		if _, ok := ownerPageText["title"][l[:2]]; ok {
			return l[:2]
		}
	}
	return "en"
}

var ownerPageText = map[string]map[string]string{
	"title":          {"en": "Node management (this computer)", "zh": "节点管理（本机）", "vi": "Quản lý nút (máy này)", "fr": "Gestion du nœud (cet ordinateur)", "de": "Knotenverwaltung (dieser Computer)", "es": "Gestión del nodo (este equipo)", "id": "Pengelolaan node (komputer ini)", "th": "จัดการโหนด (เครื่องนี้)"},
	"expired":        {"en": "This link has expired. Open node management again from OpenWises Desktop.", "zh": "链接已失效，请在 OpenWises 桌面端重新打开「节点管理」。", "vi": "Liên kết đã hết hạn. Hãy mở lại quản lý nút từ OpenWises Desktop.", "fr": "Ce lien a expiré. Rouvrez la gestion du nœud depuis OpenWises Desktop.", "de": "Der Link ist abgelaufen. Öffnen Sie die Knotenverwaltung erneut in OpenWises Desktop.", "es": "El enlace caducó. Vuelve a abrir la gestión del nodo desde OpenWises Desktop.", "id": "Tautan kedaluwarsa. Buka lagi pengelolaan node dari OpenWises Desktop.", "th": "ลิงก์หมดอายุ เปิดการจัดการโหนดอีกครั้งจาก OpenWises Desktop"},
	"node":           {"en": "Node", "zh": "节点", "vi": "Nút", "fr": "Nœud", "de": "Knoten", "es": "Nodo", "id": "Node", "th": "โหนด"},
	"version":        {"en": "Version", "zh": "版本", "vi": "Phiên bản", "fr": "Version", "de": "Version", "es": "Versión", "id": "Versi", "th": "เวอร์ชัน"},
	"accounts":       {"en": "AI accounts", "zh": "AI 账号", "vi": "Tài khoản AI", "fr": "Comptes IA", "de": "KI-Konten", "es": "Cuentas de IA", "id": "Akun AI", "th": "บัญชี AI"},
	"none":           {"en": "No AI account yet. Connect one below.", "zh": "还没有 AI 账号，请在下方接入。", "vi": "Chưa có tài khoản AI. Hãy kết nối bên dưới.", "fr": "Aucun compte IA. Connectez-en un ci-dessous.", "de": "Noch kein KI-Konto. Unten verbinden.", "es": "Aún no hay cuentas de IA. Conecta una abajo.", "id": "Belum ada akun AI. Hubungkan di bawah.", "th": "ยังไม่มีบัญชี AI เชื่อมต่อด้านล่าง"},
	"connect":        {"en": "Connect subscription", "zh": "接入订阅", "vi": "Kết nối gói", "fr": "Connecter un abonnement", "de": "Abo verbinden", "es": "Conectar suscripción", "id": "Hubungkan langganan", "th": "เชื่อมต่อการสมัคร"},
	"open":           {"en": "Open the sign-in page ↗", "zh": "打开登录页面 ↗", "vi": "Mở trang đăng nhập ↗", "fr": "Ouvrir la page de connexion ↗", "de": "Anmeldeseite öffnen ↗", "es": "Abrir la página de inicio de sesión ↗", "id": "Buka halaman masuk ↗", "th": "เปิดหน้าลงชื่อเข้าใช้ ↗"},
	"paste":          {"en": "Paste the code shown after sign-in (or the full address you were sent to):", "zh": "粘贴登录后显示的代码（或跳转后的完整地址）：", "vi": "Dán mã hiển thị sau khi đăng nhập (hoặc địa chỉ đầy đủ):", "fr": "Collez le code affiché après la connexion (ou l’adresse complète) :", "de": "Den nach der Anmeldung angezeigten Code (oder die volle Adresse) einfügen:", "es": "Pega el código que aparece tras iniciar sesión (o la dirección completa):", "id": "Tempel kode yang muncul setelah masuk (atau alamat lengkap):", "th": "วางรหัสที่แสดงหลังลงชื่อเข้าใช้ (หรือที่อยู่เต็ม):"},
	"finish":         {"en": "Finish", "zh": "完成", "vi": "Hoàn tất", "fr": "Terminer", "de": "Fertig", "es": "Terminar", "id": "Selesai", "th": "เสร็จสิ้น"},
	"done":           {"en": "Connected.", "zh": "已接入。", "vi": "Đã kết nối.", "fr": "Connecté.", "de": "Verbunden.", "es": "Conectado.", "id": "Terhubung.", "th": "เชื่อมต่อแล้ว"},
	"failed":         {"en": "That did not work. Start again.", "zh": "未成功，请重新开始。", "vi": "Không thành công. Hãy thử lại.", "fr": "Échec. Recommencez.", "de": "Hat nicht geklappt. Bitte neu beginnen.", "es": "No funcionó. Empieza de nuevo.", "id": "Gagal. Mulai lagi.", "th": "ไม่สำเร็จ เริ่มใหม่"},
	"remove":         {"en": "Remove", "zh": "移除", "vi": "Gỡ", "fr": "Retirer", "de": "Entfernen", "es": "Quitar", "id": "Hapus", "th": "ลบ"},
	"removed":        {"en": "Removed.", "zh": "已移除。", "vi": "Đã gỡ.", "fr": "Retiré.", "de": "Entfernt.", "es": "Quitada.", "id": "Dihapus.", "th": "ลบแล้ว"},
	"signout":        {"en": "Sign out", "zh": "退出", "vi": "Đăng xuất", "fr": "Se déconnecter", "de": "Abmelden", "es": "Cerrar sesión", "id": "Keluar", "th": "ออกจากระบบ"},
	"more":           {"en": "Full node management on openwises.com ↗", "zh": "在 openwises.com 管理节点 ↗", "vi": "Quản lý nút đầy đủ trên openwises.com ↗", "fr": "Gestion complète sur openwises.com ↗", "de": "Volle Verwaltung auf openwises.com ↗", "es": "Gestión completa en openwises.com ↗", "id": "Kelola node di openwises.com ↗", "th": "จัดการโหนดเต็มรูปแบบที่ openwises.com ↗"},
	"st_ok":          {"en": "OK", "zh": "正常", "vi": "Bình thường", "fr": "OK", "de": "OK", "es": "OK", "id": "OK", "th": "ปกติ"},
	"st_needs_login": {"en": "Sign in again", "zh": "需重新登录", "vi": "Cần đăng nhập lại", "fr": "Reconnexion requise", "de": "Neu anmelden", "es": "Vuelve a iniciar sesión", "id": "Perlu masuk lagi", "th": "ต้องลงชื่อเข้าใช้ใหม่"},
}

var ownerPageTmpl = template.Must(template.New("owner").Parse(`<!doctype html><html lang="{{.Lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.T.title}}</title>
<style>body{font:15px/1.5 system-ui,sans-serif;margin:0 auto;max-width:720px;padding:16px;color:#111;background:#fff}h1{font-size:20px}section{border:1px solid #e5e7eb;border-radius:10px;padding:14px;margin:12px 0}
table{width:100%;border-collapse:collapse}td{padding:6px 4px;border-top:1px solid #f0f0f0}button,.btn{padding:7px 14px;border-radius:8px;border:1px solid #2563eb;background:#2563eb;color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
.sec{background:#fff;color:#2563eb}.note{color:#555}input[type=text]{width:100%;padding:8px;box-sizing:border-box}@media(prefers-color-scheme:dark){body{background:#111;color:#eee}section{border-color:#333}td{border-color:#222}}</style></head><body>
<h1>{{.T.title}}</h1>
{{if .Expired}}<p>{{.T.expired}}</p>{{else}}
{{if .Done}}<p><strong>{{.T.done}}</strong></p>{{end}}{{if .Removed}}<p><strong>{{.T.removed}}</strong></p>{{end}}{{if .Failed}}<p><strong>{{.T.failed}}</strong></p>{{end}}
<section><table><tr><td>{{.T.node}}</td><td>{{.NodeID}}</td></tr><tr><td>{{.T.version}}</td><td>{{.Version}}</td></tr></table></section>
<section><h2 style="font-size:16px">{{.T.accounts}}</h2>{{if .Accounts}}<table>{{range .Accounts}}<tr><td>{{.Family}} {{.Tier}}</td><td>{{.Hint}}</td><td>{{.StatusText}}</td>
<td><form method="post" action="/owner/remove"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="ref" value="{{.Ref}}"><button class="sec" type="submit">{{$.T.remove}}</button></form></td></tr>{{end}}</table>{{else}}<p class="note">{{.T.none}}</p>{{end}}</section>
<section><h2 style="font-size:16px">{{.T.connect}}</h2>
{{if .Flow}}<p><a class="btn" href="{{.FlowURL}}" target="_blank" rel="noopener noreferrer">{{.T.open}}</a></p>{{if .FlowCode}}<p><code>{{.FlowCode}}</code></p>{{end}}
<form method="post" action="/owner/finish"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="flow" value="{{.FlowID}}"><p>{{.T.paste}}</p><input type="text" name="code" autocomplete="off"><p><button type="submit">{{.T.finish}}</button></p></form>
{{else}}<form method="post" action="/owner/start" style="display:inline"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="family" value="claude"><button type="submit">Claude</button></form>
<form method="post" action="/owner/start" style="display:inline"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="family" value="codex"><button type="submit">Codex</button></form>{{end}}</section>
<p><a href="https://openwises.com/account/nodes" target="_blank" rel="noopener noreferrer">{{.T.more}}</a></p>
<form method="post" action="/owner/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="sec" type="submit">{{.T.signout}}</button></form>
{{end}}</body></html>`))

type ownerPageAccount struct {
	ownerAccount
	StatusText string
}

func (o *OwnerAPI) renderPage(w http.ResponseWriter, r *http.Request, lang, csrf string, extra map[string]any) {
	t := map[string]string{}
	for k, v := range ownerPageText {
		if s, ok := v[lang]; ok {
			t[k] = s
		} else {
			t[k] = v["en"]
		}
	}
	d := map[string]any{"Lang": lang, "T": t, "CSRF": csrf, "Version": o.Version}
	for k, v := range extra {
		switch k {
		case "expired":
			d["Expired"] = v
		case "done":
			d["Done"] = v
		case "failed":
			d["Failed"] = v
		case "removed":
			d["Removed"] = v
		case "flow":
			if f, ok := v.(map[string]any); ok && f["flow"] != nil {
				d["Flow"] = true
				d["FlowID"], _ = f["flow"].(string)
				u, _ := f["authorize_url"].(string)
				// the test-only stub signs in on the node itself (http://127.0.0.1)
				if strings.HasPrefix(u, "https://") || o.stub != nil && strings.HasPrefix(u, "http://127.0.0.1:") {
					d["FlowURL"] = template.URL(u)
				}
				d["FlowCode"], _ = f["user_code"].(string)
			} else {
				d["Failed"] = true
			}
		}
	}
	if d["Expired"] == nil {
		if acc, err := o.accounts(r.Context(), false); err == nil {
			rows := []ownerPageAccount{}
			for _, a := range acc {
				st := t["st_ok"]
				if a.Status != "ok" {
					st = t["st_needs_login"]
				}
				rows = append(rows, ownerPageAccount{a, st})
			}
			d["Accounts"] = rows
		}
		if info := o.nodeInfo(r.Context()); info != nil {
			d["NodeID"] = info["id"]
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = ownerPageTmpl.Execute(w, d)
}
