package instanceweb

// market_workspace.go — the cloud workspace of each main-site seat for
// OpenWises Desktop (owner 2026-11-11, Desktop 0.1.2; centre contract
// docs/desktop-api.md §3.3, centre nodeconfig/workspace.go).
//
// Every main-site seat has its own local user (market.go, mk_<12 hex>).
// RunPlatformOrders writes, each pass, the hand-off file
//
//	workspaces.json  {"schema_version":1,"generated_at":<unix>,
//	                  "host_keys":[{"type":"ssh-ed25519","sha256":"SHA256:…"}],
//	                  "seats":[{"seat_ref","ssh":{"host","port","username"},
//	                    "public_key_fingerprint","workspace","missing":[…]}]}
//
// from the same desktop profile the user portal exports (desktopProfile:
// SSH address, OS user, workspace folder, readiness codes) plus the SSH
// server's host-key fingerprints; the agent forwards it to the centre in
// the node-config exchange, and the centre shows each buyer only their own
// seat. Nothing secret is written: no API key, password or private key.
//
// Host keys: PLATFORM_SSH_HOST_KEYS = comma-separated OpenSSH .pub files
// (default the ed25519 / ecdsa / rsa keys under /etc/ssh; "off" = none,
// e.g. when PLATFORM_SSH_HOST is another machine). The app pins them.
//
// The buyer registers the workspace SSH key through the centre's signed
// link (act=sshkey on /market/key): marketSSHKeyPage.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

const (
	marketActSSHKey        = "sshkey"
	seatWorkspacesName     = "workspaces.json"
	seatWorkspacesMax      = 200
	defaultSSHHostKeyFiles = "/etc/ssh/ssh_host_ed25519_key.pub,/etc/ssh/ssh_host_ecdsa_key.pub,/etc/ssh/ssh_host_rsa_key.pub"
)

var (
	hostKeyTypes = map[string]bool{"ssh-ed25519": true, "ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true,
		"ecdsa-sha2-nistp521": true, "ssh-rsa": true}
	wsPathRe        = regexp.MustCompile(`^(/[A-Za-z0-9._-]{1,64}){1,8}$`)
	wsFingerprintRe = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	wsMissingCodes  = map[string]bool{"account_inactive": true, "account_expired": true, "ssh_not_allowed": true, "ssh_not_configured": true,
		"ssh_account_not_ready": true, "ssh_public_key_missing": true, "platform_url_not_configured": true}
)

// sshHostKeys reads the SSH server host-key fingerprints (at most 8).
func sshHostKeys() []map[string]any {
	files := strings.TrimSpace(os.Getenv("PLATFORM_SSH_HOST_KEYS"))
	out := []map[string]any{}
	if files == "off" {
		return out
	}
	if files == "" {
		files = defaultSSHHostKeyFiles
	}
	seen := map[string]bool{}
	for _, f := range strings.Split(files, ",") {
		f = strings.TrimSpace(f)
		if f == "" || !filepath.IsAbs(f) {
			continue
		}
		raw, err := readLimitedFile(f, 16384)
		if err != nil {
			continue
		}
		parts := strings.Fields(string(raw))
		if len(parts) < 2 || !hostKeyTypes[parts[0]] {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil || len(blob) == 0 {
			continue
		}
		sum := sha256.Sum256(blob)
		fp := "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "=")
		if seen[fp] || len(out) >= 8 {
			continue
		}
		seen[fp] = true
		out = append(out, map[string]any{"type": parts[0], "sha256": fp})
	}
	return out
}

func readLimitedFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, max)
	n, _ := f.Read(buf)
	return buf[:n], nil
}

// seatWorkspace is one seat's entry, with every field in the shape the
// centre accepts (anything else is blanked, never sent malformed).
func (a *App) seatWorkspace(ref string, u, plan map[string]any, now int64) map[string]any {
	prof := a.desktopProfile(u, plan, now)
	ssh, _ := prof["ssh"].(map[string]any)
	host, _ := ssh["host"].(string)
	port, _ := toInt64(ssh["port"])
	user, _ := ssh["username"].(string)
	fp, _ := ssh["public_key_fingerprint"].(string)
	ws, _ := prof["workspace"].(string)
	if ws != "" && (!wsPathRe.MatchString(ws) || strings.Contains(ws+"/", "/../") || strings.Contains(ws+"/", "/./")) {
		ws = ""
	}
	if fp != "" && !wsFingerprintRe.MatchString(fp) {
		fp = ""
	}
	missing := []string{}
	if r, ok := prof["readiness"].(map[string]any); ok {
		if list, ok := r["missing"].([]any); ok {
			for _, m := range list {
				if code, ok := m.(string); ok && wsMissingCodes[code] && len(missing) < 8 {
					missing = append(missing, code)
				}
			}
		}
	}
	return map[string]any{"seat_ref": ref, "ssh": map[string]any{"host": host, "port": port, "username": user},
		"public_key_fingerprint": fp, "workspace": ws, "missing": missing}
}

// WriteSeatWorkspaces writes workspaces.json for main-site seats (no
// hand-off directory or no market_seats table: nothing to do). It is
// rewritten every pass (generated_at) so the agent can tell it is current.
func (a *App) WriteSeatWorkspaces(ctx context.Context) error {
	if a.PlatformOrdersDir == "" {
		return nil
	}
	if ok, err := usrTableExists(ctx, a.Store.DB, "market_seats"); err != nil || !ok {
		return err
	}
	rows, err := a.Store.Rows(ctx, `SELECT seat_ref, user_id, buyer_ref FROM market_seats ORDER BY created_at DESC, seat_ref LIMIT ?`, seatWorkspacesMax)
	if err != nil {
		return err
	}
	now := a.nowUnix()
	seats := []any{}
	refs := []string{}
	for _, r := range rows {
		ref := pyStr(r["seat_ref"])
		if !platformRefRe.MatchString(ref) {
			continue
		}
		u, err := a.usrGetUser(ctx, a.Store.DB, r["user_id"])
		if err != nil {
			return err
		}
		if u == nil {
			continue
		}
		plan, err := usrGetPlan(ctx, a.Store.DB, u["plan_id"])
		if err != nil {
			return err
		}
		seats = append(seats, a.seatWorkspace(ref, u, plan, now))
		refs = append(refs, pyStr(r["buyer_ref"]))
	}
	hostKeys := sshHostKeys()
	// 1.0.18: a seat's workspace changed (new seat, key, provisioning done):
	// ask the agent to report it now instead of at the next heartbeat.
	// Storage usage (1.0.29) changes all the time: not part of the digest.
	b, _ := json.Marshal([]any{hostKeys, seats})
	sum := sha256.Sum256(b)
	digest := hex.EncodeToString(sum[:])
	for i, s := range seats {
		if m, ok := s.(map[string]any); ok {
			if st := a.workspaceStorage(ctx, refs[i]); st != nil {
				m["storage"] = st
			}
		}
	}
	report := map[string]any{"schema_version": 1, "generated_at": now, "host_keys": hostKeys, "seats": seats}
	if d := a.workspaceDisk(); d != nil {
		report["disk"] = d
	}
	if err := writePrivateJSON(filepath.Join(a.PlatformOrdersDir, seatWorkspacesName), report); err != nil {
		return err
	}
	if prev, ok := seatWorkspacesDigest.Swap(a, digest); ok && prev.(string) != digest {
		a.dropExchangeNow()
	}
	return nil
}

var seatWorkspacesDigest sync.Map // *App -> digest of the last seats written

// marketSSHKeyPage is GET/POST /market/key with act=sshkey: the buyer
// pastes the public key of the seat's workspace (replacing any earlier
// one). The API key is never shown here.
func (a *App) marketSSHKeyPage(r *http.Request, link *marketLink, get func(string) string, en bool) (*response, error) {
	ctx := r.Context()
	t := func(zh, e string) string {
		if en {
			return html.EscapeString(e)
		}
		return html.EscapeString(zh)
	}
	page := func(status int, body string) *response {
		resp := marketPageTitled(en, "工作区 SSH 公钥", "Workspace SSH key", body)
		resp.status = status
		return resp
	}
	u, err := a.usrGetUser(ctx, a.Store.DB, link.uid)
	if err != nil {
		return nil, err
	}
	var plan map[string]any
	if u != nil {
		if plan, err = usrGetPlan(ctx, a.Store.DB, u["plan_id"]); err != nil {
			return nil, err
		}
	}
	if u == nil || pyStr(u["status"]) != "active" || (truthy(u["expires_at"]) && usrInt(u["expires_at"]) <= a.nowUnix()) {
		return page(http.StatusConflict, `<p class="error">`+t("这个订阅当前不可用。", "This subscription is not active.")+`</p>`), nil
	}
	if !a.Settings.SSHEnabled || !effectiveSSH(u, plan) {
		return page(http.StatusConflict, `<p class="error">`+t("这个套餐不含 SSH 工作区。", "This plan does not include an SSH workspace.")+`</p>`), nil
	}
	current := pubkeyFingerprint(pyStr(u["ssh_pubkey"]))
	if r.Method == http.MethodGet {
		hidden := ""
		for _, k := range []string{"seat", "act", "exp", "n", "sig"} {
			hidden += `<input type="hidden" name="` + k + `" value="` + html.EscapeString(get(k)) + `">`
		}
		cur := `<p class="muted">` + t("尚未登记 SSH 公钥。", "No SSH public key registered yet.") + `</p>`
		if current != "" {
			cur = `<p class="muted">` + t("当前公钥指纹：", "Current key fingerprint: ") + html.EscapeString(current) + `<br>` +
				t("保存新的公钥会替换它。", "Saving a new key replaces it.") + `</p>`
		}
		return page(http.StatusOK, cur+`<form method="post" action="`+MarketKeyPath+`">`+hidden+
			`<p>`+t("粘贴你电脑上的 SSH 公钥（例如 ~/.ssh/id_ed25519.pub 的内容）：", "Paste the SSH public key from your computer (for example the content of ~/.ssh/id_ed25519.pub):")+`</p>`+
			`<textarea name="pubkey" required placeholder="ssh-ed25519 AAAA..."></textarea><p><button type="submit">`+t("保存 SSH 公钥", "Save SSH public key")+`</button></p></form>`), nil
	}
	// POST: use up the nonce first (a replayed form changes nothing).
	if _, err := a.Store.DB.ExecContext(ctx, "DELETE FROM market_nonces WHERE expires_at<?", a.nowUnix()); err != nil {
		return nil, err
	}
	if _, err := a.Store.DB.ExecContext(ctx, "INSERT INTO market_nonces(nonce,expires_at) VALUES(?,?)", link.nonce, link.exp); err != nil {
		return page(http.StatusForbidden, `<p class="error">`+t("链接已失效或已使用。请回到 OpenWises Desktop 或「我的席位」重新打开。",
			"This link has expired or was already used. Open it again from OpenWises Desktop or My seats.")+`</p>`), nil
	}
	if err := a.ideSubmitOwnPubkey(ctx, link.uid, r.PostForm.Get("pubkey"), "market:"+link.seat); err != nil {
		ie, ok := err.(*I18nError)
		if !ok {
			a.logf("instance: market ssh key %s: %v", link.seat, err)
		}
		msg := t("暂时无法保存，请稍后重试；如仍失败请联系节点。", "The key cannot be saved right now; try again later, or contact the node.")
		if ok && !en {
			msg = html.EscapeString(ie.Error())
		} else if ok {
			msg = t("", "The key was not accepted. Paste a complete OpenSSH public key (ssh-ed25519 or ssh-rsa) and try again.")
		}
		return page(http.StatusConflict, `<p class="error">`+msg+`</p>`), nil
	}
	if err := a.audit(ctx, nil, "market:"+link.seat, "market.ssh_key_registered", link.seat, "workspace SSH public key set through the centre link"); err != nil {
		return nil, err
	}
	// 1.0.18: the centre learns the key from the next workspace report;
	// write it now and ask the agent for an early exchange (exchange-now)
	a.seatWorkspaceChanged(ctx)
	// the key and the workspace are in place now: Desktop may connect at
	// once instead of waiting for the centre's view (1.0.18)
	resp := page(http.StatusOK, `<p>`+t("SSH 公钥已保存，现在就可以在 OpenWises Desktop 连接工作区。", "SSH public key saved. OpenWises Desktop can connect to the workspace now.")+`</p>`)
	resp.header.Set("X-OpenWises-SSH-Ready", "1")
	resp.header.Set("X-OpenWises-SSH-Key-Fingerprint", pubkeyFingerprint(pyStr(r.PostForm.Get("pubkey"))))
	return resp, nil
}

// exchangeNowName is the agent's early-exchange request in the hand-off
// directory (agent 1.0.18 looks every 5 s; older agents ignore it).
const exchangeNowName = "exchange-now"

// seatWorkspaceChanged rewrites workspaces.json and drops exchange-now, so a
// new OpenWises Desktop key reaches the centre within seconds instead of at
// the next heartbeat. Best effort: the regular pass still runs every 15 s.
func (a *App) seatWorkspaceChanged(ctx context.Context) {
	if a.PlatformOrdersDir == "" {
		return
	}
	if err := a.WriteSeatWorkspaces(ctx); err != nil {
		a.logf("instance: seat workspaces: %v", err)
		return
	}
	a.dropExchangeNow()
}

func (a *App) dropExchangeNow() {
	f, err := os.OpenFile(filepath.Join(a.PlatformOrdersDir, exchangeNowName), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		a.logf("instance: exchange-now: %v", err)
		return
	}
	_ = f.Close()
}
