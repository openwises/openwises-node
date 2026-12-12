package instanceweb

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path"
	"regexp"
	"strconv"
	"strings"

	"openwises/platform/internal/nodeidentity"
)

// Seams to subsystems owned by other slices. web.py calls into these from
// the /portal home page; each has a narrow interface here and either a
// faithful read-only default (IDE address, desktop readiness, guide
// context) or an explicit "not wired" default (gateway usage, Codex
// state, desktop-pairing resume) until the owning slice lands.

// UsageRow is one gateway.LimitUsage as the portal template reads it.
type UsageRow struct {
	Window     string
	Period     string
	TokensUsed int64
	TokensCap  any // int64 or nil
	CostUsed   float64
	CostCap    any  // float64 or nil
	Spent      bool // gateway.LimitUsage.spent (read by ide_codex.connection_status)
}

func (u UsageRow) templateMap() map[string]any {
	return map[string]any{"window": u.Window, "period": u.Period, "tokens_used": u.TokensUsed,
		"tokens_cap": u.TokensCap, "cost_used": u.CostUsed, "cost_cap": u.CostCap}
}

// ErrGatewayUnavailable stands for gateway.GatewayError.
var ErrGatewayUnavailable = errors.New("gateway unavailable")

// Gateway is gateway.usage (owner: Codex, internal/gateway). A nil Gateway
// behaves like a gateway that cannot be read: the portal shows the
// "usage unavailable" notice, never invented numbers.
type Gateway interface {
	Usage(ctx context.Context, keyID string) ([]UsageRow, error)
}

// CodexState is ide_codex.connection_status(...).public(lang)
// (owner: Root, internal/runtimes / ide). Returns the public dict
// {code,label,message,can_prepare,expires_at}.
type CodexState interface {
	Public(ctx context.Context, uid int64, usage []UsageRow, usageErr bool, lang string) map[string]any
}

// codexMessages mirrors ide_codex.MESSAGES (zh label, en label, zh msg, en msg).
var codexMessages = map[string][4]string{
	"connection_failed": {"连接待恢复", "Connection unavailable", "暂时无法核实套餐连接，请稍后重试或联系管理方。", "The plan connection cannot be verified right now. Retry later or contact the administrator."},
}

// unwiredCodex reports connection_failed (MESSAGES' own fallback entry):
// the Go service cannot verify the Codex connection until the runtimes
// slice provides it, and must not claim it is configured.
type unwiredCodex struct{}

func (unwiredCodex) Public(_ context.Context, _ int64, _ []UsageRow, _ bool, lang string) map[string]any {
	m := codexMessages["connection_failed"]
	label, msg := m[0], m[2]
	if lang == "en" {
		label, msg = m[1], m[3]
	}
	return map[string]any{"code": "connection_failed", "label": label, "message": msg,
		"can_prepare": false, "expires_at": nil}
}

// DesktopResume is desktop_pairing_routes.resume_response (owner: Root).
// It returns true when it has written a response (pending pairing
// redirect). nil = pairing not available (the Python default when
// PLATFORM_DESKTOP_PAIRING_ENABLED is off).
type DesktopResume func(w http.ResponseWriter, r *http.Request) bool

// IDE is ide.get_ide + ide.ide_url (owner: Root, internal/ide). Info
// returns nil when the user has no IDE.
type IDE interface {
	Info(ctx context.Context, u map[string]any) (map[string]any, error)
}

// DBIDE is the read-only default: the ide_access row plus ide_url().
type DBIDE struct{ App *App }

var ideUsername = regexp.MustCompile(`^[a-z0-9_]{3,20}$`)

func (d DBIDE) Info(ctx context.Context, u map[string]any) (map[string]any, error) {
	row, err := d.App.Store.Row(ctx, "SELECT * FROM ide_access WHERE user_id=?", u["id"])
	if err != nil || row == nil {
		return map[string]any(nil), err
	}
	url, err := d.App.ideURL(pyStr(u["username"]), row["port"], u["id"])
	if err != nil {
		return nil, err
	}
	return map[string]any{"url": url, "temp": truthy(row["temp"])}, nil
}

// ideURL mirrors ide.ide_url.
func (a *App) ideURL(username string, port, userID any) (string, error) {
	if !ideUsername.MatchString(username) {
		return "", fmt.Errorf("bad username %q", username)
	}
	folder := "/?folder=/home/u_" + username + "/workspace"
	s := a.Settings
	if s.IDEURLTemplate != "" {
		label := ""
		if strings.Contains(s.IDEURLTemplate, "{host_label}") {
			l, err := a.ideHostLabel(userID)
			if err != nil {
				return "", err
			}
			label = l
		}
		uid := ""
		if userID != nil {
			uid = pyStr(userID)
		}
		base, ok := pyFormatNamed(s.IDEURLTemplate, map[string]string{"user_id": uid, "username": username,
			"port": pyStr(port), "host_label": label})
		if !ok {
			return "", fmt.Errorf("bad PLATFORM_IDE_URL_TEMPLATE")
		}
		return strings.TrimRight(base, "/") + folder, nil
	}
	host := s.IDEHost
	if host == "" {
		host = s.SSHHost
	}
	return "http://" + host + ":" + pyStr(port) + folder, nil
}

// ideHostLabel mirrors ide_hosts.host_label.
func (a *App) ideHostLabel(userID any) (string, error) {
	uid, ok := toInt64(userID)
	if !ok || uid <= 0 {
		return "", errors.New("invalid IDE user")
	}
	f, err := os.Open(a.Settings.SessionSecretPath())
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf := make([]byte, 65)
	n, _ := f.Read(buf)
	if n != 32 {
		return "", errors.New("IDE route secret unavailable")
	}
	m := hmac.New(sha256.New, buf[:32])
	fmt.Fprintf(m, "%s:%d", legacyIDERouteDomain, uid)
	return "ide-" + hex.EncodeToString(m.Sum(nil))[:24], nil
}

// pubkeyFingerprint mirrors users.pubkey_fingerprint.
func pubkeyFingerprint(pubkey string) string {
	parts := strings.Fields(pubkey)
	if len(parts) < 2 {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "=")
}

// effectiveSSH mirrors users.effective_ssh.
func effectiveSSH(u, plan map[string]any) bool {
	return truthy(u["ssh_access"]) || (plan != nil && truthy(plan["ssh_access"]))
}

// guideContext mirrors guide.context.
func (a *App) guideContext(username, key, models string, ssh bool) map[string]any {
	s := a.Settings
	setupSh, setupPs := a.localSetupCommands(s.SSHUserPrefix + username)
	example := "<可用模型>"
	if models != "" {
		example = strings.ReplaceAll(strings.Fields(models)[0], "*", "")
	}
	return map[string]any{"gw": s.GatewayPublicURL, "key": key, "models": models, "example_model": example,
		"ssh": ssh, "ssh_host": s.SSHHost, "ssh_port": int64(s.SSHPort), "ssh_user": s.SSHUserPrefix + username,
		"ssh_config": "Host " + sshHostAlias + "\n    HostName " + s.SSHHost + "\n    User " + s.SSHUserPrefix + username +
			"\n    Port " + strconv.Itoa(s.SSHPort) + "\n    IdentityFile ~/.ssh/id_gateway\n",
		"ssh_alias": sshHostAlias,
		// in-workspace API calls (Python, Continue over Remote-SSH) use the
		// in-machine proxy address when this server has one
		"ws_gw": s.WorkspaceGatewayURL,
		// one-command local setup (SSH config + folder sync), "" when unusable
		"local_setup_sh": setupSh, "local_setup_ps": setupPs}
}

var (
	sshLabel    = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	sysUsername = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,63}$`)
)

func sshHostValid(v string) string {
	v = strings.TrimSpace(v)
	if net.ParseIP(v) != nil {
		return v
	}
	if len(v) > 253 {
		return ""
	}
	for _, label := range strings.Split(strings.TrimRight(v, "."), ".") {
		if !sshLabel.MatchString(label) {
			return ""
		}
	}
	return v
}

// LookupHome resolves an OS account's home (pwd.getpwnam); injectable.
type LookupHome func(name string) (string, bool)

func osLookupHome(name string) (string, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return "", false
	}
	return u.HomeDir, true
}

// desktopProfile mirrors desktop_profile.build (the portal template only
// reads readiness.ready; the whole whitelist is built for parity).
func (a *App) desktopProfile(u, plan map[string]any, now int64) map[string]any {
	s := a.Settings
	var missing []any
	origin := identity.CanonicalHTTPSOrigin(s.BaseURL)
	host := sshHostValid(s.SSHHost)
	if host == "" && s.SSHEnabled {
		// No public SSH address (typical: a home node behind NAT). OpenWises
		// Desktop then reaches sshd through /market/channel on the node's own
		// HTTPS origin; the report names that host for host-key pinning.
		if u, err := url.Parse(origin); err == nil {
			host = sshHostValid(u.Hostname())
		}
	}
	port := s.SSHPort
	if port < 1 || port > 65535 {
		port = 0
	}
	username := s.SSHUserPrefix + pyStr(u["username"])
	if !sysUsername.MatchString(username) {
		username = ""
	}
	workspace := ""
	if username != "" {
		if home, ok := a.LookupHome(username); ok && strings.HasPrefix(home, "/") {
			// Always ~/workspace (node 1.0.29): with one workspace per
			// buyer account it is the bind mount of the account directory,
			// so every seat of the account sees the same files there. The
			// account directory itself (0711 root) is never reported: the
			// seat's Desktop helpers (0.3.46) cannot open it.
			workspace = path.Join(home, "workspace")
		}
	}
	if workspace == "" {
		missing = append(missing, "ssh_account_not_ready")
	}
	fp := pubkeyFingerprint(pyStr(u["ssh_pubkey"]))
	if pyStr(u["status"]) != "active" {
		missing = append(missing, "account_inactive")
	}
	if exp, _ := toInt64(u["expires_at"]); truthy(u["expires_at"]) && exp <= now {
		missing = append(missing, "account_expired")
	}
	if !s.SSHEnabled || !effectiveSSH(u, plan) {
		missing = append(missing, "ssh_not_allowed")
	}
	if host == "" || port == 0 || username == "" {
		missing = append(missing, "ssh_not_configured")
	}
	if fp == "" {
		missing = append(missing, "ssh_public_key_missing")
	}
	if origin == "" {
		missing = append(missing, "platform_url_not_configured")
	}
	if missing == nil {
		missing = []any{}
	}
	return map[string]any{"schema_version": int64(1), "profile_type": legacyDesktopProfileType, "platform_url": origin,
		"ssh":       map[string]any{"host": host, "port": int64(port), "username": username, "public_key_fingerprint": fp},
		"workspace": workspace, "readiness": map[string]any{"ready": len(missing) == 0, "missing": missing}}
}
