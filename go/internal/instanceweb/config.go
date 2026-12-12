package instanceweb

import (
	"crypto/rand"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"openwises/platform/internal/gatewaybaseurl"
	"openwises/platform/internal/nodeapi"
)

// Settings mirrors platform/app/config.py (read from the same PLATFORM_*
// environment, so the Go service can run from the same .env file the
// Python unit uses). Only the fields this slice consumes are typed; the
// rest are kept for interfaces owned by other slices.
type Settings struct {
	DataDir            string
	ConfigDir          string
	BaseURL            string
	GatewayPublicURL   string
	SSHEnabled         bool
	SSHHost            string
	SSHPort            int
	SSHUserPrefix      string
	ExpiringNoticeDays int
	EnableDistribute   bool
	DeploymentRole     string
	IDEEnabled         bool
	IDEHost            string
	IDEURLTemplate     string
	// IDESSO is PLATFORM_IDE_SSO: cloud IDEs open through the portal
	// sign-in (ide_sso.go, internal/idesso) instead of an IDE password.
	IDESSO         bool
	DesktopPairing bool
	OAuthClient    map[string][2]string // provider -> env (client id, secret)
	// SchemaMode: ""/lazy = Python behaviour (lazy CREATE IF NOT EXISTS);
	// verify = no DDL at all (schema_guard.go); absent feature tables send
	// the feature to the fallback (features.go).
	SchemaMode SchemaMode
	Env        func(string) string

	// APIProxyURL is PLATFORM_API_PROXY_URL: the node's local moderation
	// proxy (http://<loopback or private IP>:<port>). When set, the instance
	// web serves the public OpenAI-compatible API at <PLATFORM_BASE_URL>/v1
	// by relaying to it (internal/nodeapi), and an internal (non-https)
	// PLATFORM_GATEWAY_URL is replaced by the PLATFORM_BASE_URL origin as
	// the advertised gateway URL. Empty: no API on this hostname.
	APIProxyURL string
	// WorkspaceGatewayURL is the in-machine moderation proxy address the
	// cloud workspaces on this server are configured with (Claude/Codex
	// profiles, the in-workspace API guide), so their API calls stay on the
	// machine and are tied to the workspace account (workspace-only API
	// access). PLATFORM_WORKSPACE_GATEWAY_URL=http://<loopback|private IP>:<port>;
	// default PLATFORM_API_PROXY_URL; "public" = use the public gateway URL.
	// Stored without /v1 ("" = public).
	WorkspaceGatewayURL string
}

func (s *Settings) DBPath() string            { return filepath.Join(s.DataDir, "platform.db") }
func (s *Settings) MasterKeyPath() string     { return filepath.Join(s.ConfigDir, "master.key") }
func (s *Settings) SessionSecretPath() string { return filepath.Join(s.ConfigDir, "session.secret") }

// LoadSettings reads config.py's environment with getenv (os.Getenv when
// nil). home is used for the Python defaults (~/.local/share/api-platform
// and ~/.config/api-platform).
func LoadSettings(getenv func(string) string, home string) (*Settings, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	env := func(k, def string) string {
		v := strings.TrimSpace(getenv(k))
		if v == "" {
			return def
		}
		return v
	}
	flag := func(k string, def bool) bool {
		v := strings.ToLower(env(k, ""))
		if v == "" {
			return def
		}
		return v == "1" || v == "true" || v == "yes" || v == "on"
	}
	atoi := func(k, def string) (int, error) {
		v := env(k, def)
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("%s: invalid integer %q", k, v)
		}
		return n, nil
	}
	s := &Settings{Env: getenv}
	s.BaseURL = strings.TrimRight(env("PLATFORM_BASE_URL", "http://127.0.0.1:8100"), "/")
	vendorHost := false
	if u, err := url.Parse(s.BaseURL); err == nil {
		h := strings.ToLower(u.Hostname())
		vendorHost = h == "openwises.com" || h == "www.openwises.com"
	}
	vendor := env("PLATFORM_ROLE", "customer") == "vendor" && vendorHost
	s.DataDir = env("PLATFORM_DATA_DIR", filepath.Join(home, ".local/share/api-platform"))
	s.ConfigDir = env("PLATFORM_CONFIG_DIR", filepath.Join(home, ".config/api-platform"))
	d := strings.ToLower(env("PLATFORM_DISTRIBUTE", ""))
	s.EnableDistribute = vendor && (d == "1" || d == "true" || d == "yes")
	s.DeploymentRole = "customer"
	if vendor {
		s.DeploymentRole = "vendor"
	}
	s.IDEEnabled = flag("PLATFORM_IDE_ENABLED", false)
	s.IDEHost = env("PLATFORM_IDE_HOST", "")
	s.IDEURLTemplate = env("PLATFORM_IDE_URL_TEMPLATE", "")
	s.IDESSO = flag("PLATFORM_IDE_SSO", false)
	s.GatewayPublicURL = strings.TrimRight(env("PLATFORM_GATEWAY_URL", "http://127.0.0.1:3425"), "/")
	if raw := env("PLATFORM_API_PROXY_URL", ""); raw != "" {
		u, err := nodeapi.ParseUpstream(raw)
		if err != nil {
			return nil, err
		}
		s.APIProxyURL = u.String()
		s.GatewayPublicURL = advertisedGatewayURL(s.GatewayPublicURL, s.BaseURL)
	}
	if raw := strings.TrimSpace(env("PLATFORM_WORKSPACE_GATEWAY_URL", s.APIProxyURL)); raw != "" && raw != "public" {
		root, err := gatewaybaseurl.WorkspaceRoot(raw)
		if err != nil {
			return nil, fmt.Errorf("PLATFORM_WORKSPACE_GATEWAY_URL: %w", err)
		}
		s.WorkspaceGatewayURL = root
	}
	s.SSHEnabled = flag("PLATFORM_SSH_ENABLED", false)
	s.SSHHost = env("PLATFORM_SSH_HOST", "<服务器IP>")
	var err error
	if s.SSHPort, err = atoi("PLATFORM_SSH_PORT", "22"); err != nil {
		return nil, err
	}
	s.SSHUserPrefix = env("PLATFORM_SSH_USER_PREFIX", "u_")
	if s.ExpiringNoticeDays, err = atoi("PLATFORM_EXPIRING_NOTICE_DAYS", "3"); err != nil {
		return nil, err
	}
	p := strings.ToLower(getenv("PLATFORM_DESKTOP_PAIRING_ENABLED"))
	s.DesktopPairing = p == "1" || p == "true" || p == "yes"
	s.OAuthClient = map[string][2]string{}
	for _, prov := range []string{"google", "github"} {
		prefix := "PLATFORM_LOGIN_" + strings.ToUpper(prov)
		s.OAuthClient[prov] = [2]string{getenv(prefix + "_CLIENT_ID"), getenv(prefix + "_CLIENT_SECRET")}
	}
	return s, nil
}

// templateSettings is the subset of settings() templates read.
func (s *Settings) templateSettings() map[string]any {
	return map[string]any{"enable_distribute": s.EnableDistribute, "base_url": s.BaseURL,
		"deployment_role": s.DeploymentRole}
}

// readSecretFile mirrors config.secret_file: read, or create (0600, parent
// 0700) with nbytes random bytes the first time.
func readSecretFile(path string, nbytes int) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		return b, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	data := make([]byte, nbytes)
	if _, err := rand.Read(data); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return os.ReadFile(path)
		}
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return nil, err
	}
	return data, nil
}

var versionPattern = regexp.MustCompile(`(?m)^VERSION\s*=\s*"([^"]+)"`)

// ReadUIVersion extracts VERSION from platform/app/version.py so asset
// cache keys match the Python release installed alongside.
func ReadUIVersion(versionPy string) (string, error) {
	b, err := os.ReadFile(versionPy)
	if err != nil {
		return "", err
	}
	m := versionPattern.FindSubmatch(b)
	if m == nil {
		return "", fmt.Errorf("%s: VERSION not found", versionPy)
	}
	return string(m[1]), nil
}

// advertisedGatewayURL is the gateway URL shown to users and announced to
// the centre on a node that serves its own API (PLATFORM_API_PROXY_URL):
// an explicit https PLATFORM_GATEWAY_URL is kept (a hosted node sets its
// own), an internal one (the loopback gateway) becomes the node's own
// https origin, where the relay answers /v1. A base URL that is not a
// canonical https origin leaves the setting unchanged.
func advertisedGatewayURL(gateway, base string) string {
	if u, err := url.Parse(gateway); err == nil && u.Scheme == "https" && u.Host != "" {
		return gateway
	}
	if o := canonicalOrigin(base); o != "" {
		return o
	}
	return gateway
}
