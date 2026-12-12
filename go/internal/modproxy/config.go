package modproxy

import (
	"fmt"
	"math/big"
	"net/netip"
	"strconv"
	"strings"
)

// Config is the modproxy module configuration (its environment variables).
type Config struct {
	Upstream           string // MODPROXY_UPSTREAM, trailing "/" stripped
	PlatformURL        string // MODPROXY_PLATFORM_URL
	MainHost           string // MODPROXY_MAIN_HOST, stripped+lowered
	DefaultConcurrency int64  // MODPROXY_DEFAULT_CONCURRENCY
	Mode               string // MODPROXY_MODE lowered (legacy moderation)
	Block, Flag        *big.Int
	// RawMode is os.environ.get("MODPROXY_MODE", "shadow") unlowered, which
	// prompt_audit.config uses as its legacy fallback.
	RawMode string
	KVTTL   float64 // MODPROXY_KV_TTL seconds
	// SessionSecretPath is <PLATFORM_CONFIG_DIR>/session.secret (IDE labels).
	SessionSecretPath string
	// WorkspaceUserPrefix is MODPROXY_WORKSPACE_USER_PREFIX (default "u_"):
	// a user's workspace account is this prefix + username.
	WorkspaceUserPrefix string
	// ServerPublicIPs is MODPROXY_SERVER_PUBLIC_IPS (comma separated): this
	// server's own public addresses, as seen through the public entry.
	ServerPublicIPs []netip.Addr
	// RelayAccounts is MODPROXY_RELAY_ACCOUNTS (comma separated): local
	// accounts that relay public traffic to the proxy, besides root and the
	// proxy's own account. Their requests are never a workspace's.
	RelayAccounts []string
}

func pyEnvInt(name, v string) (*big.Int, error) {
	n, err := PyInt(v)
	if err != nil {
		return nil, fmt.Errorf("modproxy: invalid %s", name)
	}
	return n, nil
}

func lowerPy(s string) string {
	rs, _ := runesWTF8(s)
	return wtf8(pyLower(rs))
}

func stripPy(s string) string {
	rs, _ := runesWTF8(s)
	return wtf8(stripSpace(rs))
}

// ConfigFromEnv reads the module-level settings exactly as the source does
// at import (an invalid integer is a startup failure there too).
func ConfigFromEnv(getenv func(string) (string, bool), sessionSecretPath string) (Config, error) {
	get := func(k, def string) string {
		if v, ok := getenv(k); ok {
			return v
		}
		return def
	}
	c := Config{SessionSecretPath: sessionSecretPath}
	c.Upstream = strings.TrimRight(get("MODPROXY_UPSTREAM", "http://127.0.0.1:3425"), "/")
	c.PlatformURL = strings.TrimRight(get("MODPROXY_PLATFORM_URL", ""), "/")
	c.MainHost = lowerPy(stripPy(get("MODPROXY_MAIN_HOST", "")))
	orDef := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	dc, err := pyEnvInt("MODPROXY_DEFAULT_CONCURRENCY", orDef(get("MODPROXY_DEFAULT_CONCURRENCY", "8"), "8"))
	if err != nil {
		return c, err
	}
	if !dc.IsInt64() {
		return c, fmt.Errorf("modproxy: MODPROXY_DEFAULT_CONCURRENCY out of range")
	}
	c.DefaultConcurrency = dc.Int64()
	c.RawMode = get("MODPROXY_MODE", "shadow")
	c.Mode = lowerPy(c.RawMode)
	if c.Block, err = pyEnvInt("MODPROXY_BLOCK_SCORE", get("MODPROXY_BLOCK_SCORE", "10")); err != nil {
		return c, err
	}
	if c.Flag, err = pyEnvInt("MODPROXY_FLAG_SCORE", get("MODPROXY_FLAG_SCORE", "5")); err != nil {
		return c, err
	}
	ttl, err := strconv.ParseFloat(strings.TrimSpace(get("MODPROXY_KV_TTL", "15")), 64)
	if err != nil {
		return c, fmt.Errorf("modproxy: invalid MODPROXY_KV_TTL")
	}
	c.KVTTL = ttl
	c.WorkspaceUserPrefix = get("MODPROXY_WORKSPACE_USER_PREFIX", "u_")
	for _, f := range strings.Split(get("MODPROXY_SERVER_PUBLIC_IPS", ""), ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return c, fmt.Errorf("modproxy: invalid MODPROXY_SERVER_PUBLIC_IPS entry %q", f)
		}
		c.ServerPublicIPs = append(c.ServerPublicIPs, a.Unmap())
	}
	for _, f := range strings.Split(get("MODPROXY_RELAY_ACCOUNTS", ""), ",") {
		if f = strings.TrimSpace(f); f != "" {
			c.RelayAccounts = append(c.RelayAccounts, f)
		}
	}
	return c, nil
}
