package gateway

import (
	"path/filepath"
	"strings"
)

// The gateway keeps one store (accounts, caller keys, usage) for its
// service and every program that runs its CLI. Its folders are named
// explicitly, never left to each caller's HOME or XDG_*: a caller that
// differed used another store (keys missing, usage unread).
const (
	StoreConfigEnv = "OPENWISES_GATEWAY_CONFIG_DIR"
	StoreCacheEnv  = "OPENWISES_GATEWAY_CACHE_DIR"
)

// StoreEnv is the environment naming the store of the gateway account
// whose home is home: <home>/.config/openwises-gateway and
// <home>/.cache/openwises-gateway.
func StoreEnv(home string) []string {
	return []string{
		StoreConfigEnv + "=" + filepath.Join(home, ".config", "openwises-gateway"),
		StoreCacheEnv + "=" + filepath.Join(home, ".cache", "openwises-gateway"),
	}
}

// withStore is env with the store named: kept when env names it already,
// else the store of env's HOME.
func withStore(env []string) []string {
	home, cfg, cache := "", false, false
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		switch k {
		case "HOME":
			home = v
		case StoreConfigEnv:
			cfg = v != ""
		case StoreCacheEnv:
			cache = v != ""
		}
	}
	if home == "" || cfg && cache {
		return env
	}
	out := append([]string{}, env...)
	for _, e := range StoreEnv(home) {
		k, _, _ := strings.Cut(e, "=")
		if k == StoreConfigEnv && !cfg || k == StoreCacheEnv && !cache {
			out = append(out, e)
		}
	}
	return out
}
