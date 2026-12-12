package gateway

import (
	"slices"
	"testing"
)

// Every CLI run names the one store: the caller's own when it names one,
// else its HOME's.
func TestCLIRunsNameTheStore(t *testing.T) {
	env := withStore([]string{"HOME=/var/lib/openwises", "PATH=/bin"})
	if !slices.Contains(env, "OPENWISES_GATEWAY_CONFIG_DIR=/var/lib/openwises/.config/openwises-gateway") ||
		!slices.Contains(env, "OPENWISES_GATEWAY_CACHE_DIR=/var/lib/openwises/.cache/openwises-gateway") {
		t.Fatalf("%v", env)
	}
	own := []string{"HOME=/h", "OPENWISES_GATEWAY_CONFIG_DIR=/s/c", "OPENWISES_GATEWAY_CACHE_DIR=/s/k"}
	if got := withStore(own); !slices.Equal(got, own) {
		t.Fatalf("a named store was changed: %v", got)
	}
}
