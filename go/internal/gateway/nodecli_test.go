package gateway

import (
	"testing"
	"time"
)

// Nodes from the one-command installer run the CLI as
// /usr/local/bin/openwises-gateway; the import context must accept it.
func TestImportContextReadyNodeCLIName(t *testing.T) {
	for cmd, want := range map[string]bool{
		"/usr/local/bin/openwises-gateway":      true,
		"/usr/local/bin/" + LegacyNativeCLIName: true,
		"/usr/local/bin/other-gateway":          false,
	} {
		c := &Client{Cmd: []string{cmd}, Timeout: time.Second}
		if got := c.ImportContextReady(); got != want {
			t.Errorf("%s: ImportContextReady = %v, want %v", cmd, got, want)
		}
	}
}
