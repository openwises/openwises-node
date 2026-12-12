package directory

import (
	"os"
	"testing"
)

// OPENWISES_VISITOR_PROBE_HOSTS wins; the legacy name is read only while
// the new one is unset (one release).
func TestRenameProbeHostsLegacyEnv(t *testing.T) {
	host := "nab0123456789abcdef0123456789abcdef.openwises.com"
	t.Setenv("WISESPI_VISITOR_PROBE_HOSTS", host)
	t.Setenv("OPENWISES_VISITOR_PROBE_HOSTS", "")
	os.Unsetenv("OPENWISES_VISITOR_PROBE_HOSTS")
	if !ApprovedProbeHosts()[host] {
		t.Fatal("legacy env not read")
	}
	t.Setenv("OPENWISES_VISITOR_PROBE_HOSTS", "")
	if len(ApprovedProbeHosts()) != 0 {
		t.Fatal("new env (empty) must win over legacy")
	}
}
