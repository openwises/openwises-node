package connectivity

import "testing"

// node 1.0.18: a connector started from an older release (or the stable
// current/ path) is still this agent's connector; anything else is not.
func TestSameConnectorBinary(t *testing.T) {
	for _, c := range []struct {
		running, want string
		ok            bool
	}{
		{"/opt/openwises/releases/1.0.13/bin/cloudflared", "/opt/openwises/releases/1.0.16/bin/cloudflared", true},
		{"/opt/openwises/current/bin/cloudflared", "/opt/openwises/releases/1.0.18/bin/cloudflared", true},
		{"/opt/cf/cloudflared", "/opt/cf/cloudflared", true},
		{"/usr/bin/cloudflared", "/opt/openwises/releases/1.0.16/bin/cloudflared", false},
		{"/opt/openwises/releases/../x/bin/cloudflared", "/opt/openwises/releases/1.0.16/bin/cloudflared", false},
		{"/tmp/opt/openwises/releases/1.0.13/bin/cloudflared", "/opt/openwises/releases/1.0.16/bin/cloudflared", false},
	} {
		if got := sameConnectorBinary(c.running, c.want); got != c.ok {
			t.Errorf("sameConnectorBinary(%q, %q) = %v", c.running, c.want, got)
		}
	}
	// the probe itself: an older release's process with the same token file
	root := fakeProc(t, "/opt/openwises/releases/1.0.13/bin/cloudflared", "/state/t", 20241)
	if pids := connectorPIDs(root, "/opt/openwises/releases/1.0.16/bin/cloudflared", "/state/t"); len(pids) != 1 {
		t.Fatalf("pinned older release not found: %v", pids)
	}
	if pids := connectorPIDs(root, "/opt/openwises/releases/1.0.16/bin/cloudflared", "/state/other"); len(pids) != 0 {
		t.Fatalf("other token file matched: %v", pids)
	}
}
