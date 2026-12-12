package connectivity

import "testing"

func TestHostnameMove(t *testing.T) {
	z := "openwises.com"
	old := "nxx127ff8b939398947ea43459e32ea6690.openwises.com"
	moved := "ows127ff8b939398947ea43459e32ea6690.openwises.com"
	if MovedHostname(old, z) != moved || MovedHostname(moved, z) != "" {
		t.Fatal("MovedHostname")
	}
	if !HostnameMove(old, moved, z) || HostnameMove(moved, old, z) || HostnameMove(old, old, z) ||
		HostnameMove(old, "ows0000000000000000000000000000000.openwises.com", z) ||
		HostnameMove("nus127ff8b939398947ea43459e32ea6690.openwises.com", moved, z) != true {
		t.Fatal("HostnameMove")
	}
}
