package ide

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCarryServiceJobOrigin(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("public writers refuse root")
	}
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "platform.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := "https://nxx04174881186178c608578f7222feaf33.openwises.com"
	c := ServiceJobConfiguration{Enabled: true, ConfigDirectory: dir, IDEEnabled: true, GatewayPublicURL: old}
	path, err := WriteServiceJobConfiguration(dir, c)
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	same := func(s string) string { return s }
	if got, err := CarryServiceJobOrigin(path, same); err != nil || got != path {
		t.Fatalf("unchanged: %s %v", got, err)
	}
	move := func(s string) string { return strings.Replace(s, "https://nxx", "https://ows", 1) }
	got, err := CarryServiceJobOrigin(path, move)
	if err != nil || got == path {
		t.Fatalf("moved: %s %v", got, err)
	}
	n, err := readServiceJobConfiguration(got, os.Geteuid())
	if err != nil || !strings.HasPrefix(n.GatewayPublicURL, "https://ows") {
		t.Fatalf("new config %+v %v", n, err)
	}
	if again, err := CarryServiceJobOrigin(got, move); err != nil || again != got {
		t.Fatalf("idempotent: %s %v", again, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("old configuration removed")
	}
}
