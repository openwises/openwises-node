//go:build linux

package ide

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With a workspace gateway address the Claude profile points at the
// in-machine moderation proxy, never at the public URL.
func TestClaudeProfileUsesWorkspaceGateway(t *testing.T) {
	c, _, root, _ := configFixture(t)
	c.WorkspaceGatewayURL = "http://127.0.0.1:3427/v1"
	if e := c.ConfigureExisting(context.Background(), 1, "alice"); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(root, ".claude/settings.json"))
	if e != nil || !strings.Contains(string(raw), "http://127.0.0.1:3427") || strings.Contains(string(raw), "gateway.example.invalid") {
		t.Fatalf("profile base: %v %s", e, raw)
	}
	c2, _, _, n := configFixture(t)
	c2.WorkspaceGatewayURL = "http://8.8.8.8:80"
	if e := c2.ConfigureExisting(context.Background(), 1, "alice"); e == nil || *n != 0 {
		t.Fatal("public workspace address accepted", e, *n)
	}
}

// Job manifests: the optional workspace_gateway_url keeps older manifests
// valid byte for byte and is validated when present.
func TestJobManifestsWorkspaceGateway(t *testing.T) {
	e := provisionJobFixture(t, false)
	raw := mustProvisionJobJSON(t, e.cfg)
	if bytes.Contains(raw, []byte("workspace_gateway_url")) {
		t.Fatal("absent field must not change the manifest bytes")
	}
	with := e.cfg
	with.WorkspaceGatewayURL = "http://127.0.0.1:3427"
	raw2 := mustProvisionJobJSON(t, with)
	got, err := decodeProvisionJob(raw2)
	if err != nil || got.WorkspaceGatewayURL != "http://127.0.0.1:3427" {
		t.Fatal(err, got.WorkspaceGatewayURL)
	}
	if _, err := decodeProvisionJob(bytes.Replace(raw2, []byte("http://127.0.0.1:3427"), []byte("https://gw.example.com"), 1)); err == nil {
		t.Fatal("non-local workspace gateway accepted")
	}

	svc := ServiceJobConfiguration{Protocol: ServiceJobProtocol, Enabled: true, ConfigDirectory: "/srv/cfg", IDEEnabled: true,
		GatewayPublicURL: "https://api.example.com"}
	b, _ := serviceJobConfigBytes(svc)
	if bytes.Contains(b, []byte("workspace_gateway_url")) {
		t.Fatal(string(b))
	}
	if _, err := decodeServiceJob(b); err != nil {
		t.Fatal(err)
	}
	svc.WorkspaceGatewayURL = "http://172.17.0.1:3426"
	b, _ = serviceJobConfigBytes(svc)
	if c, err := decodeServiceJob(b); err != nil || c.WorkspaceGatewayURL != "http://172.17.0.1:3426" {
		t.Fatal(err, c)
	}
	for _, bad := range []string{"http://localhost:3426", "http://203.0.113.1:3426", ""} {
		svc.WorkspaceGatewayURL = bad
		b, _ = serviceJobConfigBytes(svc)
		if bad == "" {
			b = bytes.Replace(b, []byte(`}`), []byte(`,"workspace_gateway_url":""}`), 1)
		}
		if _, err := decodeServiceJob(b); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
