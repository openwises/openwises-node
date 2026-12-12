//go:build linux

package ide

import (
	"bytes"
	"strings"
	"testing"
)

// Codex at provision: the four Codex pins are optional, all or none, and
// keep older manifests valid byte for byte.
func TestProvisionManifestCodexPins(t *testing.T) {
	e := provisionJobFixture(t, false)
	raw := mustProvisionJobJSON(t, e.cfg)
	if bytes.Contains(raw, []byte("codex_")) {
		t.Fatal("absent Codex pins must not change the manifest bytes")
	}
	with := e.cfg
	with.CodexGatewayPath = "/usr/local/bin/openwises-gateway"
	with.CodexGatewaySHA256 = strings.Repeat("a", 64)
	with.CodexLauncherPath = "/usr/local/lib/openwises/jobs/openwises-codex-scoped-launcher-" + strings.Repeat("b", 64)
	with.CodexLauncherSHA256 = strings.Repeat("b", 64)
	got, err := decodeProvisionJob(mustProvisionJobJSON(t, with))
	if err != nil || !got.codexWired() || got.CodexLauncherSHA256 != strings.Repeat("b", 64) {
		t.Fatal(err, got.codexWired())
	}
	partial := with
	partial.CodexLauncherPath, partial.CodexLauncherSHA256 = "", ""
	if _, err := decodeProvisionJob(mustProvisionJobJSON(t, partial)); err == nil {
		t.Fatal("partial Codex pins accepted")
	}
	bad := with
	bad.CodexGatewaySHA256 = "not-a-sha"
	if _, err := decodeProvisionJob(mustProvisionJobJSON(t, bad)); err == nil {
		t.Fatal("malformed Codex pin accepted")
	}
}
