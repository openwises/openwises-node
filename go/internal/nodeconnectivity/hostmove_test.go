package connectivity

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Node hostname move (owner 2026-11-13): an applied n<cc><hex> context moves
// to its own ows<hex> name; the web origin is rewritten and restarted, the
// connector unit keeps running (only its manifest moves); any other
// hostname change is still refused.
func TestConnectorHostnameMove(t *testing.T) {
	_, unitDir, binary, runner, creds := connectorTestSetup(t)
	binRaw, _ := os.ReadFile(binary)
	webUnit := "openwises-pilot-web.service"
	webContent := "web-unit-content"
	if err := os.WriteFile(filepath.Join(unitDir, webUnit), []byte(webContent), 0o600); err != nil {
		t.Fatal(err)
	}
	originSvc := NewWebOriginService(unitDir, "2026.1.1", webUnit, sha256HexStr(webContent), runner, true)
	svc := NewConnectorService(unitDir, "2026.1.1", runner, true)
	delivery := &ConnectorDelivery{Credentials: creds, Manager: svc,
		Binary: binary, SHA256: sha256HexStr(string(binRaw)), Enabled: true, PublicOrigin: originSvc}
	hex := strings.Repeat("c", 32)
	oldHost := "nxx" + hex + ".example.invalid"
	newHost := "ows" + hex + ".example.invalid"
	if got, err := delivery.Apply(connectorBundle(t, creds, oldHost)); err != nil || got != "running" {
		t.Fatalf("first apply = %q, %v", got, err)
	}
	restarts := runner.restartCount()
	if got, err := delivery.Apply(connectorBundle(t, creds, newHost)); err != nil || got != "running" {
		t.Fatalf("move apply = %q, %v", got, err)
	}
	if runner.restartCount() != restarts+1 {
		t.Fatalf("restarts = %d, want only the web restart (%d)", runner.restartCount(), restarts+1)
	}
	drop, _ := os.ReadFile(filepath.Join(unitDir, webUnit+".d", "91-openwises-public-origin.conf"))
	if string(drop) != "[Service]\nEnvironment=\"PLATFORM_BASE_URL=https://"+newHost+"\"\n" {
		t.Fatalf("drop-in = %q", drop)
	}
	for _, f := range []string{connectorUnitName() + ".json", "openwises-web-origin-" + sha256HexStr(webUnit) + ".json"} {
		raw, _ := os.ReadFile(filepath.Join(unitDir, f))
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if ctx, _ := m["context"].(map[string]any); ctx["hostname"] != newHost {
			t.Fatalf("%s context hostname = %v", f, ctx["hostname"])
		}
	}
	// Steady state on the new name, and no way back or sideways.
	if got, err := delivery.Apply(connectorBundle(t, creds, newHost)); err != nil || got != "running" {
		t.Fatalf("steady apply = %q, %v", got, err)
	}
	if _, err := delivery.Apply(connectorBundle(t, creds, oldHost)); err == nil {
		t.Fatal("move back accepted")
	}
	if _, err := delivery.Apply(connectorBundle(t, creds, "ows"+strings.Repeat("d", 32)+".example.invalid")); err == nil {
		t.Fatal("other ows name accepted")
	}
}
