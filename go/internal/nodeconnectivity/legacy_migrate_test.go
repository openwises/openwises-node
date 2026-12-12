package connectivity

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/legacybrand"
)

func legacyConnectorUnitName() string {
	return legacybrand.Word + "-connector-" + sha256HexStr("instance-A") + ".service"
}

// toLegacyConnector turns an applied openwises connector into the state an
// older release left: unit and manifest under the pre-rename name, unit text
// with the old description, unit running.
func toLegacyConnector(t *testing.T, unitDir string, runner *fakeRunner) {
	t.Helper()
	cur, old := connectorUnitName(), legacyConnectorUnitName()
	raw, err := os.ReadFile(filepath.Join(unitDir, cur))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(raw), "Description=OpenWises instance connector", "Description="+legacybrand.ConnectorDescription, 1)
	if err := os.WriteFile(filepath.Join(unitDir, old), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(unitDir, cur+".json"), filepath.Join(unitDir, old+".json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(unitDir, cur)); err != nil {
		t.Fatal(err)
	}
	runner.active[cur] = false
	runner.active[old] = true
}

func legacyMigrateDelivery(t *testing.T, runner CommandRunner) (*ConnectorDelivery, string, *fakeRunner, *AgentCredentials) {
	t.Helper()
	_, unitDir, binary, fr, creds := connectorTestSetup(t)
	binRaw, _ := os.ReadFile(binary)
	if runner == nil {
		runner = fr
	}
	svc := NewConnectorService(unitDir, "2026.1.1", runner, true)
	return &ConnectorDelivery{Credentials: creds, Manager: svc, Binary: binary,
		SHA256: sha256HexStr(string(binRaw)), Enabled: true}, unitDir, fr, creds
}

func TestLegacyConnectorMovesToNewName(t *testing.T) {
	delivery, unitDir, runner, creds := legacyMigrateDelivery(t, nil)
	host := "ows" + strings.Repeat("a", 32) + ".example.invalid"
	if got, err := delivery.Apply(connectorBundle(t, creds, host)); err != nil || got != "running" {
		t.Fatalf("first apply = %q, %v", got, err)
	}
	toLegacyConnector(t, unitDir, runner)
	if got := connectorUnitFor(unitDir, "instance-A"); got != legacyConnectorUnitName() {
		t.Fatalf("before the move the legacy unit is in charge, got %s", got)
	}
	runner.verbs = nil
	if got, err := delivery.ApplyRestart(connectorBundle(t, creds, host)); err != nil || got != "running" {
		t.Fatalf("migrating apply = %q, %v", got, err)
	}
	cur, old := connectorUnitName(), legacyConnectorUnitName()
	unitText, err := os.ReadFile(filepath.Join(unitDir, cur))
	if err != nil || !strings.Contains(string(unitText), "Description=OpenWises instance connector") {
		t.Fatalf("new unit = %q, %v", unitText, err)
	}
	var m map[string]any
	raw, _ := os.ReadFile(filepath.Join(unitDir, cur+".json"))
	if err := json.Unmarshal(raw, &m); err != nil || m["phase"] != "running" {
		t.Fatalf("new manifest = %s, %v", raw, err)
	}
	for _, f := range []string{old, old + ".json"} {
		if _, err := os.Lstat(filepath.Join(unitDir, f)); !os.IsNotExist(err) {
			t.Fatalf("legacy %s still there (%v)", f, err)
		}
	}
	// The new unit is active before the old one is disabled (no gap).
	restart, disable := -1, -1
	for i, v := range runner.verbs {
		if v == "restart" && restart < 0 {
			restart = i
		}
		if v == "disable" {
			disable = i
		}
	}
	if restart < 0 || disable < restart || !runner.active[cur] {
		t.Fatalf("verbs %v active %v", runner.verbs, runner.active)
	}
	if got := connectorUnitFor(unitDir, "instance-A"); got != cur {
		t.Fatalf("after the move: %s", got)
	}
	// Steady state: nothing more moves.
	runner.verbs = nil
	if got, err := delivery.Apply(connectorBundle(t, creds, host)); err != nil || got != "running" {
		t.Fatalf("steady apply = %q, %v", got, err)
	}
	for _, v := range runner.verbs {
		if v == "disable" || v == "restart" {
			t.Fatalf("steady apply ran %v", runner.verbs)
		}
	}
}

// failNewRunner refuses to start any openwises connector unit.
type failNewRunner struct{ *fakeRunner }

func (f failNewRunner) Run(args []string, env map[string]string, timeout time.Duration) (int, error) {
	if len(args) >= 4 && args[2] == "restart" && strings.HasPrefix(args[len(args)-1], connectorUnitPrefix) {
		f.verbs = append(f.verbs, "restart")
		f.timeouts = append(f.timeouts, timeout)
		f.envs = append(f.envs, env)
		return 1, nil
	}
	return f.fakeRunner.Run(args, env, timeout)
}

func TestLegacyConnectorMoveRollsBackWhenNewUnitFails(t *testing.T) {
	delivery, unitDir, runner, creds := legacyMigrateDelivery(t, nil)
	host := "ows" + strings.Repeat("b", 32) + ".example.invalid"
	if got, err := delivery.Apply(connectorBundle(t, creds, host)); err != nil || got != "running" {
		t.Fatalf("first apply = %q, %v", got, err)
	}
	toLegacyConnector(t, unitDir, runner)
	delivery.Manager = NewConnectorService(unitDir, "2026.1.1", failNewRunner{runner}, true)
	if _, err := delivery.ApplyRestart(connectorBundle(t, creds, host)); err == nil {
		t.Fatal("apply succeeded although the new unit failed")
	}
	cur, old := connectorUnitName(), legacyConnectorUnitName()
	for _, f := range []string{cur, cur + ".json"} {
		if _, err := os.Lstat(filepath.Join(unitDir, f)); !os.IsNotExist(err) {
			t.Fatalf("new %s left behind (%v)", f, err)
		}
	}
	for _, f := range []string{old, old + ".json"} {
		if _, err := os.Lstat(filepath.Join(unitDir, f)); err != nil {
			t.Fatalf("legacy %s lost: %v", f, err)
		}
	}
	if !runner.active[old] {
		t.Fatal("legacy unit stopped although the new one never ran")
	}
	if got := connectorUnitFor(unitDir, "instance-A"); got != old {
		t.Fatalf("after rollback: %s", got)
	}
}

func TestLegacyConnectorForeignStateNotAdopted(t *testing.T) {
	delivery, unitDir, runner, creds := legacyMigrateDelivery(t, nil)
	host := "ows" + strings.Repeat("c", 32) + ".example.invalid"
	if got, err := delivery.Apply(connectorBundle(t, creds, host)); err != nil || got != "running" {
		t.Fatalf("first apply = %q, %v", got, err)
	}
	toLegacyConnector(t, unitDir, runner)
	old := legacyConnectorUnitName()
	if err := os.WriteFile(filepath.Join(unitDir, old), []byte("[Unit]\nDescription=someone else\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := delivery.ApplyRestart(connectorBundle(t, creds, host)); err == nil {
		t.Fatal("foreign legacy unit accepted")
	}
	if _, err := os.Lstat(filepath.Join(unitDir, connectorUnitName()+".json")); !os.IsNotExist(err) {
		t.Fatalf("foreign legacy state adopted (%v)", err)
	}
}

func TestLegacyWebOriginMovesToNewName(t *testing.T) {
	_, unitDir, binary, runner, creds := connectorTestSetup(t)
	binRaw, _ := os.ReadFile(binary)
	webUnit := "openwises-pilot-web.service"
	webContent := "web-unit-content"
	if err := os.WriteFile(filepath.Join(unitDir, webUnit), []byte(webContent), 0o600); err != nil {
		t.Fatal(err)
	}
	origin := NewWebOriginService(unitDir, "2026.1.1", webUnit, sha256HexStr(webContent), runner, true)
	delivery := &ConnectorDelivery{Credentials: creds, Manager: NewConnectorService(unitDir, "2026.1.1", runner, true),
		Binary: binary, SHA256: sha256HexStr(string(binRaw)), Enabled: true, PublicOrigin: origin}
	host := "ows" + strings.Repeat("d", 32) + ".example.invalid"
	if got, err := delivery.Apply(connectorBundle(t, creds, host)); err != nil || got != "running" {
		t.Fatalf("first apply = %q, %v", got, err)
	}
	h := sha256HexStr(webUnit)
	dropDir := filepath.Join(unitDir, webUnit+".d")
	newDrop, oldDrop := filepath.Join(dropDir, "91-openwises-public-origin.conf"), filepath.Join(dropDir, legacybrand.WebOriginDropIn)
	newMan, oldMan := filepath.Join(unitDir, "openwises-web-origin-"+h+".json"), filepath.Join(unitDir, legacybrand.WebOriginManifestPrefix+h+".json")
	want, _ := os.ReadFile(newDrop)
	if err := os.Rename(newDrop, oldDrop); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newMan, oldMan); err != nil {
		t.Fatal(err)
	}
	if got, err := origin.EnsureConfigured(ConnectorPublic{InstanceID: "instance-A", Hostname: host,
		TunnelID: "11111111-2222-3333-4444-555555555555"}); err != nil || got != "configured" {
		t.Fatalf("migrating configure = %q, %v", got, err)
	}
	if got, err := os.ReadFile(newDrop); err != nil || string(got) != string(want) {
		t.Fatalf("new drop-in = %q, %v", got, err)
	}
	var m map[string]any
	raw, _ := os.ReadFile(newMan)
	if err := json.Unmarshal(raw, &m); err != nil || m["phase"] != "applied" {
		t.Fatalf("new manifest = %s, %v", raw, err)
	}
	for _, p := range []string{oldDrop, oldMan} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("legacy %s still there (%v)", p, err)
		}
	}
}
