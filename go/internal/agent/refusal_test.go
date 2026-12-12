package agent

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// 2026-11-11: the center's refusal code reaches telemetry, the tick
// summary and `status` instead of a generic CredentialError.
func TestTelemetryRefusalCodeInSummaryAndStatus(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent-telemetry.sqlite")
	now := 1794380000.0
	tel, err := NewTelemetry(path, func() float64 { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer tel.Close()
	if ReadNetworkStatus(filepath.Join(dir, "missing.sqlite")) != nil {
		t.Fatal("missing telemetry produced a network status")
	}
	tel.RecordReporter("pending", "network_consent_required")
	tel.RecordRefusal("report", "network_consent_required")
	now += 600
	tel.RecordRefusal("report", "network_consent_required")
	sum := tel.Summary()
	if sum.Refusal == nil || sum.Refusal.Code != "network_consent_required" || sum.Refusal.Step != "report" || sum.Refusal.Since != 1794380000 {
		t.Fatalf("summary refusal = %+v", sum.Refusal)
	}
	var tick map[string]any
	if err := json.Unmarshal([]byte(telemetrySummaryJSON(sum)), &tick); err != nil {
		t.Fatal(err)
	}
	if r, _ := tick["refusal"].(map[string]any); r["code"] != "network_consent_required" || tick["last_error_category"] != "network_consent_required" {
		t.Fatalf("tick telemetry = %v", tick)
	}

	ns := ReadNetworkStatus(path)
	if ns == nil || ns.ReporterState != "pending" || ns.Refusal == nil || ns.Refusal.Code != "network_consent_required" {
		t.Fatalf("network status = %+v", ns)
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(LocalStatus{State: "ready", Connected: true, Network: ns}.StatusJSON()), &status); err != nil {
		t.Fatal(err)
	}
	network, _ := status["network"].(map[string]any)
	refusal, _ := network["refusal"].(map[string]any)
	if network["reporter_state"] != "pending" || refusal["step"] != "report" || refusal["code"] != "network_consent_required" {
		t.Fatalf("status network = %v", status["network"])
	}

	tel.ClearRefusal()
	tel.RecordReporter("connector_started", "")
	if s := tel.Summary(); s.Refusal != nil {
		t.Fatalf("refusal not cleared: %+v", s.Refusal)
	}
	var tick2 map[string]any
	_ = json.Unmarshal([]byte(telemetrySummaryJSON(tel.Summary())), &tick2)
	if _, ok := tick2["refusal"]; ok {
		t.Fatal("cleared refusal still in tick telemetry")
	}
	ns = ReadNetworkStatus(path)
	if ns == nil || ns.Refusal != nil || ns.ReporterState != "connector_started" {
		t.Fatalf("network status after recovery = %+v", ns)
	}
}
