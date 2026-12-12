package agent

import (
	"path/filepath"
	"strings"
	"testing"
)

// A successful reporter/connector step (empty category) clears the last
// error category and stamps last_ok_at; a failure sets the category again
// and keeps the last success time.
func TestRecordReporterClearsErrorOnSuccess(t *testing.T) {
	now := 1000.0
	path := filepath.Join(t.TempDir(), "agent-telemetry.sqlite")
	tel, err := NewTelemetry(path, func() float64 { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer tel.Close()
	tel.RecordReporter("pending", "connector_apply_service")
	s := tel.Summary()
	if s.LastErrorCategory == nil || *s.LastErrorCategory != "connector_apply_service" || s.LastOkAt != nil {
		t.Fatalf("after failure: %+v", s)
	}
	now = 1100
	tel.RecordReporter("connector_started", "")
	s = tel.Summary()
	if s.LastErrorCategory != nil || s.LastOkAt == nil || *s.LastOkAt != 1100 || *s.ReporterState != "connector_started" {
		t.Fatalf("after success: %+v", s)
	}
	n := ReadNetworkStatus(path)
	if n == nil || n.LastErrorCategory != nil || n.LastOkAt == nil || *n.LastOkAt != 1100 {
		t.Fatalf("network status: %+v", n)
	}
	js := string(networkStatusJSON(n))
	if !strings.Contains(js, "\"last_error_category\":null") || !strings.Contains(js, "\"last_ok_at\":1100") {
		t.Fatalf("status json: %s", js)
	}
	now = 1200
	tel.RecordReporter("pending", "ConnectionError")
	s = tel.Summary()
	if s.LastErrorCategory == nil || *s.LastErrorCategory != "ConnectionError" || s.LastOkAt == nil || *s.LastOkAt != 1100 {
		t.Fatalf("after second failure: %+v", s)
	}
	if js := string(telemetrySummaryJSON(s)); !strings.Contains(js, "\"last_ok_at\":1100") {
		t.Fatalf("summary json: %s", js)
	}
}
