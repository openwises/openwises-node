// refetch_incident_test.go: the 2026-11-11 pilot node pilot incident. The
// center rotated the tunnel secret; network reports were refused with
// 403 network_consent_required; after consent was fixed the connector
// still ran the old secret until a hand-written token. These tests pin:
// refusal codes recorded instead of CredentialError, a health-driven
// refetch, a refetch + restart after the first accepted report, and a
// token rotation that a web-origin failure no longer blocks.
package connectivity

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

type incidentTransport struct {
	zone             string
	reportErr        error
	fetchErr         error
	bundle           *ConnectorBundle
	reports, fetches int
}

func (x *incidentTransport) Zone() string { return x.zone }
func (x *incidentTransport) ReportNetwork(context.Context, []string) (string, error) {
	x.reports++
	if x.reportErr != nil {
		return "", x.reportErr
	}
	return "reported", nil
}
func (x *incidentTransport) FetchConnector(context.Context) (*ConnectorBundle, error) {
	x.fetches++
	if x.fetchErr != nil {
		return nil, x.fetchErr
	}
	return x.bundle, nil
}

type incidentTelemetry struct {
	state, category string
	refusalStep     string
	refusalCode     string
	steps           map[string]int
}

func (f *incidentTelemetry) RecordReporter(state, cat string) {
	f.state = state
	if cat != "" {
		f.category = cat
	}
}
func (f *incidentTelemetry) RecordStep(step string, _ float64) {
	if f.steps == nil {
		f.steps = map[string]int{}
	}
	f.steps[step]++
}
func (f *incidentTelemetry) RecordRefusal(step, code string) {
	f.refusalStep, f.refusalCode = step, code
}
func (f *incidentTelemetry) ClearRefusal() { f.refusalStep, f.refusalCode = "", "" }

type scriptedHealth struct{ reading string }

func (h *scriptedHealth) Probe(context.Context) string { return h.reading }

func consentRefused() error { return &StatusError{Status: 403, Code: "network_consent_required"} }

func incidentFixture(t *testing.T) (*NetworkReporter, *incidentTransport, *incidentTelemetry, *scriptedHealth, *fakeRunner, *ConnectorBundle, string, *float64, *[]string) {
	t.Helper()
	_, unitDir, binary, runner, creds := connectorTestSetup(t)
	raw, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewConnectorService(unitDir, "2026.1.1", runner, true)
	delivery := &ConnectorDelivery{Credentials: creds, Manager: svc, Binary: binary,
		SHA256: sha256HexStr(string(raw)), Enabled: true}
	bundle := connectorBundle(t, creds, "nxx"+strings.Repeat("d", 32)+".example.invalid")
	bundle.Token = rotationToken(t)
	if _, err := delivery.Apply(bundle); err != nil {
		t.Fatal("setup apply:", err)
	}
	tr := &incidentTransport{zone: "example.invalid", bundle: bundle}
	tel := &incidentTelemetry{}
	health := &scriptedHealth{reading: HealthReady}
	now := 1000.0
	var logs []string
	rep := NewNetworkReporter(tr, func() ([]string, error) { return nil, nil }, delivery,
		func() float64 { return now }, ConnectorRefreshSeconds, tel)
	rep.Health = health
	rep.Logf = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	return rep, tr, tel, health, runner, bundle, creds.Path + ".connector-token", &now, &logs
}

func readToken(t *testing.T, path string) string {
	t.Helper()
	raw, err := legacybrand.ReadFixture(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The full sequence of 2026-11-11.
func TestIncidentConsentRefusalThenRefetch(t *testing.T) {
	rep, tr, tel, health, runner, bundle, tokenPath, now, logs := incidentFixture(t)
	oldToken := bundle.Token
	restarts := runner.restartCount()

	// 1. The center rotates the tunnel secret; reports (and connector
	// reads) are refused because consent is bound to a revoked device.
	rotated := *bundle
	rotated.Token = rotationToken(t)
	tr.bundle = &rotated
	tr.reportErr, tr.fetchErr = consentRefused(), consentRefused()
	health.reading = HealthNotReady
	for i := 0; i < 2; i++ {
		if err := rep.Report(context.Background(), true); err == nil || rep.State != "pending" {
			t.Fatalf("refused report = %q, %v", rep.State, err)
		}
	}
	if tel.category != "network_consent_required" || tel.refusalStep != "report" || tel.refusalCode != "network_consent_required" {
		t.Fatalf("refusal not recorded by code: %+v", tel)
	}
	if tr.fetches != 0 || readToken(t, tokenPath) != oldToken {
		t.Fatalf("refused report fetched/applied: fetches=%d", tr.fetches)
	}
	if len(*logs) != 1 || !strings.Contains((*logs)[0], "network_consent_required") || !strings.Contains((*logs)[0], "HTTP 403") {
		t.Fatalf("refusal log = %q", *logs)
	}

	// 2. The connector is unhealthy: after UnhealthyChecks readings the
	// agent asks for the envelope itself (still refused here).
	for i := 1; i < UnhealthyChecks; i++ {
		rep.CheckHealth(context.Background())
	}
	if tr.fetches != 0 {
		t.Fatalf("refetched before %d checks", UnhealthyChecks)
	}
	rep.CheckHealth(context.Background())
	if tr.fetches != 1 || tel.refusalStep != "connector" || tel.refusalCode != "network_consent_required" {
		t.Fatalf("health refetch: fetches=%d tel=%+v", tr.fetches, tel)
	}
	rep.CheckHealth(context.Background())
	if tr.fetches != 1 {
		t.Fatal("health refetch ignored the cooldown")
	}

	// 3. The owner re-consents: the first accepted report refetches,
	// writes the rotated token and restarts the unit - no hand-written
	// token needed.
	tr.reportErr, tr.fetchErr = nil, nil
	*now += 10
	if err := rep.Report(context.Background(), true); err != nil || rep.State != "connector_started" {
		t.Fatalf("accepted report = %q, %v", rep.State, err)
	}
	if tr.fetches != 2 || readToken(t, tokenPath) != rotated.Token || runner.restartCount() != restarts+1 {
		t.Fatalf("rotated token not applied: fetches=%d restarts=%d", tr.fetches, runner.restartCount()-restarts)
	}
	if tel.refusalStep != "" || tel.refusalCode != "" || tel.state != "connector_started" {
		t.Fatalf("refusal not cleared: %+v", tel)
	}
	if !strings.Contains((*logs)[len(*logs)-1], "accepted again") {
		t.Fatalf("recovery not logged: %q", *logs)
	}
}

// Consent restored but the token did not change and the tunnel is down:
// the post-refusal reconcile restarts the unit once.
func TestIncidentAfterRefusalUnhealthyRestartsUnchangedToken(t *testing.T) {
	rep, tr, _, health, runner, _, _, _, _ := incidentFixture(t)
	restarts := runner.restartCount()
	tr.reportErr = consentRefused()
	_ = rep.Report(context.Background(), true)
	tr.reportErr = nil
	health.reading = HealthNotRunning
	if err := rep.Report(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if runner.restartCount() != restarts+1 {
		t.Fatalf("restarts = %d, want 1", runner.restartCount()-restarts)
	}
	// Healthy and no refusal: an unchanged token never restarts.
	health.reading = HealthReady
	if err := rep.Report(context.Background(), true); err != nil || runner.restartCount() != restarts+1 {
		t.Fatalf("stable report restarted (%v)", err)
	}
}

// One "Invalid tunnel secret" signal refetches immediately.
func TestIncidentInvalidSecretRefetchesAtOnce(t *testing.T) {
	rep, tr, tel, health, runner, bundle, tokenPath, now, _ := incidentFixture(t)
	restarts := runner.restartCount()
	rotated := *bundle
	rotated.Token = rotationToken(t)
	tr.bundle = &rotated
	health.reading = HealthInvalidSecret
	if got := rep.CheckHealth(context.Background()); got != HealthInvalidSecret {
		t.Fatalf("reading = %q", got)
	}
	if tr.fetches != 1 || readToken(t, tokenPath) != rotated.Token || runner.restartCount() != restarts+1 || rep.State != "connector_restarted" {
		t.Fatalf("invalid secret: fetches=%d restarts=%d state=%q", tr.fetches, runner.restartCount()-restarts, rep.State)
	}
	if tel.steps["connector"] != 1 {
		t.Fatalf("steps = %v", tel.steps)
	}
	// Healthy again: counters reset, nothing fetched.
	health.reading = HealthReady
	*now += 1000
	rep.CheckHealth(context.Background())
	health.reading = HealthUnknown
	for i := 0; i < 5; i++ {
		rep.CheckHealth(context.Background())
	}
	if tr.fetches != 1 {
		t.Fatalf("ready/unknown readings fetched: %d", tr.fetches)
	}
}

// The live the pilot node failure after consent was fixed: the web-origin drop
// dir was group-writable, so Apply stopped before the token write.
func TestIncidentWebOriginFailureStillRotatesToken(t *testing.T) {
	_, unitDir, binary, runner, creds := connectorTestSetup(t)
	binRaw, _ := os.ReadFile(binary)
	webUnit := "openwises-instance-web.service"
	webContent := "web-unit-content"
	if err := os.WriteFile(filepath.Join(unitDir, webUnit), []byte(webContent), 0o600); err != nil {
		t.Fatal(err)
	}
	origin := NewWebOriginService(unitDir, "2026.1.1", webUnit, sha256HexStr(webContent), runner, true)
	svc := NewConnectorService(unitDir, "2026.1.1", runner, true)
	delivery := &ConnectorDelivery{Credentials: creds, Manager: svc, Binary: binary,
		SHA256: sha256HexStr(string(binRaw)), Enabled: true, PublicOrigin: origin}
	bundle := connectorBundle(t, creds, "nxx"+strings.Repeat("e", 32)+".example.invalid")
	bundle.Token = rotationToken(t)
	if _, err := delivery.Apply(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(unitDir, webUnit+".d"), 0o775); err != nil {
		t.Fatal(err)
	}
	tokenPath := creds.Path + ".connector-token"
	restarts := runner.restartCount()

	// Unchanged token: refused with no service verbs (as before).
	verbs := len(runner.verbs)
	if _, err := delivery.Apply(bundle); !errors.Is(err, ErrCredentials) || len(runner.verbs) != verbs {
		t.Fatalf("unchanged token with broken origin = %v, verbs %v", err, runner.verbs[verbs:])
	}

	// Rotated token for the installed tunnel: delivered and restarted,
	// then the web-origin error is reported by stage.
	rotated := *bundle
	rotated.Token = rotationToken(t)
	state, err := delivery.Apply(&rotated)
	if state != "running" || errorCategoryName(err) != "connector_apply_web_origin" || !errors.Is(err, ErrCredentials) {
		t.Fatalf("rotation with broken origin = %q, %v (%s)", state, err, errorCategoryName(err))
	}
	if readToken(t, tokenPath) != rotated.Token || runner.restartCount() != restarts+1 {
		t.Fatalf("rotated token not delivered: restarts=%d", runner.restartCount()-restarts)
	}

	// A different public context (new hostname) stays blocked: the web
	// must know its origin before the tunnel serves it.
	moved := rotated
	moved.Hostname = "nxx" + strings.Repeat("f", 32) + ".example.invalid"
	moved.Token = rotationToken(t)
	if _, err := delivery.Apply(&moved); err == nil || readToken(t, tokenPath) != rotated.Token {
		t.Fatalf("new public context applied despite origin failure: %v", err)
	}
}

func TestRefusalCodeCategory(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{&StatusError{Status: 403, Code: "network_consent_required"}, "network_consent_required"},
		{fmt.Errorf("wrapped: %w", &StatusError{Status: 409, Code: "connector_pending"}), "connector_pending"},
		{&StatusError{Status: 403, Code: "binding_mismatch"}, "binding_mismatch"},
		{&StatusError{Status: 500, Code: ""}, "CredentialError"},
		{&StatusError{Status: 403, Code: "Bad Code <x>"}, "CredentialError"},
		{fmt.Errorf("%w: connector response rejected", ErrCredentials), "CredentialError"},
		{&ApplyError{Stage: "service", Err: ErrCredentials}, "connector_apply_service"},
	}
	for _, c := range cases {
		if got := errorCategoryName(c.err); got != c.want {
			t.Errorf("%v: category %q, want %q", c.err, got, c.want)
		}
	}
}

// fakeProc builds /proc/<pid>/{cmdline,fd,net/tcp} for one connector
// process listening on port.
func fakeProc(t *testing.T, binary, tokenFile string, port int) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "4242")
	for _, d := range []string{filepath.Join(dir, "fd"), filepath.Join(dir, "net")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := strings.Join([]string{binary, "tunnel", "--no-autoupdate", "run", "--token-file", tokenFile}, "\x00") + "\x00"
	if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmd), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[777001]", filepath.Join(dir, "fd", "9")); err != nil {
		t.Fatal(err)
	}
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		fmt.Sprintf("   0: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 777001 1 0 100 0 0 10 0\n", port) +
		"   1: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 999999 1 0 100 0 0 10 0\n"
	if err := os.WriteFile(filepath.Join(dir, "net", "tcp"), []byte(tcp), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestCloudflaredHealthProbe(t *testing.T) {
	ready := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ready" {
			http.NotFound(w, r)
			return
		}
		if ready == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		fmt.Fprintf(w, `{"status":200,"readyConnections":%d,"connectorId":"x"}`, ready)
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	root := fakeProc(t, "/opt/cf/cloudflared", "/state/credentials.json.connector-token", port)
	journal := ""
	h := &CloudflaredHealth{Binary: "/opt/cf/cloudflared", TokenFile: "/state/credentials.json.connector-token",
		Unit: "openwises-connector-x.service", ProcRoot: root,
		Journal: func(context.Context, string) []byte { return []byte(journal) }}
	if got := h.Probe(context.Background()); got != HealthNotReady {
		t.Fatalf("0 connections = %q", got)
	}
	journal = "2026-11-11T07:00:00Z ERR Register tunnel error from server side error=\"Unauthorized: Invalid tunnel secret\"\n"
	if got := h.Probe(context.Background()); got != HealthInvalidSecret {
		t.Fatalf("invalid secret = %q", got)
	}
	ready = 4
	if got := h.Probe(context.Background()); got != HealthReady {
		t.Fatalf("4 connections = %q (journal lines never override readiness)", got)
	}
	other := &CloudflaredHealth{Binary: "/opt/cf/cloudflared", TokenFile: "/state/other-token", ProcRoot: root}
	if got := other.Probe(context.Background()); got != HealthNotRunning {
		t.Fatalf("other token file = %q", got)
	}
	noListener := fakeProc(t, "/opt/cf/cloudflared", "/state/t", 1)
	h2 := &CloudflaredHealth{Binary: "/opt/cf/cloudflared", TokenFile: "/state/t", ProcRoot: noListener}
	if got := h2.Probe(context.Background()); got != HealthUnknown {
		t.Fatalf("no readiness answer = %q", got)
	}
	if n, ok := ParseReadyConnections(strings.NewReader(`{"status":503}`)); ok {
		t.Fatalf("missing readyConnections parsed as %d", n)
	}
}
