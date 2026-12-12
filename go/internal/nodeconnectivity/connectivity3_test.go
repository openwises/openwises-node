// connectivity3_test.go: connector delivery/service, instance proof,
// visitor health and onboarding registry translations.
package connectivity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

// --- connector ---

type fakeRunner struct {
	verbs    []string
	timeouts []time.Duration
	envs     []map[string]string
	active   map[string]bool
}

func (f *fakeRunner) Run(args []string, env map[string]string, timeout time.Duration) (int, error) {
	if len(args) < 3 {
		return 1, fmt.Errorf("short args")
	}
	verb := args[2]
	f.verbs = append(f.verbs, verb)
	f.timeouts = append(f.timeouts, timeout)
	f.envs = append(f.envs, env)
	if f.active == nil {
		f.active = map[string]bool{}
	}
	// The unit is the last arg: is-active passes --quiet before it.
	unit := args[len(args)-1]
	switch verb {
	case "is-active":
		if f.active[unit] {
			return 0, nil
		}
		return 3, nil
	case "restart":
		f.active[unit] = true
		return 0, nil
	case "stop":
		f.active[unit] = false
		return 0, nil
	}
	return 0, nil
}

func (f *fakeRunner) restartCount() int {
	n := 0
	for _, v := range f.verbs {
		if v == "restart" {
			n++
		}
	}
	return n
}

func (f *fakeRunner) checkTimeouts(t *testing.T) {
	t.Helper()
	for i, to := range f.timeouts {
		limit := 3 * time.Second
		// 1.0.21: the restart and the check right after it have their own
		// window (connectorRestartTimeout)
		if i < len(f.verbs) && (f.verbs[i] == "restart" || (f.verbs[i] == "is-active" && i > 0 && f.verbs[i-1] == "restart")) {
			limit = connectorRestartTimeout
		}
		if to > limit || to <= 0 {
			t.Fatalf("runner timeout = %v (%s)", to, f.verbs[i])
		}
	}
	for _, env := range f.envs {
		if len(env) != 3 || env["PATH"] != "/usr/bin:/bin" || env["HOME"] == "" || !strings.HasPrefix(env["XDG_RUNTIME_DIR"], "/run/user/") {
			t.Fatalf("runner env = %v", env)
		}
	}
}

func sha256HexStr(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func connectorTestSetup(t *testing.T) (home, unitDir, binary string, runner *fakeRunner, creds *AgentCredentials) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "home")
	unitDir = filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	binary = filepath.Join(home, "cloudflared")
	if err := os.WriteFile(binary, []byte("fake-cloudflared"), 0o755); err != nil {
		t.Fatal(err)
	}
	runner = &fakeRunner{}
	creds = newTestCreds(t)
	setRecord(t, creds, func(rec *Record) {
		rec.Set("phase", "ready")
	})
	return home, unitDir, binary, runner, creds
}

func connectorBundle(t *testing.T, creds *AgentCredentials, hostname string) *ConnectorBundle {
	t.Helper()
	rec := readRecord(t, creds)
	pub, err := PublicJWK(rec)
	if err != nil {
		t.Fatal(err)
	}
	thumb, err := identity.PublicThumbprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	return &ConnectorBundle{
		InstanceID: "instance-A", Hostname: hostname,
		TunnelID: "11111111-2222-3333-4444-555555555555",
		Token:    "dG9rZW4tdGVzdC0xMjM0NTY3ODkwYWJjZA==", DPoPJKT: thumb,
	}
}

func connectorUnitName() string {
	return "openwises-connector-" + sha256HexStr("instance-A") + ".service"
}

func TestConnectorDeliveryFlow(t *testing.T) {
	_, unitDir, binary, runner, creds := connectorTestSetup(t)
	binRaw, _ := os.ReadFile(binary)
	binSHA := sha256HexStr(string(binRaw))
	svc := NewConnectorService(unitDir, "2026.1.1", runner, true)
	delivery := &ConnectorDelivery{Credentials: creds, Manager: svc,
		Binary: binary, SHA256: binSHA, Enabled: true}
	hostname := "nxx" + strings.Repeat("a", 32) + ".example.invalid"
	bundle := connectorBundle(t, creds, hostname)
	tokenFile := creds.Path + ".connector-token"

	got, err := delivery.Apply(bundle)
	if err != nil || got != "running" {
		t.Fatalf("first apply = %q, %v", got, err)
	}
	if strings.Join(runner.verbs, ",") != "daemon-reload,enable,restart,is-active" {
		t.Fatalf("verbs = %v", runner.verbs)
	}
	unitPath := filepath.Join(unitDir, connectorUnitName())
	unitRaw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	wantUnit := "[Unit]\nDescription=OpenWises instance connector\nAfter=network-online.target\n[Service]\nType=exec\nExecStart=" + binary + " tunnel --no-autoupdate run --token-file " + tokenFile + "\nRestart=on-failure\nRestartSec=5\nNoNewPrivileges=yes\nUMask=0077\n[Install]\nWantedBy=default.target\n"
	if string(unitRaw) != wantUnit {
		t.Fatalf("unit text differs:\n%s", unitRaw)
	}
	if st, _ := os.Stat(unitPath); st.Mode().Perm() != 0o600 {
		t.Fatalf("unit mode = %v", st.Mode())
	}
	tokenRaw, err := os.ReadFile(tokenFile)
	if err != nil || string(tokenRaw) != bundle.Token {
		t.Fatalf("token file = %q, %v", tokenRaw, err)
	}
	if st, _ := os.Stat(tokenFile); st.Mode().Perm() != 0o600 {
		t.Fatalf("token mode = %v", st.Mode())
	}
	manifestRaw, err := os.ReadFile(filepath.Join(unitDir, connectorUnitName()+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest["digest"] != sha256HexStr(bundle.Token) || manifest["phase"] != "running" ||
		manifest["unit_sha256"] != sha256HexStr(wantUnit) {
		t.Fatalf("manifest = %v", manifest)
	}
	ctxMap, _ := manifest["context"].(map[string]any)
	if ctxMap["binary"] != binary || ctxMap["hostname"] != hostname ||
		ctxMap["token_file"] != tokenFile || ctxMap["version"] != "2026.1.1" {
		t.Fatalf("manifest context = %v", ctxMap)
	}
	runner.checkTimeouts(t)

	// Second apply: A1 skip — token NOT rewritten, manager still invoked.
	beforeStat, _ := os.Stat(tokenFile)
	beforeIno := beforeStat.Sys().(*syscall.Stat_t).Ino
	beforeMtime := beforeStat.ModTime().UnixNano()
	verbsBefore := len(runner.verbs)
	got, err = delivery.Apply(bundle)
	if err != nil || got != "running" {
		t.Fatalf("second apply = %q, %v", got, err)
	}
	if runner.restartCount() != 1 {
		t.Fatalf("restart count = %d", runner.restartCount())
	}
	if newVerbs := runner.verbs[verbsBefore:]; strings.Join(newVerbs, ",") != "is-active" {
		t.Fatalf("second apply verbs = %v", newVerbs)
	}
	afterStat, _ := os.Stat(tokenFile)
	if afterStat.Sys().(*syscall.Stat_t).Ino != beforeIno || afterStat.ModTime().UnixNano() != beforeMtime {
		t.Fatal("unchanged token rewritten")
	}
	if !delivery.LocalReady() {
		t.Fatal("local_ready false while running")
	}

	// Changed token: new inode + new content.
	bundle2 := connectorBundle(t, creds, hostname)
	bundle2.Token = "bmV3LXRva2VuLTEyMzQ1Njc4OTBhYmNkZWY="
	if _, err := delivery.Apply(bundle2); err != nil {
		t.Fatal(err)
	}
	tokenRaw, _ = os.ReadFile(tokenFile)
	if string(tokenRaw) != bundle2.Token {
		t.Fatalf("token not updated: %q", tokenRaw)
	}
	changedStat, _ := os.Stat(tokenFile)
	if changedStat.Sys().(*syscall.Stat_t).Ino == beforeIno {
		t.Fatal("changed token kept the inode")
	}

	// Stop.
	public := ConnectorPublic{InstanceID: "instance-A", Hostname: hostname,
		TunnelID: "11111111-2222-3333-4444-555555555555"}
	stopped, err := svc.Stop(public)
	if err != nil || stopped != "stopped" {
		t.Fatalf("stop = %q, %v", stopped, err)
	}
	manifestRaw, _ = os.ReadFile(filepath.Join(unitDir, connectorUnitName()+".json"))
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest["phase"] != "stopped" {
		t.Fatalf("manifest phase after stop = %v", manifest["phase"])
	}
	if delivery.LocalReady() {
		t.Fatal("local_ready true after stop")
	}
}

func TestConnectorOriginFlow(t *testing.T) {
	_, unitDir, binary, runner, creds := connectorTestSetup(t)
	binRaw, _ := os.ReadFile(binary)
	binSHA := sha256HexStr(string(binRaw))
	webUnit := "openwises-pilot-web.service"
	webContent := "web-unit-content"
	webPath := filepath.Join(unitDir, webUnit)
	if err := os.WriteFile(webPath, []byte(webContent), 0o600); err != nil {
		t.Fatal(err)
	}
	originSvc := NewWebOriginService(unitDir, "2026.1.1", webUnit, sha256HexStr(webContent), runner, true)
	svc := NewConnectorService(unitDir, "2026.1.1", runner, true)
	delivery := &ConnectorDelivery{Credentials: creds, Manager: svc,
		Binary: binary, SHA256: binSHA, Enabled: true, PublicOrigin: originSvc}
	hostname := "nxx" + strings.Repeat("b", 32) + ".example.invalid"
	bundle := connectorBundle(t, creds, hostname)

	got, err := delivery.Apply(bundle)
	if err != nil || got != "running" {
		t.Fatalf("first apply = %q, %v", got, err)
	}
	wantVerbs := "daemon-reload,restart,is-active,daemon-reload,enable,restart,is-active"
	if strings.Join(runner.verbs, ",") != wantVerbs {
		t.Fatalf("verbs = %v", runner.verbs)
	}
	dropIn := filepath.Join(unitDir, webUnit+".d", "91-openwises-public-origin.conf")
	dropRaw, err := os.ReadFile(dropIn)
	if err != nil {
		t.Fatal(err)
	}
	if string(dropRaw) != "[Service]\nEnvironment=\"PLATFORM_BASE_URL=https://"+hostname+"\"\n" {
		t.Fatalf("drop-in = %q", dropRaw)
	}
	originManifest := filepath.Join(unitDir, "openwises-web-origin-"+sha256HexStr(webUnit)+".json")
	manifestRaw, _ := os.ReadFile(originManifest)
	var manifest map[string]any
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest["phase"] != "applied" {
		t.Fatalf("origin manifest phase = %v", manifest["phase"])
	}

	verbsBefore := len(runner.verbs)
	got, err = delivery.Apply(bundle)
	if err != nil || got != "running" {
		t.Fatalf("second apply = %q, %v", got, err)
	}
	if runner.restartCount() != 2 {
		t.Fatalf("restart count = %d, want 2", runner.restartCount())
	}
	if newVerbs := runner.verbs[verbsBefore:]; strings.Join(newVerbs, ",") != "is-active,is-active" {
		t.Fatalf("second apply verbs = %v", newVerbs)
	}

	// Foreign override: refusal with zero new verbs.
	foreign := filepath.Join(unitDir, webUnit+".d", "99-foreign.conf")
	if err := os.WriteFile(foreign, []byte("[Service]\nEnvironment=\"PLATFORM_BASE_URL=https://other.invalid\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	verbsBefore = len(runner.verbs)
	if _, err := delivery.Apply(bundle); !errors.Is(err, ErrCredentials) {
		t.Fatalf("foreign override error = %v", err)
	}
	if len(runner.verbs) != verbsBefore {
		t.Fatalf("foreign override ran verbs: %v", runner.verbs[verbsBefore:])
	}
	if err := os.Remove(foreign); err != nil {
		t.Fatal(err)
	}

	// Web unit changed: refusal with zero new verbs.
	if err := os.WriteFile(webPath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	verbsBefore = len(runner.verbs)
	if _, err := delivery.Apply(bundle); !errors.Is(err, ErrCredentials) {
		t.Fatalf("tampered unit error = %v", err)
	}
	if len(runner.verbs) != verbsBefore {
		t.Fatalf("tampered unit ran verbs: %v", runner.verbs[verbsBefore:])
	}
	runner.checkTimeouts(t)
}

// --- instance proof ---

func setProofReady(t *testing.T, creds *AgentCredentials, hostname string) {
	t.Helper()
	setRecord(t, creds, func(rec *Record) {
		rec.Set("phase", "ready")
		rec.Set("connector_hostname", hostname)
		rec.Set("access", "wi_at_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
		rec.Set("access_expires_at", int64(2000000300000))
	})
}

func TestInstanceProof(t *testing.T) {
	hostname := "nxx" + strings.Repeat("a", 32) + ".example.invalid"
	creds := newTestCreds(t)
	setProofReady(t, creds, hostname)
	proof := &InstanceProof{Credentials: creds, Enabled: true,
		WallClock: func() int64 { return 2000000000 },
		MonoClock: func() float64 { return 1000.0 }}
	challenge := strings.Repeat("c", 32)
	req := ProofRequest{Method: "GET", Path: InstanceProofPath, Host: hostname,
		QueryString: "challenge=" + challenge + "&generation=1"}
	out := proof.Handle(req)
	if out.Status != 200 {
		t.Fatalf("proof status = %d body %s", out.Status, out.Body)
	}
	if out.Headers["Content-Type"] != "application/json" ||
		out.Headers["Cache-Control"] != "no-store" {
		t.Fatalf("headers = %v", out.Headers)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(out.Body), &body); err != nil {
		t.Fatal(err)
	}
	token, _ := body["proof"].(string)
	if token == "" {
		t.Fatal("no proof token")
	}
	header, claims := decodeJWT(t, token)
	if header["typ"] != InstanceProofType || header["alg"] != "ES256" {
		t.Fatalf("header = %v", header)
	}
	if claims["iss"] != testOrigin || claims["site_id"] != testSiteID ||
		claims["sub"] != "instance-A" || claims["aud"] != hostname ||
		claims["challenge"] != challenge || claims["generation"] != float64(1) ||
		claims["iat"] != float64(2000000000) || claims["exp"] != float64(2000000015) {
		t.Fatalf("claims = %v", claims)
	}
	// Gates → 404.
	bad := []ProofRequest{
		{Method: "GET", Path: InstanceProofPath, Host: "other.invalid", QueryString: req.QueryString},
		{Method: "GET", Path: InstanceProofPath, Host: hostname + ":443", QueryString: req.QueryString},
		{Method: "GET", Path: InstanceProofPath, Host: hostname, Cookie: "a=b", QueryString: req.QueryString},
		{Method: "GET", Path: InstanceProofPath, Host: hostname, TransferEncoding: "chunked", QueryString: req.QueryString},
		{Method: "GET", Path: InstanceProofPath, Host: hostname, ContentLength: "2", QueryString: req.QueryString},
		{Method: "POST", Path: InstanceProofPath, Host: hostname, QueryString: req.QueryString},
		{Method: "GET", Path: InstanceProofPath, Host: hostname, QueryString: "challenge=short&generation=1"},
		{Method: "GET", Path: InstanceProofPath, Host: hostname, QueryString: "challenge=" + challenge + "&generation=0"},
		{Method: "GET", Path: InstanceProofPath, Host: hostname, QueryString: "challenge=" + challenge + "&generation=1&extra=1"},
		{Method: "GET", Path: InstanceProofPath, Host: hostname, QueryString: "challenge=" + challenge + "&generation=1&generation=2"},
		{Method: "GET", Path: InstanceProofPath, Host: hostname, QueryString: "challenge=" + challenge + "&generation=1&" + strings.Repeat("x", 300)},
	}
	for i, r := range bad {
		if got := proof.Handle(r); got.Status != 404 {
			t.Fatalf("bad[%d] status = %d", i, got.Status)
		}
	}
	// Record gates → 404.
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "pending") })
	if got := proof.Handle(req); got.Status != 404 {
		t.Fatalf("pending phase status = %d", got.Status)
	}
	setProofReady(t, creds, hostname)
	setRecord(t, creds, func(rec *Record) { rec.Set("access_expires_at", int64(2000000000000)) })
	if got := proof.Handle(req); got.Status != 404 {
		t.Fatalf("expired access status = %d", got.Status)
	}
	setProofReady(t, creds, hostname)
	setRecord(t, creds, func(rec *Record) { rec.Pop("connector_hostname") })
	if got := proof.Handle(req); got.Status != 404 {
		t.Fatalf("missing hostname status = %d", got.Status)
	}
	// Disabled / wrong path fall through without reading credentials.
	disabled := &InstanceProof{Credentials: nil, Enabled: false}
	if got := disabled.Handle(req); !got.Fallback {
		t.Fatalf("disabled fallback = %+v", got)
	}
	if got := proof.Handle(ProofRequest{Method: "GET", Path: "/other", Host: hostname}); !got.Fallback {
		t.Fatalf("wrong path fallback = %+v", got)
	}
}

func TestInstanceProofRateLimit(t *testing.T) {
	hostname := "nxx" + strings.Repeat("a", 32) + ".example.invalid"
	creds := newTestCreds(t)
	setProofReady(t, creds, hostname)
	proof := &InstanceProof{Credentials: creds, Enabled: true,
		WallClock: func() int64 { return 2000000000 },
		MonoClock: func() float64 { return 1000.0 }}
	challenge := strings.Repeat("c", 32)
	req := ProofRequest{Method: "GET", Path: InstanceProofPath, Host: hostname,
		QueryString: "challenge=" + challenge + "&generation=1"}
	for i := 0; i < 30; i++ {
		if got := proof.Handle(req); got.Status != 200 {
			t.Fatalf("request %d status = %d", i+1, got.Status)
		}
	}
	if got := proof.Handle(req); got.Status != 429 {
		t.Fatalf("31st status = %d", got.Status)
	}
}

// --- visitor health ---

func TestVisitorHealth(t *testing.T) {
	hostname := "nxx" + strings.Repeat("a", 32) + ".example.invalid"
	creds := newTestCreds(t)
	setProofReady(t, creds, hostname)
	clockVal := 2000000000.0
	health := &VisitorHealth{Credentials: creds, Enabled: true,
		Clock: func() float64 { return clockVal }}
	req := HealthRequest{Method: "GET", Path: VisitorHealthPath, Host: hostname,
		Origin: testOrigin}
	out := health.Handle(req)
	if out.Status != 200 || out.Body != `{"status":"ok"}` {
		t.Fatalf("health = %d %q", out.Status, out.Body)
	}
	if out.Headers["Access-Control-Allow-Origin"] != testOrigin {
		t.Fatalf("ACAO = %v", out.Headers)
	}
	if _, ok := out.Headers["Access-Control-Allow-Credentials"]; ok {
		t.Fatal("ACA-Credentials present")
	}
	if out.Headers["Cache-Control"] != "no-store" ||
		out.Headers["X-Content-Type-Options"] != "nosniff" ||
		out.Headers["Vary"] != "Origin" {
		t.Fatalf("headers = %v", out.Headers)
	}
	if len(out.Body) >= 32 {
		t.Fatalf("body too long: %d", len(out.Body))
	}
	bad := []HealthRequest{
		{Method: "GET", Path: VisitorHealthPath, Host: "other.invalid"},
		{Method: "GET", Path: VisitorHealthPath, Host: hostname + ":443"},
		{Method: "GET", Path: VisitorHealthPath, Host: hostname, Origin: "https://evil.invalid"},
		{Method: "GET", Path: VisitorHealthPath, Host: hostname, Cookie: "a=b"},
		{Method: "GET", Path: VisitorHealthPath, Host: hostname, Authorization: "DPoP x"},
		{Method: "GET", Path: VisitorHealthPath, Host: hostname, QueryString: "x=1"},
		{Method: "POST", Path: VisitorHealthPath, Host: hostname},
		{Method: "GET", Path: VisitorHealthPath, Host: hostname, TransferEncoding: "chunked"},
		{Method: "GET", Path: VisitorHealthPath, Host: hostname, ContentLength: "2"},
	}
	for i, r := range bad {
		if got := health.Handle(r); got.Status != 404 {
			t.Fatalf("bad[%d] status = %d", i, got.Status)
		}
	}
	setRecord(t, creds, func(rec *Record) { rec.Set("phase", "pending") })
	if got := health.Handle(req); got.Status != 404 {
		t.Fatalf("pending status = %d", got.Status)
	}
	setProofReady(t, creds, hostname)
	setRecord(t, creds, func(rec *Record) { rec.Set("access_expires_at", int64(2000000000000)) })
	if got := health.Handle(req); got.Status != 404 {
		t.Fatalf("expired status = %d", got.Status)
	}
	disabled := &VisitorHealth{Credentials: nil, Enabled: false}
	if got := disabled.Handle(req); !got.Fallback {
		t.Fatalf("disabled fallback = %+v", got)
	}
}

func TestVisitorHealthRateLimit(t *testing.T) {
	hostname := "nxx" + strings.Repeat("a", 32) + ".example.invalid"
	creds := newTestCreds(t)
	setProofReady(t, creds, hostname)
	clockVal := 2000000000.0
	health := &VisitorHealth{Credentials: creds, Enabled: true,
		Clock: func() float64 { return clockVal }}
	req := HealthRequest{Method: "GET", Path: VisitorHealthPath, Host: hostname}
	for i := 0; i < 120; i++ {
		if got := health.Handle(req); got.Status != 200 {
			t.Fatalf("request %d status = %d", i+1, got.Status)
		}
	}
	got := health.Handle(req)
	if got.Status != 429 || got.Headers["Retry-After"] != "60" {
		t.Fatalf("121st = %d %v", got.Status, got.Headers)
	}
	clockVal += 60
	if got := health.Handle(req); got.Status != 200 {
		t.Fatalf("after window status = %d", got.Status)
	}
}

// --- registry ---

type fakeAuthority struct {
	snap *AuthoritySnapshot
}

func (f *fakeAuthority) Snapshot(string) (*AuthoritySnapshot, error) {
	// A copy: Python's authority source builds a fresh snapshot per
	// call, so a mutation during verification must not rewrite the
	// snapshot captured at reconcile start.
	cp := *f.snap
	if f.snap.Binding != nil {
		b := *f.snap.Binding
		cp.Binding = &b
	}
	return &cp, nil
}

type dnsCall struct{ hostname, target, operation string }

type fakeDNS struct {
	calls     []dnsCall
	failFirst bool
	failed    bool
}

func (f *fakeDNS) Ensure(h, t, op string) error {
	f.calls = append(f.calls, dnsCall{h, t, op})
	if f.failFirst && !f.failed {
		f.failed = true
		return errors.New("dns timeout")
	}
	return nil
}

type fakeVerifier struct {
	mode   string
	calls  int
	mutate func()
	err    error
}

func (f *fakeVerifier) Check(row map[string]any, challenge string) (map[string]any, error) {
	f.calls++
	if f.mutate != nil {
		f.mutate()
	}
	if f.err != nil {
		return nil, f.err
	}
	switch f.mode {
	case "wrong_instance":
		return map[string]any{"instance_id": "other", "hostname": row["hostname"],
			"generation": row["generation"], "challenge": challenge, "https_ok": true}, nil
	default:
		return map[string]any{"instance_id": row["instance_id"], "hostname": row["hostname"],
			"generation": row["generation"], "challenge": challenge, "https_ok": true}, nil
	}
}

type fakePublisher struct {
	publishes  []string
	withdraws  []string
	publishErr error
}

func (f *fakePublisher) Publish(instanceID, hostname, operation string, checked int64) error {
	if f.publishErr != nil {
		return f.publishErr
	}
	f.publishes = append(f.publishes, operation)
	return nil
}

func (f *fakePublisher) Withdraw(instanceID, operation string) error {
	f.withdraws = append(f.withdraws, operation)
	return nil
}

type fakeTunnel struct {
	ready bool
	calls int
	err   error
}

func (f *fakeTunnel) Ensure(row map[string]any, operation string) (map[string]any, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return map[string]any{"ready": f.ready}, nil
}

type registryTest struct {
	reg       *Registry
	authority *fakeAuthority
	clockVal  *int64
}

func newRegistryTest(t *testing.T, routeMode string) *registryTest {
	t.Helper()
	clockVal := new(int64)
	*clockVal = 2000000000
	authority := &fakeAuthority{snap: &AuthoritySnapshot{
		Status: "active", EntitlementEnd: 2000000000 + 30*86400, Revision: 1,
		Binding: testBinding(),
	}}
	dbPath := filepath.Join(t.TempDir(), "reg.db")
	reg, err := NewRegistry(dbPath, "example.invalid", authority,
		func() int64 { return *clockVal }, true, routeMode, nil,
		func(string) (*OriginCountryObservation, error) {
			return &OriginCountryObservation{InstanceID: "instance-A",
				Address: "8.8.8.8", Country: "vn", ObservedAt: *clockVal}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Initialize(); err != nil {
		t.Fatal(err)
	}
	return &registryTest{reg: reg, authority: authority, clockVal: clockVal}
}

func (rt *registryTest) ports(dns *fakeDNS, ver *fakeVerifier, pub *fakePublisher, tun *fakeTunnel) ReconcilePorts {
	return ReconcilePorts{DNS: dns, Verifier: ver, Publisher: pub, Tunnel: tun}
}

func isPermErr(err error) bool { return errors.Is(err, errRegistryPermission) }

func TestRegistry(t *testing.T) {
	t.Run("disabled", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		rt.reg.enabled = false
		dns := &fakeDNS{}
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); !isPermErr(err) {
			t.Fatalf("disabled enroll = %v", err)
		}
		if len(dns.calls) != 0 {
			t.Fatalf("dns calls = %d", len(dns.calls))
		}
	})
	t.Run("wrong_owner_and_expired", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		if _, err := rt.reg.Enroll("instance-A", "someone-else", []string{"8.8.8.8"}, nil, nil, true); !isPermErr(err) {
			t.Fatalf("wrong owner = %v", err)
		}
		rt.authority.snap.EntitlementEnd = 2000000000
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); !isPermErr(err) {
			t.Fatalf("expired = %v", err)
		}
	})
	t.Run("idempotent_across_restart", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		row1, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		dbPath := rt.reg.dbPathForTest()
		rt2, err := NewRegistry(dbPath, "example.invalid", rt.authority,
			func() int64 { return *rt.clockVal }, true, "direct", nil, rt.reg.countryLookup)
		if err != nil {
			t.Fatal(err)
		}
		if err := rt2.Initialize(); err != nil {
			t.Fatal(err)
		}
		row2, err := rt2.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		if row1["hostname"] != row2["hostname"] || row1["generation"] != row2["generation"] {
			t.Fatalf("restart changed row: %+v vs %+v", row1, row2)
		}
	})
	t.Run("ipv6_preferred_and_cgnat", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		row, err := rt.reg.Enroll("instance-A", testOwnerID,
			[]string{"8.8.8.8", "2001:4860:4860::8888"}, nil, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		if row["target"] != "2001:4860:4860::8888" || row["route"] != "direct" {
			t.Fatalf("row = %+v", row)
		}
		rt2 := newRegistryTest(t, "direct")
		row, err = rt2.reg.Enroll("instance-A", testOwnerID, []string{"100.64.0.1"}, nil, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		if row["route"] != "tunnel_required" {
			t.Fatalf("cgnat route = %s", row["route"])
		}
		dns := &fakeDNS{}
		got, err := rt2.reg.Reconcile("instance-A", testOwnerID,
			rt2.ports(dns, &fakeVerifier{}, &fakePublisher{}, nil))
		if err != nil || got != "unpublished" || len(dns.calls) != 0 {
			t.Fatalf("cgnat reconcile = %q, %v, dns %d", got, err, len(dns.calls))
		}
	})
	t.Run("consent_false_unpublished", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, false); err != nil {
			t.Fatal(err)
		}
		dns := &fakeDNS{}
		pub := &fakePublisher{}
		got, err := rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(dns, &fakeVerifier{}, pub, nil))
		if err != nil || got != "unpublished" || len(dns.calls) != 0 || len(pub.withdraws) != 1 {
			t.Fatalf("consent reconcile = %q, %v, dns %d, withdraws %d", got, err, len(dns.calls), len(pub.withdraws))
		}
	})
	t.Run("uncertain_dns_retry_published", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		dns := &fakeDNS{failFirst: true}
		pub := &fakePublisher{}
		got, err := rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(dns, &fakeVerifier{}, pub, nil))
		if err != nil || got != "retry" {
			t.Fatalf("first reconcile = %q, %v", got, err)
		}
		// Round 11 classification: a transient DNS failure must not
		// withdraw the publication.
		if len(pub.withdraws) != 0 {
			t.Fatalf("transient dns failure withdrew: %d", len(pub.withdraws))
		}
		got, err = rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(dns, &fakeVerifier{}, pub, nil))
		if err != nil || got != "published" {
			t.Fatalf("second reconcile = %q, %v", got, err)
		}
		if len(dns.calls) != 2 || dns.calls[0].operation != dns.calls[1].operation {
			t.Fatalf("dns operations differ: %+v", dns.calls)
		}
		if len(pub.publishes) != 1 {
			t.Fatalf("publishes = %d", len(pub.publishes))
		}
	})
	t.Run("wrong_proof_retry", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		dns := &fakeDNS{}
		pub := &fakePublisher{}
		got, err := rt.reg.Reconcile("instance-A", testOwnerID,
			rt.ports(dns, &fakeVerifier{mode: "wrong_instance"}, pub, nil))
		if err != nil || got != "retry" || len(pub.publishes) != 0 {
			t.Fatalf("wrong proof = %q, %v, publishes %d", got, err, len(pub.publishes))
		}
	})
	t.Run("ip_change_generation_retry_no_withdraw", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		row1, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		dns := &fakeDNS{}
		pub := &fakePublisher{}
		if got, err := rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(dns, &fakeVerifier{}, pub, nil)); err != nil || got != "published" {
			t.Fatalf("first reconcile = %q, %v", got, err)
		}
		row2, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"1.1.1.1"}, nil, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		if row2["hostname"] != row1["hostname"] || row2["generation"] != row1["generation"].(int64)+1 ||
			row2["state"] != "reserved" {
			t.Fatalf("ip change row = %+v", row2)
		}
		dns.failFirst = true
		got, err := rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(dns, &fakeVerifier{}, pub, nil))
		if err != nil || got != "retry" || len(pub.withdraws) != 0 {
			t.Fatalf("failing reconcile = %q, %v, withdraws %d", got, err, len(pub.withdraws))
		}
		// The retry then publishes the new generation normally.
		got, err = rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(dns, &fakeVerifier{}, pub, nil))
		if err != nil || got != "published" || len(pub.publishes) != 2 {
			t.Fatalf("recovery reconcile = %q, %v, publishes %d", got, err, len(pub.publishes))
		}
	})
	t.Run("clock_rollback", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		*rt.clockVal--
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); !isPermErr(err) {
			t.Fatalf("rollback enroll = %v", err)
		}
		if _, err := rt.reg.Reconcile("instance-A", testOwnerID,
			rt.ports(&fakeDNS{}, &fakeVerifier{}, &fakePublisher{}, nil)); !isPermErr(err) {
			t.Fatalf("rollback reconcile = %v", err)
		}
	})
	t.Run("authority_change_retry", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		ver := &fakeVerifier{mutate: func() { rt.authority.snap.Revision = 2 }}
		pub := &fakePublisher{}
		got, err := rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(&fakeDNS{}, ver, pub, nil))
		if err != nil || got != "retry" || len(pub.publishes) != 0 {
			t.Fatalf("authority change = %q, %v, publishes %d", got, err, len(pub.publishes))
		}
		row, _ := rt.reg.getRow("instance-A")
		if row["state"] != "reserved" {
			t.Fatalf("state after retry = %s", row["state"])
		}
	})
	t.Run("invalid_zones_and_route", func(t *testing.T) {
		for _, zone := range []string{"EXAMPLE.test", "https://example.test", "evil.test/path", "localhost"} {
			if _, err := NewRegistry(filepath.Join(t.TempDir(), "r.db"), zone, rtAuthority(),
				func() int64 { return 2000000000 }, true, "direct", nil, nil); err == nil {
				t.Fatalf("zone %q accepted", zone)
			}
		}
		if _, err := NewRegistry(filepath.Join(t.TempDir(), "r.db"), "example.invalid", rtAuthority(),
			func() int64 { return 2000000000 }, true, "bogus", nil, nil); err == nil {
			t.Fatal("bogus route accepted")
		}
	})
	t.Run("public_entry_and_touch", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		if got, err := rt.reg.Reconcile("instance-A", testOwnerID,
			rt.ports(&fakeDNS{}, &fakeVerifier{}, &fakePublisher{}, nil)); err != nil || got != "published" {
			t.Fatalf("reconcile = %q, %v", got, err)
		}
		entry, err := rt.reg.PublicEntry("instance-A")
		if err != nil || entry == nil || entry["checked_at"] != *rt.clockVal {
			t.Fatalf("entry = %+v, %v", entry, err)
		}
		*rt.clockVal += 61
		if entry, _ := rt.reg.PublicEntry("instance-A"); entry != nil {
			t.Fatalf("stale entry = %+v", entry)
		}
		*rt.clockVal -= 61
		rt.authority.snap.Status = "revoked"
		if entry, _ := rt.reg.PublicEntry("instance-A"); entry != nil {
			t.Fatalf("revoked entry = %+v", entry)
		}
		rt.authority.snap.Status = "active"
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"1.1.1.1"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		if entry, _ := rt.reg.PublicEntry("instance-A"); entry != nil {
			t.Fatalf("ip-changed entry = %+v", entry)
		}
		// Touch on a non-published row is False.
		if row, err := rt.reg.TouchPublication("instance-A", testOwnerID); err != nil || row != nil {
			t.Fatalf("touch non-published = %+v, %v", row, err)
		}
	})
	t.Run("touch_published", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		if got, err := rt.reg.Reconcile("instance-A", testOwnerID,
			rt.ports(&fakeDNS{}, &fakeVerifier{}, &fakePublisher{}, nil)); err != nil || got != "published" {
			t.Fatalf("reconcile = %q, %v", got, err)
		}
		*rt.clockVal += 10
		row, err := rt.reg.TouchPublication("instance-A", testOwnerID)
		if err != nil || row == nil || row["checked_at"] != *rt.clockVal {
			t.Fatalf("touch = %+v, %v", row, err)
		}
	})
	t.Run("suspend", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		if err := rt.reg.Suspend("instance-A", testOwnerID); err != nil {
			t.Fatalf("suspend missing = %v", err)
		}
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		if err := rt.reg.Suspend("instance-A", "someone-else"); !isPermErr(err) {
			t.Fatalf("suspend wrong owner = %v", err)
		}
		if err := rt.reg.Suspend("instance-A", testOwnerID); err != nil {
			t.Fatalf("suspend = %v", err)
		}
		row, _ := rt.reg.getRow("instance-A")
		if row["state"] != "reserved" || row["checked_at"] != nil {
			t.Fatalf("suspended row = %+v", row)
		}
	})
	t.Run("tunnel_route", func(t *testing.T) {
		rt := newRegistryTest(t, "tunnel")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"100.64.0.1"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		tun := &fakeTunnel{ready: false}
		pub := &fakePublisher{}
		got, err := rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(nil, &fakeVerifier{}, pub, tun))
		if err != nil || got != "awaiting_connector" || len(pub.withdraws) != 1 {
			t.Fatalf("not ready = %q, %v, withdraws %d", got, err, len(pub.withdraws))
		}
		tun.ready = true
		got, err = rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(nil, &fakeVerifier{}, pub, tun))
		if err != nil || got != "published" {
			t.Fatalf("ready tunnel = %q, %v", got, err)
		}
	})
	t.Run("tunnel_ensure_error_retry_no_withdraw", func(t *testing.T) {
		// The round-10 flip regression in miniature: the tunnel
		// provider errors on the first reconcile (there: a stale
		// registry hostname vs the provider state). The directory
		// publication must survive; only the row resets.
		rt := newRegistryTest(t, "tunnel")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"100.64.0.1"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		tun := &fakeTunnel{err: errors.New("provider_scope_changed")}
		pub := &fakePublisher{}
		got, err := rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(nil, &fakeVerifier{}, pub, tun))
		if err != nil || got != "retry" || len(pub.withdraws) != 0 {
			t.Fatalf("failing reconcile = %q, %v, withdraws %d", got, err, len(pub.withdraws))
		}
		row, _ := rt.reg.getRow("instance-A")
		if row["state"] != "reserved" {
			t.Fatalf("state after transient failure = %s", row["state"])
		}
		tun.err = nil
		tun.ready = true
		got, err = rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(nil, &fakeVerifier{}, pub, tun))
		if err != nil || got != "published" || len(pub.publishes) != 1 {
			t.Fatalf("recovery reconcile = %q, %v, publishes %d", got, err, len(pub.publishes))
		}
	})
	t.Run("authority_change_withdraws", func(t *testing.T) {
		// Authority-class failures keep Python's road: revocation
		// wins and the publication is withdrawn.
		rt := newRegistryTest(t, "direct")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		ver := &fakeVerifier{mutate: func() { rt.authority.snap.Revision = 2 }}
		pub := &fakePublisher{}
		got, err := rt.reg.Reconcile("instance-A", testOwnerID, rt.ports(&fakeDNS{}, ver, pub, nil))
		if err != nil || got != "retry" || len(pub.withdraws) != 1 {
			t.Fatalf("authority change = %q, %v, withdraws %d", got, err, len(pub.withdraws))
		}
	})
	t.Run("verifier_error_retry_no_withdraw", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		pub := &fakePublisher{}
		got, err := rt.reg.Reconcile("instance-A", testOwnerID,
			rt.ports(&fakeDNS{}, &fakeVerifier{err: errors.New("proof fetch timeout")}, pub, nil))
		if err != nil || got != "retry" || len(pub.withdraws) != 0 {
			t.Fatalf("verifier error = %q, %v, withdraws %d", got, err, len(pub.withdraws))
		}
	})
	t.Run("binding_and_stale", func(t *testing.T) {
		rt := newRegistryTest(t, "direct")
		if _, err := rt.reg.Enroll("instance-A", testOwnerID, []string{"8.8.8.8"}, nil, nil, true); err != nil {
			t.Fatal(err)
		}
		rt.authority.snap.Binding = &licensing.Binding{OwnerID: testOwnerID,
			OrderID: "order-B", LicenseID: "license-A", InstanceID: "instance-A"}
		if _, err := rt.reg.Reconcile("instance-A", testOwnerID,
			rt.ports(&fakeDNS{}, &fakeVerifier{}, &fakePublisher{}, nil)); !isPermErr(err) {
			t.Fatalf("binding mismatch = %v", err)
		}
		rt.authority.snap.Binding = testBinding()
		rt.authority.snap.Revision = 2
		if _, err := rt.reg.Reconcile("instance-A", testOwnerID,
			rt.ports(&fakeDNS{}, &fakeVerifier{}, &fakePublisher{}, nil)); !isPermErr(err) {
			t.Fatalf("stale revision = %v", err)
		}
	})
}

func rtAuthority() RegistryAuthority {
	return &fakeAuthority{snap: &AuthoritySnapshot{Status: "active",
		EntitlementEnd: 2000000000 + 30*86400, Revision: 1, Binding: testBinding()}}
}

// dbPathForTest exposes the registry's database path for restart tests.
func (r *Registry) dbPathForTest() string { return r.dbPath }
