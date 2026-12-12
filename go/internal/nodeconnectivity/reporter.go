// reporter.go ports network_reporter.py's local address reader and
// heartbeat-verified network reporter. The original A1 local-ready skip /
// six-hour fallback is historical source behavior, superseded here by
// authenticated connector reconciliation after every eligible report.
package connectivity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"syscall"
	"time"
)

// ConnectorRefreshSeconds retains the original A1 six-hour value for API
// compatibility. It no longer authorizes skipping current connector fetches.
const ConnectorRefreshSeconds = 21600

// ReporterTelemetry is the telemetry surface NetworkReporter uses. The
// agent package's telemetry implements it; the interface keeps
// connectivity free of an import cycle. An empty category means "no
// error category" (Python's error_category=None).
type ReporterTelemetry interface {
	RecordReporter(state string, errorCategory string)
	RecordStep(step string, seconds float64)
}

// ReporterRefusalTelemetry is the optional telemetry surface for the
// center's refusal codes: RecordRefusal stores the step ("report" or
// "connector") and the fixed code (keeping the first refusal time of a
// streak); ClearRefusal removes them once the step is accepted again.
type ReporterRefusalTelemetry interface {
	RecordRefusal(step, code string)
	ClearRefusal()
}

// HealthCheckSeconds is the connector health probe cadence in run
// mode; UnhealthyChecks consecutive unhealthy readings (or one
// invalid-secret signal) trigger a connector refetch, at most once per
// HealthRefetchCooldown seconds.
const (
	HealthCheckSeconds    = 60
	UnhealthyChecks       = 3
	HealthRefetchCooldown = 300
	// HealthRefetchMaxCooldown caps the backoff after failed refetch rounds
	// (5 -> 10 -> 20 -> 30 min), so a connector the agent cannot apply
	// (pilot node 11-23) is not refetched every five minutes for ever.
	HealthRefetchMaxCooldown = 1800
)

// AddressRunner runs the ip command; it returns stdout bytes. A nil
// runner means the default exec implementation.
type AddressRunner func(args []string, env []string, timeout time.Duration) ([]byte, error)

func defaultAddressRunner(args []string, env []string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = env
	return cmd.Output()
}

// SystemAddresses ports network_reporter.SystemAddresses: the first
// usable ip binary, `-j address show`, parsed under the same caps.
type SystemAddresses struct {
	Runner AddressRunner
}

var ipCandidates = []string{"/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"}

// Addresses returns the collected local address strings.
func (s SystemAddresses) Addresses() ([]string, error) {
	runner := s.Runner
	if runner == nil {
		runner = defaultAddressRunner
	}
	var ip string
	for _, cand := range ipCandidates {
		resolved, err := filepath.EvalSymlinks(cand)
		if err != nil {
			continue
		}
		st, err := os.Stat(resolved)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != 0 {
			continue
		}
		if st.Mode().Perm()&0o022 != 0 {
			continue
		}
		ip = cand
		break
	}
	if ip == "" {
		return nil, fmt.Errorf("supported local interface reader unavailable")
	}
	out, err := runner([]string{ip, "-j", "address", "show"},
		[]string{"PATH=/usr/bin:/bin", "LANG=C"}, time.Second)
	if err != nil {
		return nil, err
	}
	if len(out) > 65536 {
		return nil, fmt.Errorf("interface output too large")
	}
	var rows []map[string]any
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, err
	}
	if len(rows) > 256 {
		return nil, fmt.Errorf("interface row count exceeded")
	}
	var values []string
	for _, row := range rows {
		infos, _ := row["addr_info"].([]any)
		if row["addr_info"] != nil && infos == nil {
			return nil, fmt.Errorf("addr_info must be a list")
		}
		for _, infoAny := range infos {
			info, ok := infoAny.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("addr_info entries must be objects")
			}
			local, _ := info["local"].(string)
			if local == "" || len(local) > 64 {
				continue
			}
			values = append(values, local)
			if len(values) > 256 {
				return nil, fmt.Errorf("address count exceeded")
			}
		}
	}
	return values, nil
}

// ReporterTransport is the AgentTransport surface NetworkReporter uses.
type ReporterTransport interface {
	ReportNetwork(ctx context.Context, addresses []string) (string, error)
	FetchConnector(ctx context.Context) (*ConnectorBundle, error)
	// Zone returns "" when the transport has no connector zone
	// (Python's connector_zone None).
	Zone() string
}

// ReporterConnector is the ConnectorDelivery surface NetworkReporter uses.
type ReporterConnector interface {
	// LocalReady remains part of the compatibility interface; it is not
	// evidence that the hub's connector credential is still current.
	LocalReady() bool
	Apply(bundle *ConnectorBundle) (string, error)
}

var reporterEpoch = time.Now()

func monotonicSeconds() float64 {
	return time.Since(reporterEpoch).Seconds()
}

// NetworkReporter ports network_reporter.NetworkReporter. Report is
// synchronous in Go (there is no asyncio loop to stall); the observable
// is the State field, not the return value, exactly as in Python where
// __call__ returns None.
type NetworkReporter struct {
	Transport ReporterTransport
	Source    func() ([]string, error)
	Connector ReporterConnector
	Clock     func() float64
	// RefreshSeconds is historical A1 configuration retained for compatibility.
	// Current connector reconciliation does not use it to skip remote reads.
	RefreshSeconds float64
	Telemetry      ReporterTelemetry

	// Health is the optional connector probe (CheckHealth and the
	// post-refusal restart decision); nil disables both.
	Health ConnectorHealth
	// UnhealthyAfter / RefetchCooldown default to UnhealthyChecks /
	// HealthRefetchCooldown.
	UnhealthyAfter  int
	RefetchCooldown float64
	// Logf receives one line per refusal/recovery transition (codes and
	// states only); nil means silent.
	Logf func(format string, args ...any)

	State string
	// settle* (SettleWait): fast follow-up reports until the first connector
	settled     bool
	settleStart float64
	settleTries int

	mu sync.Mutex
	// refusal is the step and code of the last center refusal, nil once
	// that step is accepted again.
	refusal       *reporterRefusal
	lastLogged    string
	unhealthy     int
	lastRefetchAt *float64
	// refetchFails: consecutive failed refetch/apply rounds; each doubles
	// the cooldown up to HealthRefetchMaxCooldown (node 1.0.18).
	refetchFails int
	// connectorSyncedAt retains the last successful reconciliation timestamp;
	// it does not establish remote credential freshness or gate future reads.
	connectorSyncedAt *float64
}

type reporterRefusal struct{ step, code string }

// ReporterRestarter is the optional connector surface for a forced
// restart (ConnectorDelivery.ApplyRestart).
type ReporterRestarter interface {
	ApplyRestart(bundle *ConnectorBundle) (string, error)
}

func (r *NetworkReporter) clock() float64 {
	if r.Clock != nil {
		return r.Clock()
	}
	return monotonicSeconds()
}

// refreshSeconds preserves the historical A1 accessor; the current fetch
// decision does not consult this compatibility helper.
func (r *NetworkReporter) refreshSeconds() float64 {
	if r.RefreshSeconds != 0 {
		return r.RefreshSeconds
	}
	return ConnectorRefreshSeconds
}

// connectorLocalReady preserves the historical local-presence probe. Current
// scheduling does not use local presence to attest a remote credential.
func (r *NetworkReporter) connectorLocalReady() (ready bool) {
	defer func() {
		if recover() != nil {
			ready = false
		}
	}()
	if r.Connector == nil {
		return false
	}
	return r.Connector.LocalReady()
}

func (r *NetworkReporter) connectorDue() bool {
	// A running local unit cannot attest that the hub has not rotated its
	// connector token. Reconcile the existing authenticated bundle after
	// every eligible verified report; the manager skips unchanged restarts.
	// RefreshSeconds is retained for API compatibility, not remote freshness.
	return true
}

// Report ports NetworkReporter.__call__. A lease that is not signature
// verified raises outside the try (state stays 'not_reported'); any
// other failure sets state 'pending', records the error category
// (type name only, never the message), and re-raises.
func (r *NetworkReporter) Report(ctx context.Context, signatureVerified bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.State == "" {
		r.State = "not_reported"
	}
	if !signatureVerified {
		return fmt.Errorf("verified heartbeat required")
	}
	if r.Source == nil {
		r.State = "pending"
		err := fmt.Errorf("explicit local source required")
		r.recordReporter("pending", "ValueError")
		return err
	}
	step := "report"
	err := func() error {
		local, err := r.Source()
		if err != nil {
			return err
		}
		assessment, err := AssessNetwork(local, nil, nil)
		if err != nil {
			return err
		}
		addresses := make([]string, 0, len(assessment.PublicCandidates))
		seen := map[string]bool{}
		for _, c := range assessment.PublicCandidates {
			if !seen[c.Canonical] {
				seen[c.Canonical] = true
				addresses = append(addresses, c.Canonical)
			}
		}
		sort.Strings(addresses)
		if len(addresses) > 16 {
			addresses = addresses[:16]
		}
		reportStart := r.clock()
		state, err := r.Transport.ReportNetwork(ctx, addresses)
		if err != nil {
			return err
		}
		// A report accepted after a refusal (consent restored, binding
		// fixed) always reconciles the connector below; when the local
		// connector is not healthy the unit is restarted even if the
		// token is unchanged.
		afterRefusal := r.refusal != nil
		if afterRefusal && r.refusal.step == "report" {
			r.clearRefusal("report")
		}
		r.State = state
		if r.Telemetry != nil {
			r.Telemetry.RecordStep("report", r.clock()-reportStart)
		}
		if r.Transport.Zone() != "" {
			if r.Connector == nil {
				r.State = "connector_required"
				return nil
			}
			if r.connectorDue() {
				step = "connector"
				connStart := r.clock()
				force := false
				if afterRefusal && r.Health != nil {
					reading := r.Health.Probe(ctx)
					force = reading != HealthReady && reading != HealthUnknown
				}
				bundle, err := r.Transport.FetchConnector(ctx)
				if err != nil {
					return err
				}
				if _, err := r.applyConnector(bundle, force); err != nil {
					return err
				}
				if r.refusal != nil {
					r.clearRefusal("connector")
				}
				now := r.clock()
				r.connectorSyncedAt = &now
				r.State = "connector_started"
				if r.Telemetry != nil {
					r.Telemetry.RecordStep("connector", r.clock()-connStart)
				}
			} else {
				r.State = "connector_ready"
			}
		}
		return nil
	}()
	if err != nil {
		r.State = "pending"
		r.recordFailure(step, err)
		return err
	}
	r.recordReporter(r.State, "")
	return nil
}

// CheckHealth is one connector health check (run mode, every
// HealthCheckSeconds). After UnhealthyAfter consecutive unhealthy
// readings, or one invalid-secret signal, it refetches the connector
// envelope and applies it with a restart, at most once per
// RefetchCooldown. It returns the reading.
func (r *NetworkReporter) CheckHealth(ctx context.Context) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Health == nil || r.Connector == nil || r.Transport == nil || r.Transport.Zone() == "" {
		return "disabled"
	}
	reading := r.Health.Probe(ctx)
	switch reading {
	case HealthReady:
		r.unhealthy = 0
		return reading
	case HealthUnknown:
		return reading
	}
	r.unhealthy++
	after := r.UnhealthyAfter
	if after <= 0 {
		after = UnhealthyChecks
	}
	if reading != HealthInvalidSecret && r.unhealthy < after {
		return reading
	}
	cooldown := r.RefetchCooldown
	if cooldown <= 0 {
		cooldown = HealthRefetchCooldown
	}
	now := r.clock()
	for i := 0; i < r.refetchFails && cooldown < HealthRefetchMaxCooldown; i++ {
		cooldown *= 2
	}
	if cooldown > HealthRefetchMaxCooldown {
		cooldown = HealthRefetchMaxCooldown
	}
	if r.lastRefetchAt != nil && now-*r.lastRefetchAt < cooldown {
		return reading
	}
	prevRefetchAt := r.lastRefetchAt
	r.lastRefetchAt = &now
	r.logf("openwises-agent: connector %s (%d checks), refetching connector envelope", reading, r.unhealthy)
	bundle, err := r.Transport.FetchConnector(ctx)
	if err != nil && IsCredentialNotReady(err) {
		// The credential is rotating (or being resolved): nothing was
		// sent. Keep the cooldown unspent so the first check after the
		// credential is ready again refetches the token at once.
		r.lastRefetchAt = prevRefetchAt
		r.State = "pending"
		r.recordFailure("connector", err)
		return reading
	}
	if err == nil {
		_, err = r.applyConnector(bundle, true)
	}
	if err != nil {
		r.refetchFails++
		r.State = "pending"
		r.recordFailure("connector", err)
		return reading
	}
	r.refetchFails = 0
	r.unhealthy = 0
	if r.refusal != nil {
		r.clearRefusal("connector")
	}
	r.State = "connector_restarted"
	if r.Telemetry != nil {
		r.Telemetry.RecordStep("connector", r.clock()-now)
	}
	r.recordReporter(r.State, "")
	return reading
}

func (r *NetworkReporter) applyConnector(bundle *ConnectorBundle, force bool) (string, error) {
	if force {
		if restarter, ok := r.Connector.(ReporterRestarter); ok {
			return restarter.ApplyRestart(bundle)
		}
	}
	return r.Connector.Apply(bundle)
}

// recordFailure stores the error category (the center's refusal code
// when there is one) and logs each new step/category once.
func (r *NetworkReporter) recordFailure(step string, err error) {
	category := errorCategoryName(err)
	r.recordReporter("pending", category)
	if code := RefusalCode(err); code != "" {
		r.refusal = &reporterRefusal{step: step, code: code}
		if rt, ok := r.Telemetry.(ReporterRefusalTelemetry); ok {
			rt.RecordRefusal(step, code)
		}
		var se *StatusError
		status := 0
		if errors.As(err, &se) {
			status = se.Status
		}
		if key := "refused:" + step + ":" + code; key != r.lastLogged {
			r.lastLogged = key
			r.logf("openwises-agent: network %s refused by center: %s (HTTP %d)", step, code, status)
		}
		return
	}
	if key := "failed:" + step + ":" + category; key != r.lastLogged {
		r.lastLogged = key
		r.logf("openwises-agent: network %s failed: %s", step, category)
	}
}

func (r *NetworkReporter) clearRefusal(step string) {
	prev := r.refusal
	r.refusal = nil
	if rt, ok := r.Telemetry.(ReporterRefusalTelemetry); ok {
		rt.ClearRefusal()
	}
	if prev != nil {
		r.lastLogged = ""
		r.logf("openwises-agent: network %s accepted again (was refused: %s at %s)", step, prev.code, prev.step)
	}
}

func (r *NetworkReporter) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

func (r *NetworkReporter) recordReporter(state, category string) {
	if r.Telemetry != nil {
		r.Telemetry.RecordReporter(state, category)
	}
}

// errorCategoryName maps a Go error to the Python-style type name the
// telemetry stores: an explicit category when the error carries one,
// CredentialError for credential failures, otherwise the concrete type
// name (so a test double named ConnectionError records 'ConnectionError',
// exactly as Python records type(exc).__name__).
func errorCategoryName(err error) string {
	if err == nil {
		return ""
	}
	if code := RefusalCode(err); code != "" {
		return code
	}
	type categorized interface{ ErrorCategory() string }
	var cat categorized
	if errors.As(err, &cat) {
		return cat.ErrorCategory()
	}
	if errors.Is(err, ErrCredentials) {
		return "CredentialError"
	}
	t := reflect.TypeOf(err)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	name := t.Name()
	if name == "" || name == "errorString" {
		return "Error"
	}
	return name
}

// NewNetworkReporter builds a reporter in the initial 'not_reported'
// state (Python sets it in __init__).
func NewNetworkReporter(transport ReporterTransport, source func() ([]string, error), connector ReporterConnector, clock func() float64, refreshSeconds float64, telemetry ReporterTelemetry) *NetworkReporter {
	return &NetworkReporter{
		Transport: transport, Source: source, Connector: connector,
		Clock: clock, RefreshSeconds: refreshSeconds, Telemetry: telemetry,
		State: "not_reported",
	}
}

// SettleWait (agent 1.0.16, centre 11-23: a new node waited ~8 min in
// connector_pending) is the wait before the next report while the node has
// not reached a running connector since it started: 15 s, 30 s, then 60 s,
// for at most 15 minutes; 0 = use the normal heartbeat interval.
func (r *NetworkReporter) SettleWait(now float64) float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch r.State {
	case "connector_started", "connector_ready", "connector_restarted":
		r.settled = true
	}
	if r.settled || r.State == "" || r.State == "not_reported" {
		return 0
	}
	if r.settleStart == 0 {
		r.settleStart = now
	}
	if now-r.settleStart > 900 {
		return 0
	}
	r.settleTries++
	switch r.settleTries {
	case 1:
		return 15
	case 2:
		return 30
	}
	return 60
}
