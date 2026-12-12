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

	State string
	// connectorSyncedAt retains the last successful reconciliation timestamp;
	// it does not establish remote credential freshness or gate future reads.
	connectorSyncedAt *float64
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
				connStart := r.clock()
				bundle, err := r.Transport.FetchConnector(ctx)
				if err != nil {
					return err
				}
				if _, err := r.Connector.Apply(bundle); err != nil {
					return err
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
		r.recordReporter("pending", errorCategoryName(err))
		return err
	}
	r.recordReporter(r.State, "")
	return nil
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
