// connectivity2_test.go: golden replays for addressing/hostname and the
// reporter sequences. Connector/proof/health/registry translations live
// in connectivity3_test.go.
package connectivity

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// --- addressing golden replay (all 76 probes + 6 assess cases) ---

type addrFixture struct {
	Classify []struct {
		Input           any      `json:"input"`
		Canonical       *string  `json:"canonical"`
		Family          *int     `json:"family"`
		Kind            string   `json:"kind"`
		GlobalCandidate bool     `json:"global_candidate"`
		Reasons         []string `json:"reasons"`
	} `json:"classify"`
	Assess []struct {
		Case struct {
			Locals []string `json:"locals"`
			Egress *string  `json:"egress"`
			WAN    *string  `json:"wan"`
		} `json:"case"`
		CGNAT            bool     `json:"cgnat_evidence"`
		PublicCandidates []string `json:"public_candidates"`
		Reasons          []string `json:"reasons"`
		Report           struct {
			CandidateFamilies []int    `json:"candidate_families"`
			Reasons           []string `json:"reasons"`
			Requires          bool     `json:"requires_external_validation"`
		} `json:"report"`
		WANKind string `json:"wan_kind"`
	} `json:"assess"`
}

func loadAddrFixture(t *testing.T) addrFixture {
	t.Helper()
	raw, err := legacybrand.ReadFixture("../../fixtures/connectivity/addressing.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx addrFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	return fx
}

func TestAddressingGolden(t *testing.T) {
	fx := loadAddrFixture(t)
	for i, c := range fx.Classify {
		got := ClassifyAddress(c.Input)
		if got.Kind != c.Kind || got.GlobalCandidate != c.GlobalCandidate {
			t.Fatalf("classify[%d] %v = kind %s global %v, want %s %v",
				i, c.Input, got.Kind, got.GlobalCandidate, c.Kind, c.GlobalCandidate)
		}
		if c.Kind == "invalid" {
			if got.Family != 0 || got.Canonical != "" {
				t.Fatalf("classify[%d] invalid = family %d canonical %q",
					i, got.Family, got.Canonical)
			}
		} else {
			if c.Family == nil || got.Family != *c.Family || got.Canonical != *c.Canonical {
				t.Fatalf("classify[%d] %v = family %d canonical %q, want family %d canonical %q",
					i, c.Input, got.Family, got.Canonical, *c.Family, *c.Canonical)
			}
		}
		if strings.Join(got.Reasons, ",") != strings.Join(c.Reasons, ",") {
			t.Fatalf("classify[%d] %v reasons = %v, want %v",
				i, c.Input, got.Reasons, c.Reasons)
		}
	}
	for i, a := range fx.Assess {
		got, err := AssessNetwork(a.Case.Locals, a.Case.Egress, a.Case.WAN)
		if err != nil {
			t.Fatalf("assess[%d]: %v", i, err)
		}
		if got.CGNATEvidence != a.CGNAT || got.WANKind != a.WANKind {
			t.Fatalf("assess[%d] cgnat %v wan %s, want %v %s",
				i, got.CGNATEvidence, got.WANKind, a.CGNAT, a.WANKind)
		}
		var cans []string
		for _, c := range got.PublicCandidates {
			cans = append(cans, c.Canonical)
		}
		if strings.Join(cans, ",") != strings.Join(a.PublicCandidates, ",") {
			t.Fatalf("assess[%d] candidates = %v, want %v", i, cans, a.PublicCandidates)
		}
		if strings.Join(got.Reasons, ",") != strings.Join(a.Reasons, ",") {
			t.Fatalf("assess[%d] reasons = %v, want %v", i, got.Reasons, a.Reasons)
		}
		rep := got.PublicReport()
		fams, _ := rep["candidate_families"].([]int)
		var famStr []string
		for _, f := range fams {
			famStr = append(famStr, string(rune('0'+f)))
		}
		var wantFam []string
		for _, f := range a.Report.CandidateFamilies {
			wantFam = append(wantFam, string(rune('0'+f)))
		}
		if strings.Join(famStr, ",") != strings.Join(wantFam, ",") {
			t.Fatalf("assess[%d] families = %v, want %v", i, fams, a.Report.CandidateFamilies)
		}
		if rep["requires_external_validation"] != true {
			t.Fatalf("assess[%d] requires_external_validation = %v", i, rep["requires_external_validation"])
		}
	}
	// A bare string is a TypeError in Python; Go's type system rejects
	// it at compile time, so the runtime analog is the any-typed error.
	if _, err := AssessNetwork("8.8.8.8", nil, nil); err == nil {
		t.Fatal("string local addresses accepted")
	}
}

// --- hostname golden replay ---

type hostFixture struct {
	NewCountry []struct {
		Case    string `json:"case"`
		Country string `json:"country"`
	} `json:"new_country"`
	ValidHostname []struct {
		Case     string `json:"case"`
		Hostname string `json:"hostname"`
		Valid    bool   `json:"valid"`
	} `json:"valid_hostname"`
}

func TestHostnameGolden(t *testing.T) {
	raw, err := legacybrand.ReadFixture("../../fixtures/connectivity/hostname.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx hostFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	now := int64(2000000000)
	obs := func(country, address, instance string, at int64) *OriginCountryObservation {
		return &OriginCountryObservation{InstanceID: instance, Address: address,
			Country: country, ObservedAt: at}
	}
	for _, c := range fx.NewCountry {
		var lookup CountryLookup
		switch c.Case {
		case "trusted":
			lookup = func(string) (*OriginCountryObservation, error) {
				return obs("vn", "8.8.8.8", "instance-A", now), nil
			}
		case "lowercase_country":
			lookup = func(string) (*OriginCountryObservation, error) {
				return obs("VN", "8.8.8.8", "instance-A", now), nil
			}
		case "gb":
			lookup = func(string) (*OriginCountryObservation, error) {
				return obs("gb", "8.8.8.8", "instance-A", now), nil
			}
		case "none_lookup_result":
			lookup = func(string) (*OriginCountryObservation, error) { return nil, nil }
		case "dict_lookup_result":
			// Python's lookup returning a dict (not an observation)
			// is a type error Go cannot express; the nearest
			// equivalent is a mismatched observation, also 'xx'.
			lookup = func(string) (*OriginCountryObservation, error) {
				return obs("vn", "8.8.8.8", "", now), nil
			}
		case "wrong_instance":
			lookup = func(string) (*OriginCountryObservation, error) {
				return obs("vn", "8.8.8.8", "instance-B", now), nil
			}
		case "private_address":
			lookup = func(string) (*OriginCountryObservation, error) {
				return obs("vn", "127.0.0.1", "instance-A", now), nil
			}
		case "zz_country":
			lookup = func(string) (*OriginCountryObservation, error) {
				return obs("ZZ", "8.8.8.8", "instance-A", now), nil
			}
		case "uk_not_in_list":
			lookup = func(string) (*OriginCountryObservation, error) {
				return obs("UK", "8.8.8.8", "instance-A", now), nil
			}
		case "stale":
			lookup = func(string) (*OriginCountryObservation, error) {
				return obs("vn", "8.8.8.8", "instance-A", now-301), nil
			}
		case "future":
			lookup = func(string) (*OriginCountryObservation, error) {
				return obs("vn", "8.8.8.8", "instance-A", now+1), nil
			}
		case "no_lookup":
			lookup = nil
		case "lookup_raises":
			lookup = func(string) (*OriginCountryObservation, error) {
				return nil, errTest
			}
		default:
			t.Fatalf("unknown case %s", c.Case)
		}
		if got := NewCountry("instance-A", lookup, now); got != c.Country {
			t.Fatalf("new_country %s = %s, want %s", c.Case, got, c.Country)
		}
	}
	for _, c := range fx.ValidHostname {
		if got := ValidHostname(c.Hostname, "example.invalid"); got != c.Valid {
			t.Fatalf("valid_hostname %s = %v, want %v", c.Case, got, c.Valid)
		}
	}
}

var errTest = &testError{"test error"}

type testError struct{ s string }

func (e *testError) Error() string { return e.s }

// --- reporter ---

type fakeReporterTransport struct {
	zone        string
	reportCalls [][]string
	fetches     int
	reportErr   error
	bundle      *ConnectorBundle
}

func (f *fakeReporterTransport) ReportNetwork(ctx context.Context, addrs []string) (string, error) {
	f.reportCalls = append(f.reportCalls, addrs)
	if f.reportErr != nil {
		return "", f.reportErr
	}
	return "reported", nil
}

func (f *fakeReporterTransport) FetchConnector(ctx context.Context) (*ConnectorBundle, error) {
	f.fetches++
	return f.bundle, nil
}

func (f *fakeReporterTransport) Zone() string { return f.zone }

type fakeReporterConnector struct {
	ready      bool
	applies    int
	applyErr   error
	lastBundle *ConnectorBundle
}

func (f *fakeReporterConnector) LocalReady() bool { return f.ready }

func (f *fakeReporterConnector) Apply(b *ConnectorBundle) (string, error) {
	f.applies++
	f.lastBundle = b
	if f.applyErr != nil {
		return "", f.applyErr
	}
	return "running", nil
}

type fakeReporterTelemetry struct {
	states []string
	cats   []string
	steps  map[string]float64
}

func (f *fakeReporterTelemetry) RecordReporter(state, cat string) {
	f.states = append(f.states, state)
	f.cats = append(f.cats, cat)
}

func (f *fakeReporterTelemetry) RecordStep(step string, s float64) {
	if f.steps == nil {
		f.steps = map[string]float64{}
	}
	f.steps[step] = s
}

// ConnectionError mirrors the Python A4 category: the reporter stores
// the exception type name, never its message.
type ConnectionError struct{}

func (ConnectionError) Error() string { return "connection error" }

func TestReporterSequences(t *testing.T) {
	ctx := context.Background()
	source := func() ([]string, error) { return []string{"192.168.1.2", "8.8.8.8"}, nil }
	t.Run("ready_sequence", func(t *testing.T) {
		clockVal := 1000.0
		tr := &fakeReporterTransport{zone: "example.invalid",
			bundle: &ConnectorBundle{InstanceID: "instance-A"}}
		conn := &fakeReporterConnector{ready: true}
		rep := NewNetworkReporter(tr, source, conn,
			func() float64 { return clockVal }, ConnectorRefreshSeconds, nil)
		var states []string
		for i := 0; i < 3; i++ {
			if i == 2 {
				clockVal += 21601
			}
			if err := rep.Report(ctx, true); err != nil {
				t.Fatal(err)
			}
			states = append(states, rep.State)
		}
		// Explicit reliability delta from original A1: local readiness does not
		// attest the current remote token. Original reporter.json is preserved.
		if strings.Join(states, ",") != "connector_started,connector_started,connector_started" {
			t.Fatalf("states = %v", states)
		}
		if tr.fetches != 3 || conn.applies != 3 {
			t.Fatalf("fetches %d applies %d", tr.fetches, conn.applies)
		}
		for _, call := range tr.reportCalls {
			if strings.Join(call, ",") != "8.8.8.8" {
				t.Fatalf("reported addresses = %v", call)
			}
		}
	})
	t.Run("legacy_sequence", func(t *testing.T) {
		tr := &fakeReporterTransport{zone: "example.invalid",
			bundle: &ConnectorBundle{InstanceID: "instance-A"}}
		conn := &fakeReporterConnector{ready: false}
		rep := NewNetworkReporter(tr, source, conn, nil, ConnectorRefreshSeconds, nil)
		for i := 0; i < 2; i++ {
			if err := rep.Report(ctx, true); err != nil {
				t.Fatal(err)
			}
			if rep.State != "connector_started" {
				t.Fatalf("state = %s", rep.State)
			}
		}
		if tr.fetches != 2 || conn.applies != 2 {
			t.Fatalf("fetches %d applies %d", tr.fetches, conn.applies)
		}
	})
	t.Run("no_connector", func(t *testing.T) {
		tr := &fakeReporterTransport{zone: "example.invalid"}
		rep := NewNetworkReporter(tr, source, nil, nil, ConnectorRefreshSeconds, nil)
		if err := rep.Report(ctx, true); err != nil {
			t.Fatal(err)
		}
		if rep.State != "connector_required" || tr.fetches != 0 {
			t.Fatalf("state = %s fetches %d", rep.State, tr.fetches)
		}
	})
	t.Run("unverified_lease", func(t *testing.T) {
		tr := &fakeReporterTransport{zone: "example.invalid"}
		rep := NewNetworkReporter(tr, source, nil, nil, ConnectorRefreshSeconds, nil)
		if err := rep.Report(ctx, false); err == nil {
			t.Fatal("expected verified-heartbeat error")
		}
		if len(tr.reportCalls) != 0 || rep.State != "not_reported" {
			t.Fatalf("calls %d state %s", len(tr.reportCalls), rep.State)
		}
	})
	t.Run("error_category_only", func(t *testing.T) {
		tr := &fakeReporterTransport{zone: "", reportErr: ConnectionError{}}
		tel := &fakeReporterTelemetry{}
		rep := NewNetworkReporter(tr, source, nil, nil, ConnectorRefreshSeconds, tel)
		if err := rep.Report(ctx, true); err == nil {
			t.Fatal("expected error")
		}
		if rep.State != "pending" || len(tel.cats) != 1 || tel.cats[0] != "ConnectionError" {
			t.Fatalf("state %s cats %v", rep.State, tel.cats)
		}
	})
}
