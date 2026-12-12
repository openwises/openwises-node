package connectivity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
)

type rotationTransport struct {
	zone                         string
	reports, fetches, generation int
	reportFailure, failNextFetch bool
	bundle                       *ConnectorBundle
}

func (x *rotationTransport) Zone() string { return x.zone }
func (x *rotationTransport) ReportNetwork(context.Context, []string) (string, error) {
	x.reports++
	if x.reportFailure {
		return "", ConnectionError{}
	}
	return "reported", nil
}
func (x *rotationTransport) FetchConnector(context.Context) (*ConnectorBundle, error) {
	x.fetches++
	if x.failNextFetch {
		x.failNextFetch = false
		return nil, ConnectionError{}
	}
	if x.bundle != nil {
		return x.bundle, nil
	}
	return &ConnectorBundle{InstanceID: strconv.Itoa(x.generation)}, nil
}

type rotationTraceConnector struct {
	ready   bool
	applied []int
}

func (x *rotationTraceConnector) LocalReady() bool { return x.ready }
func (x *rotationTraceConnector) Apply(b *ConnectorBundle) (string, error) {
	n, e := strconv.Atoi(b.InstanceID)
	if e != nil {
		return "", e
	}
	x.applied = append(x.applied, n)
	return "running", nil
}

type rotationStep struct {
	State   string  `json:"state"`
	Error   *string `json:"error"`
	Reports int     `json:"reports"`
	Fetches int     `json:"fetches"`
	Applied []int   `json:"applied_revisions"`
}
type rotationCase struct {
	ID       string         `json:"id"`
	Source   []rotationStep `json:"source"`
	Expected []rotationStep `json:"new_reliability_expected"`
	Delta    bool           `json:"intentional_policy_delta"`
}

func TestNetworkRotationDeclaredPolicyPacket(t *testing.T) {
	raw, e := legacybrand.ReadFixture("../../fixtures/golden/network-reporter-rotation/source.json")
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(raw)
	if hex.EncodeToString(h[:]) != "f910ccc28368b9a57b1a3b4b04259f5a5e296741f543e43900c0d6f5c8f6e5ff" {
		t.Fatal("original observation bytes changed")
	}
	var packet struct {
		Cases  []rotationCase    `json:"cases"`
		Hashes map[string]string `json:"source_hashes"`
	}
	if e = json.Unmarshal(raw, &packet); e != nil {
		t.Fatal(e)
	}
	if len(packet.Cases) != 9 {
		t.Fatal("missing source cases")
	}
	old, e := legacybrand.ReadFixture("../../fixtures/connectivity/reporter.json")
	if e != nil {
		t.Fatal(e)
	}
	oldHash := sha256.Sum256(old)
	if hex.EncodeToString(oldHash[:]) != packet.Hashes["go/fixtures/connectivity/reporter.json"] {
		t.Fatal("original A1 golden changed")
	}
	for _, c := range packet.Cases {
		t.Run(c.ID, func(t *testing.T) {
			now := 1000.0
			tr := &rotationTransport{zone: "nodes.example.invalid", generation: 1}
			conn := &rotationTraceConnector{ready: true}
			var connector ReporterConnector = conn
			verified := true
			switch c.ID {
			case "no_zone":
				tr.zone = ""
			case "missing_connector":
				connector = nil
			case "report_failure":
				tr.reportFailure = true
			case "fetch_failure_retry_while_ready":
				tr.failNextFetch = true
			case "unverified_lease":
				verified = false
			case "legacy_connector":
				// The Go ReporterConnector interface requires LocalReady. Its existing
				// false representation exercises Python's absent-checker fetch path.
				conn.ready = false
			}
			rep := NewNetworkReporter(tr, func() ([]string, error) { return nil, nil }, connector, func() float64 { return now }, ConnectorRefreshSeconds, nil)
			for i, want := range c.Expected {
				if c.ID == "remote_rotation_locally_ready" && i == 1 {
					tr.generation = 2
				}
				if c.ID == "six_hour_source" && i == 2 {
					now = 22601
				} else {
					now = 1000 + float64(i)
				}
				err := rep.Report(context.Background(), verified)
				category := ""
				if err != nil {
					if _, ok := err.(ConnectionError); ok {
						category = "ConnectionError"
					} else if !verified {
						category = "ValueError"
					} else {
						category = fmt.Sprintf("%T", err)
					}
				}
				errorWant := ""
				if want.Error != nil {
					errorWant = *want.Error
				}
				if rep.State != want.State || category != errorWant || tr.reports != want.Reports || tr.fetches != want.Fetches || !reflect.DeepEqual(append([]int{}, conn.applied...), want.Applied) {
					t.Errorf("step%d delta=%v got state=%s category=%s reports=%d fetches=%d applied=%v; want state=%s category=%s reports=%d fetches=%d applied=%v", i, c.Delta, rep.State, category, tr.reports, tr.fetches, conn.applied, want.State, errorWant, want.Reports, want.Fetches, want.Applied)
				}
			}
		})
	}
}

func rotationToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		t.Fatal(e)
	}
	return base64.RawStdEncoding.EncodeToString(b)
}
func rotationOwned(t *testing.T) (*NetworkReporter, *rotationTransport, *ConnectorDelivery, *fakeRunner, *ConnectorBundle, string) {
	t.Helper()
	_, unitDir, binary, runner, creds := connectorTestSetup(t)
	raw, e := os.ReadFile(binary)
	if e != nil {
		t.Fatal(e)
	}
	svc := NewConnectorService(unitDir, "2026.1.1", runner, true)
	delivery := &ConnectorDelivery{Credentials: creds, Manager: svc, Binary: binary, SHA256: sha256HexStr(string(raw)), Enabled: true}
	bundle := connectorBundle(t, creds, "nxx"+strings.Repeat("a", 32)+".example.invalid")
	bundle.Token = rotationToken(t)
	if _, e = delivery.Apply(bundle); e != nil {
		t.Fatal("owned fixture setup", e)
	}
	if !delivery.LocalReady() {
		t.Fatal("fixture not locally running")
	}
	tr := &rotationTransport{zone: "example.invalid", generation: 1, bundle: bundle}
	rep := NewNetworkReporter(tr, func() ([]string, error) { return nil, nil }, delivery, func() float64 { return 1000 }, ConnectorRefreshSeconds, nil)
	return rep, tr, delivery, runner, bundle, filepath.Clean(creds.Path + ".connector-token")
}
func TestNetworkRotationOwnedService(t *testing.T) {
	t.Run("stable_bundle_no_rewrite_or_restart", func(t *testing.T) {
		rep, tr, _, runner, _, path := rotationOwned(t)
		before, e := os.Stat(path)
		if e != nil {
			t.Fatal(e)
		}
		if e = rep.Report(context.Background(), true); e != nil {
			t.Fatal(e)
		}
		if e = rep.Report(context.Background(), true); e != nil {
			t.Fatal(e)
		}
		if tr.fetches != 2 {
			t.Error("locally running connector hid authoritative reads")
		}
		after, e := os.Stat(path)
		if e != nil {
			t.Fatal(e)
		}
		if !os.SameFile(before, after) || before.ModTime() != after.ModTime() {
			t.Error("stable bundle rewrote private file")
		}
		if runner.restartCount() != 1 {
			t.Error("stable bundle caused another restart")
		}
		runner.checkTimeouts(t)
	})
	t.Run("changed_remote_bundle_reconciles_once", func(t *testing.T) {
		rep, tr, _, runner, bundle, path := rotationOwned(t)
		before, e := os.Stat(path)
		if e != nil {
			t.Fatal(e)
		}
		changed := *bundle
		changed.Token = rotationToken(t)
		tr.bundle = &changed
		if e = rep.Report(context.Background(), true); e != nil {
			t.Fatal(e)
		}
		if tr.fetches != 1 || runner.restartCount() != 2 {
			t.Error("new remote bundle was not reconciled exactly once")
		}
		after, e := os.Stat(path)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := legacybrand.ReadFixture(path)
		if e != nil {
			t.Fatal(e)
		}
		if os.SameFile(before, after) || string(raw) != changed.Token {
			t.Error("changed authoritative bundle not installed")
		}
		if e = rep.Report(context.Background(), true); e != nil {
			t.Fatal(e)
		}
		if tr.fetches != 2 || runner.restartCount() != 2 {
			t.Error("repeat fresh bundle restarted service")
		}
	})
	t.Run("failed_fetch_retries_next_cycle", func(t *testing.T) {
		rep, tr, _, runner, bundle, path := rotationOwned(t)
		changed := *bundle
		changed.Token = rotationToken(t)
		tr.bundle = &changed
		tr.failNextFetch = true
		if e := rep.Report(context.Background(), true); e == nil || rep.State != "pending" {
			t.Error("failed authoritative fetch hidden as local readiness")
		}
		if tr.fetches != 1 || runner.restartCount() != 1 {
			t.Error("failed fetch wrote or was skipped")
		}
		raw, e := legacybrand.ReadFixture(path)
		if e != nil {
			t.Fatal(e)
		}
		if string(raw) != bundle.Token {
			t.Error("failed fetch changed owned file")
		}
		if e = rep.Report(context.Background(), true); e != nil {
			t.Fatal(e)
		}
		if tr.fetches != 2 || runner.restartCount() != 2 || rep.State != "connector_started" {
			t.Error("failed fetch imposed stale refresh window")
		}
	})
	t.Run("current_device_mismatch_never_applies", func(t *testing.T) {
		rep, tr, _, runner, bundle, path := rotationOwned(t)
		bad := *bundle
		bad.DPoPJKT = "not-current-device"
		bad.Token = rotationToken(t)
		tr.bundle = &bad
		if e := rep.Report(context.Background(), true); e == nil || rep.State != "pending" {
			t.Error("invalid fresh bundle not rejected")
		}
		raw, e := legacybrand.ReadFixture(path)
		if e != nil {
			t.Fatal(e)
		}
		if tr.fetches != 1 || runner.restartCount() != 1 || string(raw) != bundle.Token {
			t.Error("invalid fresh binding changed service/file")
		}
	})
}
