package liveentry

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/portal"
)

// TestBuildCustomerAssemblyHub exercises the round-3 hub composition:
// every component is built and initialized, while the scheduler and
// the tunnel broker stay disabled (cfprovider pending) and the
// worker-facing Assembly.Scheduler remains nil.
func TestBuildCustomerAssemblyHub(t *testing.T) {
	stateRoot := filepath.Join(t.TempDir(), "portal")
	if err := os.MkdirAll(stateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	accounts, err := portal.Open(stateRoot, portal.PlaneCustomer, portal.CustomerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	runtimeRoot := writeRuntime(t, nil)

	plain, err := BuildCustomerAssembly(accounts, runtimeRoot, true, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Hub != nil {
		t.Fatal("hub assembled without HubEnabled")
	}

	asm, err := BuildCustomerAssembly(accounts, runtimeRoot, true, Options{HubEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	h := asm.Hub
	if h == nil {
		t.Fatal("hub missing")
	}
	if h.Accounts == nil || h.Authority == nil || h.Store == nil || h.Service == nil ||
		h.Reports == nil || h.Registry == nil || h.RegisteredAuthority == nil ||
		h.Directory == nil || h.Orders == nil || h.Renewals == nil || h.Recovery == nil ||
		h.Verifier == nil || h.Broker == nil || h.Scheduler == nil {
		t.Fatalf("hub component missing: %+v", h)
	}
	if !h.Service.Enabled || !h.Reports.Enabled || !h.Renewals.Enabled {
		t.Error("core hub components should be enabled")
	}
	if h.Broker.Enabled {
		t.Error("tunnel broker must stay disabled until cfprovider lands")
	}
	if h.Scheduler.Enabled {
		t.Error("scheduler must stay disabled until cfprovider lands")
	}
	if asm.Scheduler != nil {
		t.Error("worker scheduler must stay nil while the hub scheduler is disabled")
	}
	// A disabled scheduler tick is a no-op, not an error.
	res, err := h.Scheduler.Tick(5)
	if err != nil || res.Processed != 0 || res.Published != 0 {
		t.Errorf("disabled tick = %+v, %v", res, err)
	}
	// The directory half of the hub is live: a deployed node with no
	// seat total renders without any seat wording (pilots' posture).
	if err := h.Directory.Deployed("site-hub", "owner-x", "hub.example.com", "VN"); err == nil {
		t.Error("deploy with unknown owner accepted")
	}
}

// ---- Round 7: cfprovider hub wiring ----

type scopeTransport struct{ fail bool }

func (s scopeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	status := 200
	body := `{"success":true,"errors":[],"result":[]}`
	if s.fail {
		status = 403
		body = `{"success":false,"errors":[{"code":9109}],"result":null}`
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func writeCFRuntime(t *testing.T) string {
	t.Helper()
	root := writeRuntime(t, func(doc map[string]any) {
		doc["account_id"] = strings.Repeat("a", 32)
		doc["zone_id"] = strings.Repeat("b", 32)
	})
	cred := filepath.Join(root, "cloudflare-token")
	if err := os.WriteFile(cred, []byte(strings.Repeat("T", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

// With a runtime credential file and a passing scope check, the
// broker and scheduler come up enabled and the worker scheduler is
// assigned (round 7 wiring; the transport is a fake, no real
// Cloudflare call happens).
func TestBuildCustomerAssemblyHubCFProvider(t *testing.T) {
	stateRoot := filepath.Join(t.TempDir(), "portal")
	if err := os.MkdirAll(stateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	accounts, err := portal.Open(stateRoot, portal.PlaneCustomer, portal.CustomerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	runtimeRoot := writeCFRuntime(t)

	asm, err := BuildCustomerAssembly(accounts, runtimeRoot, true, Options{
		HubEnabled: true, VerifyTokenScope: true, CFTransport: scopeTransport{},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := asm.Hub
	if h.Provider == nil {
		t.Fatal("cfprovider not constructed from the runtime credential file")
	}
	if !h.ScopeOK {
		t.Error("scope check should pass against the fake transport")
	}
	if !h.Broker.Enabled {
		t.Error("tunnel broker must be enabled with a provider")
	}
	if !h.Scheduler.Enabled {
		t.Error("scheduler must be enabled after a passing scope check")
	}
	if asm.Scheduler == nil {
		t.Error("worker scheduler must be assigned with a provider")
	}
}

// A failing scope check mirrors Python: the broker stays enabled,
// the scheduler is disabled (its tick is a no-op), and the
// cloudflare_scope alert is persisted for the admin plane.
func TestBuildCustomerAssemblyHubCFScopeFailure(t *testing.T) {
	stateRoot := filepath.Join(t.TempDir(), "portal")
	if err := os.MkdirAll(stateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	accounts, err := portal.Open(stateRoot, portal.PlaneCustomer, portal.CustomerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	runtimeRoot := writeCFRuntime(t)

	asm, err := BuildCustomerAssembly(accounts, runtimeRoot, true, Options{
		HubEnabled: true, VerifyTokenScope: true, CFTransport: scopeTransport{fail: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := asm.Hub
	if h.Provider == nil || h.ScopeOK {
		t.Fatalf("provider=%v scopeOK=%v, want provider with failed scope", h.Provider != nil, h.ScopeOK)
	}
	if !h.Broker.Enabled {
		t.Error("broker stays enabled on scope failure")
	}
	if h.Scheduler.Enabled {
		t.Error("scheduler must be disabled on scope failure")
	}
	if asm.Scheduler == nil {
		t.Error("worker scheduler stays assigned; its tick must no-op")
	}
	if err := asm.Scheduler.Tick(1); err != nil {
		t.Errorf("disabled scheduler tick: %v", err)
	}
	var detail string
	err = accounts.DB().QueryRow(`SELECT detail FROM runtime_alerts WHERE key='cloudflare_scope'`).Scan(&detail)
	if err != nil || detail != "token_scope_mismatch" {
		t.Errorf("alert detail = %q, %v; want token_scope_mismatch", detail, err)
	}
}
