package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

func TestNodeProofHandlerRoutes(t *testing.T) {
	binding := &licensing.Binding{OwnerID: "0123456789abcdef0123456789abcdef", OrderID: "pilot_x", LicenseID: "7713a529-0000-4000-8000-000000000001", InstanceID: "00000000-0000-4000-8000-0000000000aa"}
	creds, err := connectivity.NewAgentCredentials(filepath.Join(t.TempDir(), "credentials.json"), "https://openwises.com", "00000000-0000-4000-8000-0000000000bb", binding, nil)
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })
	h := newNodeProofHandler(next, creds)
	for _, c := range []struct {
		method, target string
		want           int
	}{
		{"GET", "/portal", 299},
		{"GET", "/.well-known/other", 299},
		// No enrolled credentials / bad query: the protocol's JSON 404, never the app.
		{"GET", connectivity.InstanceProofPath + "?challenge=abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123456&generation=1", 404},
		{"POST", connectivity.InstanceProofPath, 404},
		{"GET", connectivity.VisitorHealthPath, 404},
		{"GET", connectivity.VisitorHealthPath + "?x=1", 404},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.target, nil))
		if rec.Code != c.want {
			t.Fatalf("%s %s = %d, want %d", c.method, c.target, rec.Code, c.want)
		}
		if c.want == 404 && rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%s %s content type %q", c.method, c.target, rec.Header().Get("Content-Type"))
		}
	}
}

// Owner rebind (node 1.0.20): the agent rewrites config.json; the next
// proof request rebuilds the cores on the new binding without a restart.
func TestNodeProofHandlerReloadsAfterRebind(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(owner string) {
		cfg := `{"origin":"https://openwises.com","site_id":"00000000-0000-4000-8000-0000000000bb","binding":{"owner_id":"` + owner +
			`","order_id":"pilot_x","license_id":"7713a529-0000-4000-8000-000000000001","instance_id":"00000000-0000-4000-8000-0000000000aa"},"receipt_keys":{}}`
		if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("0123456789abcdef0123456789abcdef")
	creds, err := loadNodeProofCredentials(dir)
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })
	h := newNodeProofHandler(next, creds).watchAgentDir(dir)
	probe := func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", connectivity.InstanceProofPath+"?challenge=abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123456&generation=1", nil))
	}
	probe()
	if got := h.proof.Credentials.Binding.OwnerID; got != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("owner %s", got)
	}
	time.Sleep(10 * time.Millisecond)
	write("b56330e6a769a56efeffa5931be7b4ca")
	probe()
	if got := h.proof.Credentials.Binding.OwnerID; got != "b56330e6a769a56efeffa5931be7b4ca" {
		t.Fatalf("proof not rebuilt after the rebind: owner %s", got)
	}
	if h.health.Credentials.Binding.OwnerID != "b56330e6a769a56efeffa5931be7b4ca" {
		t.Fatal("visitor health not rebuilt")
	}
}
