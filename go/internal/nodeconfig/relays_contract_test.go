package nodeconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openwises/platform/internal/relay"
)

// realRelay serves the real ow-relay handler (relay.New) over TLS and
// returns a client that dials it for any relay host.
func realRelay(t *testing.T, pub ed25519.PublicKey) *http.Client {
	t.Helper()
	rs := relay.New(relay.Config{RelayID: "r-de-1", Verifier: relay.Ed25519Verifier{Pub: pub}, Version: "0.3.0-test"})
	srv := httptest.NewTLSServer(rs.Handler())
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, addr)
		}}}
}

// TestRelayPollAgainstRealRelay: the centre's signer, poller and drain call
// match the relay's /admin/stats and /admin/drain exactly; a relay that
// trusts another key refuses the centre.
func TestRelayPollAgainstRealRelay(t *testing.T) {
	w, _ := fleetWorld(t)
	pubB64, err := w.s.RelayPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(pubB64)
	w.s.RelayHTTP = realRelay(t, pub)
	if n, err := w.s.RelayPollPass(context.Background()); err != nil || n != 1 {
		t.Fatalf("poll %d %v", n, err)
	}
	r := w.op("relays.detail", map[string]any{"id": "r-de-1"})["relay"].(map[string]any)
	st := r["stats"].(map[string]any)
	if st["version"] != "0.3.0-test" || st["draining"] != false || st["idle_legs"] != int64(0) {
		t.Fatalf("stats %v", st)
	}
	for _, k := range []string{"sessions", "bytes", "proc", "tls"} {
		if _, ok := st[k]; !ok {
			t.Fatalf("stats missing %s: %v", k, st)
		}
	}
	if sess, _ := st["sessions"].(map[string]any); sess == nil || sess["active"] == nil || sess["today"] == nil {
		t.Fatalf("sessions %v", st["sessions"])
	}
	if proc, _ := st["proc"].(map[string]any); proc == nil || proc["rss_bytes"] == nil || proc["cpu_seconds"] == nil {
		t.Fatalf("proc %v", st["proc"])
	}
	if got := w.op("relays.drain", map[string]any{"id": "r-de-1", "on": true}); got["draining"] != true {
		t.Fatalf("drain %v", got)
	}
	st = w.op("relays.detail", map[string]any{"id": "r-de-1"})["relay"].(map[string]any)["stats"].(map[string]any)
	if st["draining"] != true {
		t.Fatalf("draining not reported %v", st)
	}

	other, _, _ := ed25519.GenerateKey(rand.Reader)
	w.s.RelayHTTP = realRelay(t, other)
	if _, err := w.s.relayCall(context.Background(), RelayInfo{ID: "r-de-1", URL: "wss://relay-de.openwises.test:8443"}, http.MethodGet, "/admin/stats", "stats", nil); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("foreign key accepted: %v", err)
	}
}
