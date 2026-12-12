//go:build linux

package ops

import (
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"strconv"
	"sync"
	"testing"

	"openwises/platform/internal/modproxy"
)

// Node 1.0.41: the /v1/models probe must reach the moderation proxy from the
// seat account (the proxy reads the uid of the connecting socket and, with
// workspace-only enforced, refuses a seat key coming from any other account,
// root included). Needs root to take another account's fsuid.
func TestGatewayModelsProbeComesFromTheSeatAccount(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var account, key, path string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote, _ := netip.ParseAddrPort(r.RemoteAddr)
		la, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		local, _ := netip.ParseAddrPort(la.String())
		a, _ := modproxy.ProcPeerAccount(remote, local)
		mu.Lock()
		account, key, path = a, r.Header.Get("x-api-key"), r.URL.Path
		mu.Unlock()
		if r.Header.Get("x-api-key") != "sk-seat-synthetic-1" {
			w.WriteHeader(403)
			return
		}
		w.Write([]byte(`{"data":[]}`))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	base := "http://" + ln.Addr().String()

	// never a public or https base, whatever the account
	for _, bad := range []string{"https://gw.node.example", "https://" + ln.Addr().String(), "http://gw.node.example:3427"} {
		if st := gatewayModelsProbe(os.Getuid())(bad, "sk-seat-synthetic-1"); st != 0 {
			t.Fatalf("%s asked: %d", bad, st)
		}
	}
	uid := os.Getuid()
	want, _ := user.LookupId(strconv.Itoa(uid))
	if uid == 0 {
		nobody, err := user.Lookup("nobody")
		if err != nil {
			t.Skip("no nobody account")
		}
		uid, _ = strconv.Atoi(nobody.Uid)
		want = nobody
	}
	if st := gatewayModelsProbe(uid)(base, "sk-seat-synthetic-1"); st != 200 {
		t.Fatalf("status %d", st)
	}
	mu.Lock()
	gotAccount, gotKey, gotPath := account, key, path
	mu.Unlock()
	if gotPath != "/v1/models" || gotKey != "sk-seat-synthetic-1" {
		t.Fatalf("request %s", gotPath)
	}
	if gotAccount != want.Username {
		t.Fatalf("socket owned by %q, want %q", gotAccount, want.Username)
	}
	if os.Getuid() != 0 {
		t.Log("not root: the fsuid switch itself is covered only by the root run (xt gates, KVM vm-seatgw141.sh)")
	}
	if st := gatewayModelsProbe(uid)(base, "sk-other"); st != 403 {
		t.Fatalf("wrong key status %d", st)
	}
}
