package modproxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/user"
	"strings"
	"testing"
	"time"
)

func originRows(t *testing.T, r *rig) []OriginRow {
	t.Helper()
	if err := r.p.FlushOrigins(context.Background()); err != nil {
		t.Fatal(err)
	}
	rows, err := ExternalCallers(context.Background(), r.db, r.clock.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func setWorkspaceOnly(t *testing.T, r *rig, v string) {
	t.Helper()
	if err := (KV{DB: r.db, Cipher: r.c}).Set(context.Background(), WorkspaceOnlyKey, v, 0); err != nil {
		t.Fatal(err)
	}
	r.p.ResetWorkspaceOnlyCache()
}

func sendFrom(r *rig, remote string, hdrs map[string]string) *httptest.ResponseRecorder {
	q := httptest.NewRequest("POST", "/v1/responses", strings.NewReader(postBody))
	q.RemoteAddr = remote
	q.Header.Set("Authorization", "Bearer "+testKey)
	q.Header.Set("Content-Type", "application/json")
	for k, v := range hdrs {
		q.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.p.ServeHTTP(w, q)
	return w
}

// Default (setting never saved) is report-only: outside callers pass and
// are counted per key, with their country.
func TestWorkspaceOnlyDefaultReportsOnly(t *testing.T) {
	r := newRig(t, nil)
	for i := 0; i < 3; i++ {
		if w := sendFrom(r, "198.51.100.7:5000", map[string]string{"Cf-Ipcountry": "cn"}); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	rows := originRows(t, r)
	if len(rows) != 1 || rows[0].UserID != 1 || rows[0].Username != "synthetic-user-1" || rows[0].Origin != OriginExternal ||
		rows[0].Requests != 3 || rows[0].Refused != 0 || rows[0].LastCountry != "CN" {
		t.Fatalf("%+v", rows)
	}
	if r.hits.Load() != 3 {
		t.Fatal(r.hits.Load())
	}
}

func TestWorkspaceOnlyEnforceRefusesOutsideCallers(t *testing.T) {
	r := newRig(t, func(c *Config) { c.ServerPublicIPs = []netip.Addr{netip.MustParseAddr("203.0.113.9")} })
	setWorkspaceOnly(t, r, WorkspaceOnlyEnforce)
	w := sendFrom(r, "198.51.100.7:5000", nil)
	if w.Code != 403 || r.hits.Load() != 0 || !strings.Contains(w.Body.String(), "请在你的云端工作区内调用 API") ||
		!strings.Contains(w.Body.String(), "Please call the API from inside your cloud workspace") {
		t.Fatal(w.Code, w.Body)
	}
	// through the public entry from this server's own address: still not
	// tied to the key's own workspace, so refused, and counted apart
	w = sendFrom(r, "172.18.0.5:5000", map[string]string{"Cf-Connecting-Ip": "203.0.113.9"})
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	rows := originRows(t, r)
	got := map[string]OriginRow{}
	for _, o := range rows {
		got[o.Origin] = o
	}
	if got[OriginExternal].Refused != 1 || got[OriginServerPublic].Refused != 1 || len(rows) != 2 {
		t.Fatalf("%+v", rows)
	}
}

func TestWorkspaceOnlyOffCountsNothing(t *testing.T) {
	r := newRig(t, nil)
	setWorkspaceOnly(t, r, WorkspaceOnlyOff)
	if w := sendFrom(r, "198.51.100.7:5000", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if rows := originRows(t, r); len(rows) != 0 {
		t.Fatalf("%+v", rows)
	}
}

// Over a real local connection the connecting socket's account decides:
// the key owner's workspace account passes in enforce mode, any other
// account is refused.
func TestWorkspaceOnlyLocalAccountBinding(t *testing.T) {
	r := newRig(t, nil)
	setWorkspaceOnly(t, r, WorkspaceOnlyEnforce)
	account := "u_synthetic-user-1"
	r.p.PeerAccount = func(remote, local netip.AddrPort) (string, bool) {
		if !remote.Addr().IsLoopback() || !local.IsValid() {
			t.Errorf("peer %v local %v", remote, local)
		}
		return account, true
	}
	srv := httptest.NewServer(r.p)
	defer srv.Close()
	post := func() int {
		q, _ := http.NewRequest("POST", srv.URL+"/v1/responses", strings.NewReader(postBody))
		q.Header.Set("Authorization", "Bearer "+testKey)
		resp, err := http.DefaultClient.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := post(); c != 200 {
		t.Fatalf("own workspace refused: %d", c)
	}
	account = "u_synthetic-user-2" // another user's workspace with this key
	if c := post(); c != 403 {
		t.Fatalf("other account accepted: %d", c)
	}
	rows := originRows(t, r)
	if len(rows) != 1 || rows[0].Origin != OriginOtherAccount || rows[0].Refused != 1 {
		t.Fatalf("%+v", rows)
	}
}

// A workspace calling the local endpoint by address is served even though
// the proxy only answers its public host name otherwise.
func TestLocalEndpointByAddressAccepted(t *testing.T) {
	r := newRig(t, func(c *Config) { c.MainHost = "api.example.invalid" })
	r.p.PeerAccount = func(netip.AddrPort, netip.AddrPort) (string, bool) { return "u_synthetic-user-1", true }
	setWorkspaceOnly(t, r, WorkspaceOnlyEnforce)
	srv := httptest.NewServer(r.p)
	defer srv.Close()
	q, _ := http.NewRequest("POST", srv.URL+"/v1/responses", strings.NewReader(postBody))
	q.Header.Set("Authorization", "Bearer "+testKey)
	resp, err := http.DefaultClient.Do(q)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
}

func TestProcHex(t *testing.T) {
	ap := netip.MustParseAddrPort("127.0.0.1:3426")
	if g := procHex(ap, false); g != "0100007F:0D62" {
		t.Fatal(g)
	}
	if g := procHex(ap, true); g != "0000000000000000FFFF00000100007F:0D62" {
		t.Fatal(g)
	}
}

// ProcPeerAccount finds the owner of a real local connection (this test's
// own account).
func TestProcPeerAccountRealSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); accepted <- c }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sc := <-accepted
	defer sc.Close()
	remote, _ := addrPort(sc.RemoteAddr().String())
	local, _ := addrPort(sc.LocalAddr().String())
	got, ok := ProcPeerAccount(remote, local)
	me, _ := user.Current()
	if !ok || got != me.Username {
		t.Fatalf("got %q %v want %q", got, ok, me.Username)
	}
}

// 1.0.43 seat network namespaces: a request from a seat's pool address at a
// loopback address is local, and the guard's peers file names its account;
// an address outside the pool, or not at loopback, is not.
func TestSeatNetnsPeer(t *testing.T) {
	me, err := user.LookupId("65534") // any non-root account (nobody)
	if err != nil {
		t.Skip("no account 65534")
	}
	f := t.TempDir() + "/netns-peers"
	if err := os.WriteFile(f, []byte("10.254.0.2 "+me.Uid+"\n10.254.0.6 notanumber\n10.254.0.10 0\nbad line here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := SeatNetnsPeersFile
	SeatNetnsPeersFile = f
	defer func() { SeatNetnsPeersFile = old }()
	lo := netip.MustParseAddrPort("127.0.0.1:3427")
	seat := netip.MustParseAddrPort("10.254.0.2:40000")
	if !seatNetnsPeer(seat, lo) {
		t.Fatal("seat address not local")
	}
	if seatNetnsPeer(netip.MustParseAddrPort("10.253.0.2:40000"), lo) || seatNetnsPeer(seat, netip.MustParseAddrPort("192.0.2.1:3427")) || seatNetnsPeer(seat, netip.AddrPort{}) {
		t.Fatal("outside the pool or not at loopback taken as a seat")
	}
	if got, ok := ProcPeerAccount(seat, lo); !ok || got != me.Username {
		t.Fatalf("got %q %v want %q", got, ok, me.Username)
	}
	for _, a := range []string{"10.254.0.6:1", "10.254.0.10:1"} {
		if got, ok := ProcPeerAccount(netip.MustParseAddrPort(a), lo); ok {
			t.Fatalf("%s: %q", a, got)
		}
	}
	q := httptest.NewRequest("POST", "/v1/messages", nil)
	q.RemoteAddr = seat.String()
	q = q.WithContext(context.WithValue(q.Context(), http.LocalAddrContextKey, net.Addr(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3427})))
	if _, _, ok := localPeer(q); !ok {
		t.Fatal("seat request not local")
	}
	q.RemoteAddr = "10.253.0.2:40000"
	if _, _, ok := localPeer(q); ok {
		t.Fatal("outside the pool taken as local")
	}
}
