package relay

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// fakeSSHD answers with a banner and echoes what it gets.
func fakeSSHD(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = c.Write([]byte("SSH-2.0-test\r\n")); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

type fakeNode struct {
	mu     sync.Mutex
	nonces map[string]bool
	sshd   string
	opens  int
}

// open mimics the node's channelOpen: sig must be "good", nonce once.
func (n *fakeNode) open(get func(string) string) (net.Conn, int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.opens++
	if get("act") != "channel" || get("sig") != "good" {
		return nil, 403
	}
	if n.nonces[get("n")] {
		return nil, 403
	}
	n.nonces[get("n")] = true
	c, err := net.Dial("tcp", n.sshd)
	if err != nil {
		return nil, 503
	}
	return c, 0
}

type rig struct {
	srv   *Server
	hs    *httptest.Server
	priv  ed25519.PrivateKey
	node  *fakeNode
	wsURL string
}

func newRig(t *testing.T, cfg Config) *rig {
	pub, priv, _ := ed25519.GenerateKey(nil)
	cfg.RelayID = "r-test"
	cfg.Verifier = Ed25519Verifier{Pub: pub}
	if cfg.OpenWait == 0 {
		cfg.OpenWait = 300 * time.Millisecond
	}
	s := New(cfg)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	return &rig{srv: s, hs: hs, priv: priv, node: &fakeNode{nonces: map[string]bool{}, sshd: fakeSSHD(t)}, wsURL: "ws" + strings.TrimPrefix(hs.URL, "http")}
}

func (r *rig) ticket(node, relayID string, exp time.Time) string {
	return SignEd25519(r.priv, Ticket{Node: node, Relay: relayID, Exp: exp.Unix()})
}

// park starts n leg loops for node (redialling after each use, like the node).
func (r *rig) park(t *testing.T, node string, n int) {
	for i := 0; i < n; i++ {
		go func() {
			for j := 0; j < 20; j++ {
				ws, err := DialLeg(r.wsURL+"/leg", node, r.ticket(node, "r-test", time.Now().Add(time.Hour)), nil)
				if err != nil {
					time.Sleep(50 * time.Millisecond)
					continue
				}
				_ = ServeLeg(ws, r.node.open)
			}
		}()
	}
	deadline := time.Now().Add(3 * time.Second)
	for r.srv.IdleLegs(node) < n && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := r.srv.IdleLegs(node); got < n {
		t.Fatalf("legs parked: %d", got)
	}
}

func (r *rig) client(node string, q url.Values) (*websocket.Conn, error) {
	q.Set("node", node)
	cfg, _ := websocket.NewConfig(r.wsURL+"/c?"+q.Encode(), "http://localhost")
	return websocket.DialConfig(cfg)
}

func link(nonce, sig string) url.Values {
	return url.Values{"seat": {"mk_seat1"}, "act": {"channel"}, "exp": {"9999999999"}, "n": {nonce}, "sig": {sig}, "extra": {"dropped"}}
}

func TestTickets(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	v := Ed25519Verifier{Pub: pub}
	now := time.Now()
	good := SignEd25519(priv, Ticket{Node: "n1", Relay: "r1", Exp: now.Add(time.Hour).Unix()})
	if VerifyTicket(v, good, "n1", "r1", now) != nil {
		t.Fatal("good ticket refused")
	}
	for name, tok := range map[string]string{
		"expired":  SignEd25519(priv, Ticket{Node: "n1", Relay: "r1", Exp: now.Add(-time.Second).Unix()}),
		"too long": SignEd25519(priv, Ticket{Node: "n1", Relay: "r1", Exp: now.Add(3 * time.Hour).Unix()}),
		"tampered": strings.Replace(good, good[:4], "eyJu", 1) + "x",
		"garbage":  "abc",
		"other key": func() string {
			_, p2, _ := ed25519.GenerateKey(nil)
			return SignEd25519(p2, Ticket{Node: "n1", Relay: "r1", Exp: now.Add(time.Hour).Unix()})
		}(),
	} {
		if VerifyTicket(v, tok, "n1", "r1", now) == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if VerifyTicket(v, good, "n2", "r1", now) == nil || VerifyTicket(v, good, "n1", "r2", now) == nil {
		t.Fatal("ticket used for another node or relay")
	}
	key := []byte(strings.Repeat("k", 32))
	if VerifyTicket(HMACVerifier{Key: key}, SignHMAC(key, Ticket{Node: "n1", Relay: "r1", Exp: now.Add(time.Hour).Unix()}), "n1", "r1", now) != nil {
		t.Fatal("hmac test ticket refused")
	}
	if VerifyTicket(HMACVerifier{Key: []byte("short")}, SignHMAC([]byte("short"), Ticket{Node: "n1", Relay: "r1", Exp: now.Add(time.Hour).Unix()}), "n1", "r1", now) == nil {
		t.Fatal("short hmac key accepted")
	}
}

func TestLegNeedsValidTicket(t *testing.T) {
	r := newRig(t, Config{})
	for _, tok := range []string{"", r.ticket("other", "r-test", time.Now().Add(time.Hour)), r.ticket("n1", "r-other", time.Now().Add(time.Hour))} {
		if _, err := DialLeg(r.wsURL+"/leg", "n1", tok, nil); err == nil {
			t.Fatal("leg accepted without a valid ticket")
		}
	}
	if r.srv.IdleLegs("n1") != 0 {
		t.Fatal("leg parked")
	}
}

func TestSessionThroughRelay(t *testing.T) {
	r := newRig(t, Config{})
	// No node legs: refused before any upgrade.
	if _, err := r.client("n1", link("nonce1", "good")); err == nil {
		t.Fatal("session without a node")
	}
	r.park(t, "n1", 2)
	ws, err := r.client("n1", link("nonce1", "good"))
	if err != nil {
		t.Fatal(err)
	}
	ws.PayloadType = websocket.BinaryFrame
	buf := make([]byte, 64)
	_ = ws.SetDeadline(time.Now().Add(3 * time.Second))
	n, err := io.ReadAtLeast(ws, buf, 14)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "SSH-2.0-test") {
		t.Fatalf("banner: %q %v", buf[:n], err)
	}
	_, _ = ws.Write([]byte("ping-through"))
	n, err = io.ReadAtLeast(ws, buf, 12)
	if err != nil || string(buf[:n]) != "ping-through" {
		t.Fatalf("echo: %q %v", buf[:n], err)
	}
	ws.Close()
	// The same link again: the node refuses (nonce used), the client gets 403.
	before := r.node.opens
	if _, err := r.client("n1", link("nonce1", "good")); err == nil {
		t.Fatal("replayed link accepted")
	}
	if r.node.opens != before+1 {
		t.Fatal("the node did not check the replayed link")
	}
	// A wrong signature: refused by the node, never upgraded.
	if _, err := r.client("n1", link("nonce2", "bad")); err == nil {
		t.Fatal("bad signature accepted")
	}
	// Only channel links pass; nothing else reaches the node.
	q := link("nonce3", "good")
	q.Set("act", "reveal")
	if _, err := r.client("n1", q); err == nil {
		t.Fatal("non-channel link passed")
	}
}

func TestHealthAndRateLimit(t *testing.T) {
	r := newRig(t, Config{PerIPPerMinute: 5})
	get := func(path string) (int, map[string]any) {
		resp, err := http.Get(r.hs.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	if code, m := get("/healthz"); code != 200 || m["relay"] != "r-test" {
		t.Fatalf("relay health: %d %v", code, m)
	}
	if code, _ := get("/healthz?node=n1"); code != 503 {
		t.Fatalf("health without node legs: %d", code)
	}
	r.park(t, "n1", 1)
	if code, m := get("/healthz?node=n1"); code != 200 || m["ok"] != true {
		t.Fatalf("node health: %d %v", code, m)
	}
	if r.srv.IdleLegs("n1") != 1 {
		t.Fatal("health check used up the leg")
	}
	var last int
	for i := 0; i < 5; i++ {
		last, _ = get("/healthz")
	}
	if last != 429 {
		t.Fatalf("no abuse limit: %d", last)
	}
}

func TestLinkQueryKeepsOnlyLinkFields(t *testing.T) {
	q, ok := LinkQuery(link("abc", "good"))
	if !ok || strings.Contains(q, "extra") || !strings.Contains(q, "seat=mk_seat1") {
		t.Fatalf("%q %v", q, ok)
	}
	bad := link("abc", "good")
	bad.Del("sig")
	if _, ok := LinkQuery(bad); ok {
		t.Fatal("missing sig accepted")
	}
}

func TestDrainFile(t *testing.T) {
	drain := t.TempDir() + "/drain"
	r := newRig(t, Config{DrainFile: drain})
	r.park(t, "n1", 1)
	if resp, _ := http.Get(r.hs.URL + "/healthz?node=n1"); resp == nil || resp.StatusCode != 200 {
		t.Fatal("healthy before drain")
	}
	if err := os.WriteFile(drain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if resp, _ := http.Get(r.hs.URL + "/healthz?node=n1"); resp == nil || resp.StatusCode != 503 {
		t.Fatal("draining relay still reports healthy")
	}
	if _, err := r.client("n1", link("d1", "good")); err == nil {
		t.Fatal("draining relay took a session")
	}
	if r.srv.IdleLegs("n1") != 1 {
		t.Fatal("drain dropped parked legs")
	}
}

// A ticket refresh is read at the next dial, and cancelling the legs never
// cuts a session that is already running.
func TestKeepLegSurvivesCancelDuringSession(t *testing.T) {
	r := newRig(t, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	tk := func() string { return r.ticket("n1", "r-test", time.Now().Add(time.Hour)) }
	go KeepLeg(ctx, r.wsURL+"/leg", "n1", tk, r.node.open)
	deadline := time.Now().Add(3 * time.Second)
	for r.srv.IdleLegs("n1") < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	ws, err := r.client("n1", link("k1", "good"))
	if err != nil {
		t.Fatal(err)
	}
	ws.PayloadType = websocket.BinaryFrame
	buf := make([]byte, 64)
	_ = ws.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadAtLeast(ws, buf, 14); err != nil {
		t.Fatal(err)
	}
	cancel() // relay list change / shutdown of legs while the session runs
	time.Sleep(200 * time.Millisecond)
	_, _ = ws.Write([]byte("still-here"))
	n, err := io.ReadAtLeast(ws, buf, 10)
	if err != nil || string(buf[:n]) != "still-here" {
		t.Fatalf("session cut by cancel: %q %v", buf[:n], err)
	}
	ws.Close()
}

// While a session runs, the node still keeps an idle leg parked, so a second
// client gets through at once.
func TestKeepLegRefillsWhileSessionRuns(t *testing.T) {
	r := newRig(t, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tk := func() string { return r.ticket("n1", "r-test", time.Now().Add(time.Hour)) }
	go KeepLeg(ctx, r.wsURL+"/leg", "n1", tk, r.node.open)
	wait := func(n int) {
		deadline := time.Now().Add(3 * time.Second)
		for r.srv.IdleLegs("n1") < n && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
	}
	wait(1)
	a, err := r.client("n1", link("r1", "good"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	wait(1)
	if r.srv.IdleLegs("n1") < 1 {
		t.Fatal("no idle leg parked while a session runs")
	}
	b, err := r.client("n1", link("r2", "good"))
	if err != nil {
		t.Fatalf("second session refused while the first runs: %v", err)
	}
	b.Close()
}

func TestAdminStatsAndDrain(t *testing.T) {
	drain := t.TempDir() + "/drain"
	r := newRig(t, Config{DrainFile: drain, Version: "test-1"})
	sign := func(b []byte) []byte { return ed25519.Sign(r.priv, b) }
	call := func(method, path, scope, body string, exp time.Time) (int, map[string]any) {
		req, _ := http.NewRequest(method, r.hs.URL+path, strings.NewReader(body))
		if scope != "" {
			req.Header.Set("Authorization", "OW-Relay "+SignAdmin(sign, AdminTicket{Relay: "r-test", Scope: scope, Exp: exp.Unix()}))
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	soon := time.Now().Add(time.Minute)
	if c, _ := call("GET", "/admin/stats", "", "", soon); c != 403 {
		t.Fatalf("stats without ticket: %d", c)
	}
	if c, _ := call("GET", "/admin/stats", "drain", "", soon); c != 403 {
		t.Fatal("wrong scope accepted")
	}
	if c, _ := call("GET", "/admin/stats", "stats", "", time.Now().Add(10*time.Minute)); c != 403 {
		t.Fatal("over-long ticket accepted")
	}
	r.park(t, "n1", 1)
	ws, err := r.client("n1", link("s1", "good"))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	c, m := call("GET", "/admin/stats", "stats", "", soon)
	if c != 200 || m["version"] != "test-1" || m["sessions"].(map[string]any)["active"].(float64) != 1 {
		t.Fatalf("stats: %d %v", c, m)
	}
	// Drain: no new sessions, the live one goes on, then "empty" once it ends.
	if c, m := call("POST", "/admin/drain", "drain", `{"on":true}`, soon); c != 200 || m["draining"] != true {
		t.Fatalf("drain on: %d %v", c, m)
	}
	if _, err := r.client("n1", link("s2", "good")); err == nil {
		t.Fatal("new session while draining")
	}
	ws.Close()
	found := false
	for end := time.Now().Add(5 * time.Second); !found && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
		_, m = call("GET", "/admin/stats", "stats", "", soon)
		for _, e := range m["events"].([]any) {
			if e.(map[string]any)["kind"] == "drain_empty" {
				found = true
			}
		}
	}
	if !found || m["sessions"].(map[string]any)["active"].(float64) != 0 {
		t.Fatalf("no drain_empty: %v", m["events"])
	}
	if _, err := os.Stat(drain); err != nil {
		t.Fatal("drain file not written (would not survive a restart)")
	}
	if c, m := call("POST", "/admin/drain", "drain", `{"on":false}`, soon); c != 200 || m["draining"] != false {
		t.Fatalf("drain off: %d %v", c, m)
	}
}
