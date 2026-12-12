package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"openwises/platform/internal/modproxy"
)

// Node 1.0.40: the in-flight count is served on a 0600 unix socket only.
func TestAdminSocketActive(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "mp.sock")
	if err := os.WriteFile(sock, []byte("stale"), 0o600); err != nil { // a leftover file is replaced
		t.Fatal(err)
	}
	s, err := serveAdmin(sock, &modproxy.Proxy{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	st, err := os.Stat(sock)
	if err != nil || st.Mode().Perm() != 0o600 || st.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket mode %v %v", st.Mode(), err)
	}
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	resp, err := c.Get("http://admin/active")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != `{"active":0}` {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	resp, err = c.Post("http://admin/active", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /active: %d", resp.StatusCode)
	}
}
