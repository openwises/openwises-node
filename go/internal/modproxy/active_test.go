package modproxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// Node 1.0.40: a request in flight (a stream) counts in Active until its
// last byte, so a node update waits for it before restarting the proxy.
func TestActiveCountsStreamsUntilTheyEnd(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		close(started)
		<-release
		_, _ = io.WriteString(w, "data: two\n\n")
	}))
	defer up.Close()
	env := map[string]string{"MODPROXY_UPSTREAM": up.URL, "MODPROXY_PLATFORM_URL": up.URL}
	cfg, err := ConfigFromEnv(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, filepath.Join(t.TempDir(), "none"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := OpenPlatformDB(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cipher, err := NewAESGCM(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	p := New(cfg, db, cipher, Options{})
	p.Startup(context.Background())
	srv := httptest.NewServer(p)
	defer srv.Close()

	if p.Active() != 0 {
		t.Fatalf("idle active = %d", p.Active())
	}
	done := make(chan string, 1)
	go func() {
		resp, err := http.Get(srv.URL + "/stream")
		if err != nil {
			done <- "error: " + err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		done <- string(b)
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("stream did not start")
	}
	if p.Active() != 1 {
		t.Fatalf("active during stream = %d", p.Active())
	}
	// the health route is not counted
	if resp, err := http.Get(srv.URL + "/__modproxy/health"); err == nil {
		resp.Body.Close()
	}
	if p.Active() != 1 {
		t.Fatalf("active with a health call = %d", p.Active())
	}
	close(release)
	if got := <-done; got != "data: one\n\ndata: two\n\n" {
		t.Fatalf("stream body %q", got)
	}
	deadline := time.Now().Add(5 * time.Second)
	for p.Active() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if p.Active() != 0 {
		t.Fatalf("active after stream = %d", p.Active())
	}
}
