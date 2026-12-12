package modproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Regression for the Python shared-cookie-jar finding (fixed in Python as
// pilot node package 4): a Set-Cookie from the upstream must never be replayed on
// any later request. Only the Cookie header a client sends may reach upstream.
func TestUpstreamSetCookieIsNeverReplayedAcrossRequests(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, strings.Join(r.Header.Values("Cookie"), "; "))
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "victim-" + r.URL.Path[1:], Path: "/"})
		w.Header().Add("Set-Cookie", "b=2; Path=/; HttpOnly")
		w.WriteHeader(200)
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
	p := New(cfg, db, cipher, Options{}) // default upstream client, as in production
	p.Startup(context.Background())
	srv := httptest.NewServer(p)
	defer srv.Close()
	client := &http.Client{} // no jar on the visitor side either
	send := func(path, cookie string) *http.Response {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	first := send("/alice", "")
	if len(first.Header.Values("Set-Cookie")) == 0 {
		t.Fatal("upstream Set-Cookie was not relayed to its own client")
	}
	send("/anonymous", "")
	send("/bob", "own=1")
	send("/anonymous2", "")
	mu.Lock()
	defer mu.Unlock()
	want := []string{"", "", "own=1", ""}
	if len(seen) != len(want) {
		t.Fatalf("upstream saw %d requests: %q", len(seen), seen)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("request %d reached upstream with Cookie %q, want %q (all: %q)", i, seen[i], want[i], seen)
		}
	}
	if NewUpstreamClient().Jar != nil {
		t.Fatal("upstream client must not keep a cookie jar")
	}
}
