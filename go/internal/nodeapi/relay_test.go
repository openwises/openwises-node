package nodeapi

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseUpstream(t *testing.T) {
	ok := map[string]string{
		"http://127.0.0.1:3427":  "http://127.0.0.1:3427",
		"http://127.0.0.1:3427/": "http://127.0.0.1:3427",
		"http://172.17.0.1:3426": "http://172.17.0.1:3426",
		"http://[::1]:3427":      "http://[::1]:3427",
	}
	for in, want := range ok {
		u, err := ParseUpstream(in)
		if err != nil || u.String() != want {
			t.Errorf("ParseUpstream(%q) = %v, %v; want %s", in, u, err, want)
		}
	}
	for _, bad := range []string{"", "https://127.0.0.1:3427", "http://localhost:3427", "http://127.0.0.1",
		"http://8.8.8.8:3427", "http://gw.example.com:443", "http://u:p@127.0.0.1:3427", "http://127.0.0.1:3427/v1",
		"http://127.0.0.1:3427?x=1", "http://127.0.0.1:3427#f", "http://127.0.0.1:0", "ftp://127.0.0.1:21"} {
		if _, err := ParseUpstream(bad); err == nil {
			t.Errorf("ParseUpstream(%q) accepted", bad)
		}
	}
}

func TestCleanPath(t *testing.T) {
	for _, p := range []string{"/v1/models", "/v1/chat/completions", "/v1/models/", "/v1beta/models/gemini-2.0:generateContent",
		"/v1/models/claude-sonnet-4.5", "/%761/models"} {
		if !CleanPath(p) {
			t.Errorf("CleanPath(%q) = false", p)
		}
	}
	for _, p := range []string{"/v1/../admin", "/v1/./models", "/v1//models", "/v1/%2e%2e/admin", "/v1/%2E%2E/admin",
		"/v1/models%2f..%2fadmin", "/v1/models%2F", "/v1/a%5cb", "/v1/a\\b", "/v1/%00", "/v1/%2500", "/v1/models/..",
		"/v1/%0a", "v1/models", "/v1/%zz", "/v1/models//"} {
		if CleanPath(p) {
			t.Errorf("CleanPath(%q) = true", p)
		}
	}
}

// upstreamRecorder is a fake moderation proxy.
type seen struct {
	path, rawQuery, host, auth string
	hdr                        http.Header
	body                       string
}

func newRelay(t *testing.T, h http.HandlerFunc) (*Relay, *httptest.Server, *atomic.Value, *atomic.Int32) {
	t.Helper()
	var last atomic.Value
	var nextHits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		last.Store(seen{path: r.URL.EscapedPath(), rawQuery: r.URL.RawQuery, host: r.Host,
			auth: r.Header.Get("Authorization"), hdr: r.Header.Clone(), body: string(b)})
		h(w, r)
	}))
	t.Cleanup(up.Close)
	u, err := ParseUpstream(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextHits.Add(1)
		w.WriteHeader(299)
	})
	return New(u, next, nil, t.Logf), up, &last, &nextHits
}

func serve(rl http.Handler, r *http.Request) *httptest.ResponseRecorder {
	if r.RemoteAddr == "" || r.RemoteAddr == "192.0.2.1:1234" {
		r.RemoteAddr = "127.0.0.1:50000"
	}
	rec := httptest.NewRecorder()
	rl.ServeHTTP(rec, r)
	return rec
}

func TestNonAPIGoesToInstanceWeb(t *testing.T) {
	rl, _, last, next := newRelay(t, func(w http.ResponseWriter, r *http.Request) {})
	for _, p := range []string{"/", "/portal", "/v1x", "/desktop/v1/models", "/x/../v1/models", "/static/v1/a.css"} {
		rec := serve(rl, httptest.NewRequest("GET", p, nil))
		if rec.Code != 299 {
			t.Errorf("%s -> %d, want instance web", p, rec.Code)
		}
	}
	if last.Load() != nil || next.Load() != 6 {
		t.Fatalf("upstream hit %v, next %d", last.Load(), next.Load())
	}
}

func TestAuthErrorsPassThrough(t *testing.T) {
	rl, _, last, _ := newRelay(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer good" {
			w.WriteHeader(401)
			io.WriteString(w, `{"error":{"message":"Invalid API key.","type":"authentication_error"}}`)
			return
		}
		w.WriteHeader(403)
		io.WriteString(w, `{"error":{"message":"The requested model is not available for this account.","type":"permission_error"}}`)
	})
	req := httptest.NewRequest("GET", "/v1/models?x=1", nil)
	req.Host = "node.example.invalid"
	rec := serve(rl, req)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "authentication_error") ||
		rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	s := last.Load().(seen)
	if s.path != "/v1/models" || s.rawQuery != "x=1" || s.host != "node.example.invalid" {
		t.Fatalf("upstream saw %+v", s)
	}
	req = httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
	req.Header.Set("Authorization", "Bearer good")
	rec = serve(rl, req)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "permission_error") {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	if s := last.Load().(seen); s.auth != "Bearer good" || s.body != `{"model":"m"}` {
		t.Fatalf("upstream saw %+v", s)
	}
}

func TestPathsRefusedBeforeUpstream(t *testing.T) {
	rl, _, last, next := newRelay(t, func(w http.ResponseWriter, r *http.Request) {})
	cases := map[string]int{
		"/v1/%2e%2e/admin":       400,
		"/v1/models/..%2fadmin":  400,
		"/v1/./models":           400,
		"/v1//chat/completions":  400,
		"/v1/a%5c..%5cadmin":     400,
		"/v1/models%2500":        400,
		"/v1/users":              404, // not a public API prefix of the moderation proxy
		"/v1":                    404,
		"/v1beta":                404,
		"/v1/admin/gateway/keys": 404,
	}
	for p, want := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		req.RequestURI = p
		u, err := url.ParseRequestURI(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		req.URL = u
		rec := serve(rl, req)
		if rec.Code != want || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Errorf("%s -> %d %q, want %d", p, rec.Code, rec.Body.String(), want)
		}
	}
	if last.Load() != nil || next.Load() != 0 {
		t.Fatal("a refused path reached the upstream or the instance web")
	}
}

func TestOversizedBody(t *testing.T) {
	rl, _, last, _ := newRelay(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	rl.Limit = 16
	// declared length over the cap: refused without contacting the proxy
	rec := serve(rl, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(strings.Repeat("a", 17))))
	if rec.Code != 413 || last.Load() != nil {
		t.Fatalf("declared: %d %q", rec.Code, rec.Body.String())
	}
	// at the cap: forwarded
	rec = serve(rl, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(strings.Repeat("c", 16))))
	if rec.Code != 200 || last.Load().(seen).body != strings.Repeat("c", 16) {
		t.Fatalf("at cap: %d", rec.Code)
	}
	// chunked (unknown length) over the cap: cut off while streaming
	req := httptest.NewRequest("POST", "/v1/chat/completions", io.MultiReader(strings.NewReader(strings.Repeat("b", 40))))
	req.ContentLength = -1
	rec = serve(rl, req)
	if rec.Code != 413 {
		t.Fatalf("chunked: %d %q", rec.Code, rec.Body.String())
	}
	if MaxBody != 64<<20 {
		t.Fatalf("MaxBody = %d", MaxBody)
	}
}

func TestClientIdentityHeaders(t *testing.T) {
	rl, _, last, _ := newRelay(t, func(w http.ResponseWriter, r *http.Request) {})
	mk := func(peer string) seen {
		req := httptest.NewRequest("GET", "/v1/models", nil)
		req.RemoteAddr = peer
		for k, v := range map[string]string{"Cf-Connecting-Ip": "203.0.113.9", "Cf-Ipcountry": "VN",
			"X-Platform-Client-Ip": "198.51.100.1", "X-OpenWises-Client-Ip": "198.51.100.2",
			"X-Legacy-Client-Ip": "198.51.100.3", "X-Forwarded-For": "198.51.100.4", "Forwarded": "for=198.51.100.5"} {
			req.Header.Set(k, v)
		}
		serve(rl, req)
		return last.Load().(seen)
	}
	s := mk("127.0.0.1:41000")
	if s.hdr.Get("Cf-Connecting-Ip") != "203.0.113.9" || s.hdr.Get("Cf-Ipcountry") != "VN" {
		t.Fatalf("tunnel headers from the loopback connector dropped: %v", s.hdr)
	}
	for _, h := range []string{"X-Platform-Client-Ip", "X-Openwises-Client-Ip", "X-Legacy-Client-Ip", "Forwarded"} {
		if s.hdr.Get(h) != "" {
			t.Errorf("%s forwarded: %q", h, s.hdr.Get(h))
		}
	}
	if xff := s.hdr.Get("X-Forwarded-For"); strings.Contains(xff, "198.51.100.4") {
		t.Errorf("client X-Forwarded-For forwarded: %q", xff)
	}
	s = mk("10.0.0.5:41000")
	if s.hdr.Get("Cf-Connecting-Ip") != "" || s.hdr.Get("Cf-Ipcountry") != "" {
		t.Fatalf("tunnel headers trusted from a non-loopback peer: %v", s.hdr)
	}
}

func TestUpstreamDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	u, _ := ParseUpstream("http://" + addr)
	rl := New(u, http.NotFoundHandler(), nil, t.Logf)
	rec := serve(rl, httptest.NewRequest("GET", "/v1/models", nil))
	if rec.Code != 503 || !strings.Contains(rec.Body.String(), "service_unavailable") {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
}

// TestStreamingThroughRelay runs a real listener chain (client -> relay ->
// fake proxy) and checks each SSE event reaches the client while the
// upstream is still producing, and that a client hang-up cancels upstream.
func TestStreamingThroughRelay(t *testing.T) {
	release := make(chan struct{})
	upDone := make(chan error, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		fl := w.(http.Flusher)
		io.WriteString(w, "data: {\"n\":1}\n\n")
		fl.Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			upDone <- r.Context().Err()
			return
		}
		io.WriteString(w, "data: {\"n\":2}\n\ndata: [DONE]\n\n")
		fl.Flush()
		upDone <- nil
	}))
	defer up.Close()
	u, _ := ParseUpstream(up.URL)
	front := httptest.NewServer(New(u, http.NotFoundHandler(), nil, t.Logf))
	defer front.Close()

	resp, err := http.Post(front.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("status %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	br := bufio.NewReader(resp.Body)
	got := make(chan string, 1)
	go func() { l, _ := br.ReadString('\n'); got <- l }()
	select {
	case l := <-got:
		if l != "data: {\"n\":1}\n" {
			t.Fatalf("first line %q", l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first SSE event was buffered by the relay")
	}
	close(release)
	rest, _ := io.ReadAll(br)
	resp.Body.Close()
	if !strings.HasSuffix(string(rest), "data: [DONE]\n\n") {
		t.Fatalf("rest %q", rest)
	}
	if err := <-upDone; err != nil {
		t.Fatal(err)
	}

	// client hang-up mid-stream cancels the upstream request
	release = make(chan struct{})
	resp, err = http.Post(front.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	bufio.NewReader(resp.Body).ReadString('\n')
	resp.Body.Close()
	select {
	case err := <-upDone:
		if err == nil {
			t.Fatal("upstream finished instead of being cancelled")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream not cancelled after the client went away")
	}
}
