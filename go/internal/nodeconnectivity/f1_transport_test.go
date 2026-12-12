package connectivity

// #26 F1 S1: TokenPath must never be re-POSTed by Request once the
// request bytes may have reached the center (contract R1.2 rule 5,
// fact A3). Dial-class failures before any write may still retry.
// Other POST paths keep the 4ac retry (separate scope, R1.2 rule 5).

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"openwises/platform/internal/nodelicensing"
)

type eofBody struct{}

func (eofBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (eofBody) Close() error             { return nil }

func eofResp() *http.Response {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	return &http.Response{StatusCode: 200, Header: h, Body: eofBody{}}
}

func TestF1TokenPathNoRetryAfterWrite(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		fail func() (*http.Response, error)
	}{
		{"body_unexpected_eof_after_commit", func() (*http.Response, error) { return eofResp(), nil }},
		{"reset_on_read_after_write", func() (*http.Response, error) {
			return nil, &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
		}},
		{"unexpected_eof_from_roundtrip", func() (*http.Response, error) { return nil, io.ErrUnexpectedEOF }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			creds := newTestCreds(t)
			setReadyExpiring(t, creds)
			tokenPosts := 0
			tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != licensing.TokenPath {
					t.Errorf("unexpected path %s", r.URL.Path)
					return jsonResp(500, `{}`), nil
				}
				tokenPosts++
				if tokenPosts == 1 {
					return tc.fail()
				}
				return jsonResp(200, validTokensJSON()), nil
			}))
			headers, payload := heartbeatPayload(t, creds, tr)
			if _, err := tr.Send(ctx, payload, headers); err == nil {
				t.Fatal("expected an ambiguous rotation error")
			}
			if tokenPosts != 1 {
				t.Fatalf("TokenPath POSTs = %d, want exactly 1 (no in-Request replay)", tokenPosts)
			}
			if got := readPhase(t, creds); got != "rotating" {
				t.Fatalf("phase = %s, want rotating", got)
			}
		})
	}
}

func TestF1TokenPathDialFailureStillRetries(t *testing.T) {
	ctx := context.Background()
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	tokenPosts, heartbeats := 0, 0
	tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case licensing.TokenPath:
			tokenPosts++
			if tokenPosts == 1 {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
			}
			return jsonResp(200, validTokensJSON()), nil
		case licensing.HeartbeatPath:
			heartbeats++
			return jsonResp(200, `{"schema_version":1,"receipt":"receipt-x"}`), nil
		}
		t.Errorf("unexpected path %s", r.URL.Path)
		return jsonResp(500, `{}`), nil
	}))
	headers, payload := heartbeatPayload(t, creds, tr)
	receipt, err := tr.Send(ctx, payload, headers)
	if err != nil || receipt != "receipt-x" || tokenPosts != 2 || heartbeats != 1 {
		t.Fatalf("dial retry = %q, %v, token %d, heartbeat %d", receipt, err, tokenPosts, heartbeats)
	}
	if got := readPhase(t, creds); got != "ready" {
		t.Fatalf("phase = %s", got)
	}
}

func TestF1NonTokenPathRetryUnchanged(t *testing.T) {
	ctx := context.Background()
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	posts := 0
	tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		posts++
		if posts == 1 {
			return eofResp(), nil
		}
		return jsonResp(200, `{"schema_version":1,"receipt":"receipt-x"}`), nil
	}))
	var out any
	err := creds.Locked(func() error {
		rec, err := creds.Read()
		if err != nil {
			return err
		}
		access, _ := rec.Str("access")
		out, err = tr.Request(ctx, rec, licensing.HeartbeatPath, map[string]any{"x": 1}, &access)
		return err
	})
	if err != nil || out == nil || posts != 2 {
		t.Fatalf("non-TokenPath retry = %v, %v, posts %d (want 4ac behaviour: 2)", out, err, posts)
	}
}

// Real net/http transport: the server reads the whole TokenPath request
// (the center "committed") and then drops the connection without a
// response. The trace-based write detection must classify it ambiguous.
func TestF1TokenPathRealTransportDropAfterRead(t *testing.T) {
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		posts.Add(1)
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("hijack unsupported")
			return
		}
		conn, _, err := hj.Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer srv.Close()
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	tr, err := NewAgentTransport(creds, TransportConfig{Enabled: true, RoundTripper: &http.Transport{}})
	if err != nil {
		t.Fatal(err)
	}
	tr.Origin = srv.URL
	var reqErr error
	_ = creds.Locked(func() error {
		rec, err := creds.Read()
		if err != nil {
			return err
		}
		_, reqErr = tr.Request(context.Background(), rec, licensing.TokenPath,
			map[string]any{"grant_type": "refresh_token"}, nil)
		return nil
	})
	var amb *AmbiguousError
	if !errors.As(reqErr, &amb) || IsConnClass(reqErr) {
		t.Fatalf("error = %v, want AmbiguousError (not ConnClass)", reqErr)
	}
	if n := posts.Load(); n != 1 {
		t.Fatalf("server saw %d TokenPath POSTs, want 1", n)
	}
}
