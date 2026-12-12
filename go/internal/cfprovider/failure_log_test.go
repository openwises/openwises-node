package cfprovider

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPathClassHidesIDs(t *testing.T) {
	got := PathClass("/accounts/2e488c7ca3bca27aad9cb88987be769e/cfd_tunnel/a2728712-577a-424d-9259-6bb1aefcd2ac/connections")
	if got != "/accounts/:id/cfd_tunnel/:id/connections" {
		t.Fatalf("got %q", got)
	}
}

func TestFailureLogStatusAndCodesNoSecrets(t *testing.T) {
	var lines []string
	old := FailureLog
	FailureLog = func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	defer func() { FailureLog = old }()
	cred := "credential-value-0001-abcdefgh"
	api := NewAPI(cred, rtFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 400, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(`{"success":false,"errors":[{"code":1003,"message":"Invalid tunnel secret <x>"}],"messages":[],"result":null}`))}, nil
	}), true)
	_, err := api.Request("PATCH", "/accounts/2e488c7ca3bca27aad9cb88987be769e/cfd_tunnel/a2728712-577a-424d-9259-6bb1aefcd2ac", map[string]any{"tunnel_secret": "s3cr3t-value"}, nil, time.Now().Add(time.Second))
	if CodeOf(err) != "provider_unavailable" {
		t.Fatalf("code %v", err)
	}
	if len(lines) != 1 || lines[0] != "cloudflare: PATCH /accounts/:id/cfd_tunnel/:id failed: http 400 1003:Invalid tunnel secret x" {
		t.Fatalf("lines %q", lines)
	}
	for _, bad := range []string{cred, "s3cr3t", "2e488c7c", "a2728712"} {
		if strings.Contains(lines[0], bad) {
			t.Fatalf("log leaks %q", bad)
		}
	}
}
