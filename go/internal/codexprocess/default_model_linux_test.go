//go:build linux

package codexprocess

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openwises/platform/internal/codexmodels"
)

// The seat's list as modproxy serves it on a ChatGPT-login node (Hanoi 12-11):
// refused models removed and named, accepted ones marked.
const chatgptList = `{"object":"list","data":[{"id":"claude/claude-opus-5-5"},{"id":"codex/gpt-6-luna","openwises_verified":true},` +
	`{"id":"codex/gpt-5.6-terra","openwises_verified":true}],"openwises_refused":["gpt-6.2-sol","gpt-6.1-sol"]}`

const apiKeyList = `{"object":"list","data":[{"id":"openai/gpt-6.1-sol"},{"id":"deepseek/deepseek-v4"}]}`

func listServer(t *testing.T, body string, status int) privateProvider {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer seat-key" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return privateProvider{key: "seat-key", base: srv.URL + "/v1"}
}

// A public https base is never asked (no TLS in the launcher): configured model kept.
func TestSeatModelListInMachineOnly(t *testing.T) {
	if _, ok := seatModelList(context.Background(), privateProvider{key: "k", base: "https://gw.example.invalid/v1"}); ok {
		t.Fatal("https base asked")
	}
}

func TestDefaultModelArgumentsPerAccountType(t *testing.T) {
	cases := []struct {
		name, list, configured string
		status                 int
		args                   []string
		want                   string // joined arguments, "" = keep the launch unchanged
	}{
		{"chatgpt refused default, TUI", chatgptList, "gpt-6.1-sol", 200, nil,
			"-c model_providers.openwises.request_max_retries=0 -c model_providers.openwises.stream_max_retries=0 --no-daemon --model gpt-6-luna"},
		{"chatgpt refused default, one prompt", chatgptList, "gpt-6.1-sol", 200, []string{"say ok"},
			"-c model_providers.openwises.request_max_retries=0 -c model_providers.openwises.stream_max_retries=0 --no-daemon --model gpt-6-luna say ok"},
		{"chatgpt refused default, resume", chatgptList, "gpt-6.1-sol", 200, []string{"resume", "--last"},
			"-c model_providers.openwises.request_max_retries=0 -c model_providers.openwises.stream_max_retries=0 resume --no-daemon --model gpt-6-luna --last"},
		{"chatgpt accepted default kept", chatgptList, "gpt-5.6-terra", 200, nil, ""},
		{"explicit model kept", chatgptList, "gpt-6.1-sol", 200, []string{"--model", "gpt-6.2-sol"}, ""},
		{"api key kept", apiKeyList, "gpt-6.1-sol", 200, nil, ""},
		{"list unavailable keeps configured", chatgptList, "gpt-6.1-sol", 503, nil, ""},
		{"not a list keeps configured", `<html>`, "gpt-6.1-sol", 200, nil, ""},
	}
	for _, c := range cases {
		p := listServer(t, c.list, c.status)
		out, _, ok := defaultModelArguments(c.args, c.configured, p)
		got := ""
		if ok {
			got = strings.Join(out, " ")
		}
		if got != c.want {
			t.Errorf("%s:\n got  %q\n want %q", c.name, got, c.want)
		}
	}
}

func TestSeatModelListUsesSeatKeyOnly(t *testing.T) {
	p := listServer(t, chatgptList, 200)
	if _, ok := seatModelList(context.Background(), privateProvider{key: "other", base: p.base}); ok {
		t.Fatal("list read with a foreign key")
	}
	l, ok := seatModelList(context.Background(), p)
	if !ok || len(l.Data) != 3 || strings.Join(l.Refused, ",") != "gpt-6.2-sol,gpt-6.1-sol" {
		t.Fatalf("list %+v %v", l, ok)
	}
	if m, r := codexmodels.DefaultModel("gpt-6.1-sol", l); !r || m != "gpt-6-luna" {
		t.Fatalf("default %q %v", m, r)
	}
}
