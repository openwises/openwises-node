//go:build linux

package codexprocess

// Seat Codex default model (node 1.0.39, Kris 12-11). With no model chosen
// ("Node default" in Desktop, plain `codex` in a terminal) Codex used the
// profile's model, the node owner's choice, even after the upstream had
// stopped accepting it: every Codex user of a ChatGPT-login node failed on
// the first prompt ("The 'gpt-6.1-sol' model is not supported when using
// Codex with a ChatGPT account."). The launcher now asks the seat's own
// gateway (modproxy, the provider base in provider.json, the seat's own key)
// for its model list, where modproxy has removed the models the upstream
// refuses, and lets codexmodels.DefaultModel decide: API-key upstreams keep
// the configured model; ChatGPT-login upstreams get the first accepted model
// in the gateway's catalogue order. Any failure keeps the configured model
// (the behaviour before), never blocks the launch, and nothing is written
// to the seat's files.

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"openwises/platform/internal/codexmodels"
	"openwises/platform/internal/codexnative"
	"openwises/platform/internal/gatewaybaseurl"
)

// defaultModelTimeout bounds the model-list call; the TUI must start fast.
const defaultModelTimeout = 4 * time.Second

// snapshotModel is the model of the seat's effective Codex profile.
func snapshotModel(snapshot codexnative.Snapshot) string {
	raw, err := snapshot.UserConfigJSON()
	if err != nil {
		return ""
	}
	var user struct {
		Model string `json:"model"`
	}
	if json.Unmarshal(raw, &user) != nil {
		return ""
	}
	return user.Model
}

// explicitModel: the invocation already names a model (Desktop's picker).
func explicitModel(args []string) bool {
	for _, a := range args {
		if a == "--model" || a == "-m" {
			return true
		}
	}
	return false
}

// seatModelList fetches the seat's model list as modproxy serves it. Only the
// in-machine gateway (plain http on loopback/private, as provider.json holds
// it for node seats) is asked, over a minimal HTTP/1.0 exchange: net/http and
// TLS would push the launcher past MaxLauncherBytes. Other bases keep the
// configured model.
var seatModelList = func(ctx context.Context, provider privateProvider) (codexmodels.List, bool) {
	u, err := url.Parse(provider.base)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return codexmodels.List{}, false
	}
	if w, we := gatewaybaseurl.NormalizeWorkspace(provider.base); we != nil || w != provider.base {
		return codexmodels.List{}, false
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "80")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", host)
	if err != nil {
		return codexmodels.List{}, false
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	path := strings.TrimRight(u.EscapedPath(), "/") + "/models"
	req := "GET " + path + " HTTP/1.0\r\nHost: " + u.Host + "\r\nAuthorization: Bearer " + provider.key +
		"\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
	if _, err = io.WriteString(conn, req); err != nil {
		return codexmodels.List{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(conn, 2<<20))
	if err != nil {
		return codexmodels.List{}, false
	}
	head, body, found := strings.Cut(string(raw), "\r\n\r\n")
	status, _, _ := strings.Cut(head, "\r\n")
	parts := strings.Fields(status)
	if !found || len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") || parts[1] != "200" {
		return codexmodels.List{}, false
	}
	for _, line := range strings.Split(head, "\r\n")[1:] {
		k, v, _ := strings.Cut(line, ":")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v))
		if (k == "transfer-encoding" && v != "identity") || (k == "content-encoding" && v != "" && v != "identity") {
			return codexmodels.List{}, false
		}
	}
	return codexmodels.ParseList([]byte(body))
}

// defaultModelArguments returns the scoped arguments with the derived
// default model when the configured one must be replaced (ok false: keep).
func defaultModelArguments(args []string, configured string, provider privateProvider) ([]string, string, bool) {
	if explicitModel(args) {
		return nil, "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultModelTimeout)
	defer cancel()
	list, ok := seatModelList(ctx, provider)
	if !ok {
		return nil, "", false
	}
	model, replace := codexmodels.DefaultModel(configured, list)
	if !replace || !codexModel(model) {
		return nil, "", false
	}
	out, err := scopedArguments(append([]string{"--model", model}, args...), provider)
	if err != nil {
		return nil, "", false
	}
	return out, model, true
}
