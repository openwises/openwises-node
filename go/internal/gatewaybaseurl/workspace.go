package gatewaybaseurl

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

// ErrWorkspaceURL is an unusable workspace gateway address.
var ErrWorkspaceURL = errors.New("workspace gateway must be http://<loopback or private IP>:<port>")

// NormalizeWorkspace is the base URL the cloud workspaces on this server use
// to reach the server's own moderation proxy without leaving the machine
// (so the proxy can tie each request to the workspace account that made
// it). It is server-owned deployment data, never user or admin input: plain
// http to a loopback or private IP literal with an explicit port, optional
// path "/" or "/v1". The result is "http://<ip>:<port>/v1".
func NormalizeWorkspace(raw string) (string, error) {
	r, err := WorkspaceRoot(raw)
	if err != nil {
		return "", err
	}
	return r + "/v1", nil
}

// WorkspaceRoot is NormalizeWorkspace without the /v1 suffix (the base a
// Claude profile takes).
func WorkspaceRoot(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "http" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || !(u.Path == "" || u.Path == "/" || u.Path == "/v1" || u.Path == "/v1/") {
		return "", ErrWorkspaceURL
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || addr.Zone() != "" {
		return "", ErrWorkspaceURL
	}
	addr = addr.Unmap()
	if !(addr.IsLoopback() || addr.IsPrivate()) {
		return "", ErrWorkspaceURL
	}
	port := u.Port()
	if port == "" || port == "0" || len(port) > 5 || strings.Trim(port, "0123456789") != "" || port[0] == '0' {
		return "", ErrWorkspaceURL
	}
	if n := atoi(port); n < 1 || n > 65535 {
		return "", ErrWorkspaceURL
	}
	return "http://" + netip.AddrPortFrom(addr, uint16(atoi(port))).String(), nil
}

func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// SeatBase is the ONE gateway address a seat on this node is given, for
// every file the node writes into the seat home (~/.profile managed block
// and ~/.claude/settings.json): the in-machine workspace gateway when the
// node has one, else the node gateway URL. Node 1.0.41 (P0 2026-12-11): the
// two files used different sources, so seats made on 1.0.35-1.0.40 got the
// public node URL in ~/.profile.
func SeatBase(workspaceGatewayURL, gatewayPublicURL string) (string, error) {
	if strings.TrimSpace(workspaceGatewayURL) != "" {
		return WorkspaceRoot(workspaceGatewayURL)
	}
	return strings.TrimRight(gatewayPublicURL, "/"), nil
}
