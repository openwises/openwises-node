// Package publicprobe measures public OpenWises targets (node site edges,
// route relay /healthz) from many networks through the public Globalping
// API (speed plan; Kris 11-22: no probes on our own boxes). Only public
// hostnames go to the service: never user data, tokens or private names.
// Results are aggregated per network group (China Telecom / Unicom / Mobile,
// Hong Kong, Singapore, Europe) before they leave this process.
package publicprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const API = "https://api.globalping.io/v1/measurements"

// Group is one vantage set: a Globalping "magic" location and how many probes.
type Group struct {
	Name  string
	Magic string
	Limit int
}

// DefaultGroups keeps each round small (free tier: about 250 tests/hour
// without an account; 4 rounds/hour x targets x 14 probes).
var DefaultGroups = []Group{
	{"cn-ct", "Chinanet", 3},
	{"cn-cu", "China Unicom", 3},
	{"cn-cm", "China Mobile", 3},
	{"hk", "Hong Kong", 1},
	{"sg", "Singapore", 1},
	{"eu", "Germany", 2},
	{"jp", "Japan", 1},
}

// Target is a public endpoint: Kind "edge" (node site) or "relay".
type Target struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	Host  string `json:"host"`
	Path  string `json:"path"`
	Query string `json:"query,omitempty"`
	// Test targets: a public IPv4 address with plain HTTP on Port; relay
	// targets (-15s): the HTTPS port (0 = 443).
	Test bool `json:"test,omitempty"`
	Port int  `json:"port,omitempty"`
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// Public: only DNS names under public suffixes we own or relays; no IPs, no
// internal names, no query strings beyond node=<id>.
func (t Target) Public() bool {
	if t.Test {
		ip := net.ParseIP(t.Host).To4()
		if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || t.Port < 1024 || t.Port > 65535 {
			return false
		}
		return t.pathQueryOK()
	}
	if !hostRe.MatchString(t.Host) || net.ParseIP(t.Host) != nil || !regexp.MustCompile(`[a-z]$`).MatchString(t.Host) || strings.HasSuffix(t.Host, ".local") || strings.HasSuffix(t.Host, ".internal") {
		return false
	}
	return t.pathQueryOK()
}

var nodeIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

func (t Target) pathQueryOK() bool {
	if t.Path != "/healthz" {
		return false
	}
	if t.Query != "" {
		q, err := url.ParseQuery(t.Query)
		if err != nil || len(q) != 1 || !nodeIDRe.MatchString(q.Get("node")) {
			return false
		}
	}
	return t.Kind == "edge" || t.Kind == "relay"
}

// Stat is one aggregate per (target, group).
type Stat struct {
	Kind    string `json:"target_kind"`
	ID      string `json:"target_id"`
	Group   string `json:"group"`
	N       int    `json:"n"`
	Fail    int    `json:"fail"`
	TCPp50  int    `json:"tcp_p50"`
	TCPp95  int    `json:"tcp_p95"`
	TLSp50  int    `json:"tls_p50"`
	TLSp95  int    `json:"tls_p95"`
	HTTPp50 int    `json:"http_p50"`
	HTTPp95 int    `json:"http_p95"`
}

type Client struct {
	HTTP  *http.Client
	Token string // optional Globalping token (higher limits); never logged
	API   string
}

type timings struct {
	Total     *int `json:"total"`
	TCP       *int `json:"tcp"`
	TLS       *int `json:"tls"`
	FirstByte *int `json:"firstByte"`
}

type result struct {
	Result struct {
		Status     string  `json:"status"`
		StatusCode int     `json:"statusCode"`
		Timings    timings `json:"timings"`
	} `json:"result"`
}

func (c *Client) do(ctx context.Context, method, u string, body any, out any) error {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "openwises-probes/1")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 {
		return errors.New("globalping: rate limited")
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("globalping: status %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Measure runs one HTTPS measurement of t from group g and aggregates it.
func (c *Client) Measure(ctx context.Context, t Target, g Group) (Stat, error) {
	st := Stat{Kind: t.Kind, ID: t.ID, Group: g.Name}
	if !t.Public() {
		return st, errors.New("publicprobe: not a public target")
	}
	api := c.API
	if api == "" {
		api = API
	}
	req := map[string]any{
		"type":   "http",
		"target": t.Host,
		"measurementOptions": map[string]any{
			"protocol": proto(t),
			"port":     port(t),
			"request":  reqOpts(t),
		},
		"locations": []map[string]any{{"magic": g.Magic, "limit": g.Limit}},
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := c.do(ctx, "POST", api, req, &created); err != nil {
		return st, err
	}
	var m struct {
		Status  string   `json:"status"`
		Results []result `json:"results"`
	}
	deadline := time.Now().Add(45 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return st, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		if err := c.do(ctx, "GET", api+"/"+url.PathEscape(created.ID), nil, &m); err != nil {
			return st, err
		}
		if m.Status != "in-progress" || time.Now().After(deadline) {
			break
		}
	}
	var tcp, tls, total []int
	for _, r := range m.Results {
		st.N++
		tm := r.Result.Timings
		if r.Result.Status != "finished" || r.Result.StatusCode/100 != 2 || tm.Total == nil {
			st.Fail++
			continue
		}
		total = append(total, *tm.Total)
		if tm.TCP != nil {
			tcp = append(tcp, *tm.TCP)
		}
		if tm.TLS != nil {
			tls = append(tls, *tm.TLS)
		}
	}
	st.TCPp50, st.TCPp95 = pct(tcp, 0.5), pct(tcp, 0.95)
	st.TLSp50, st.TLSp95 = pct(tls, 0.5), pct(tls, 0.95)
	st.HTTPp50, st.HTTPp95 = pct(total, 0.5), pct(total, 0.95)
	return st, nil
}

func pct(v []int, p float64) int {
	if len(v) == 0 {
		return 0
	}
	s := append([]int(nil), v...)
	sort.Ints(s)
	i := int(float64(len(s))*p+0.999999) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(s) {
		i = len(s) - 1
	}
	return s[i]
}

func reqOpts(t Target) map[string]any {
	r := map[string]any{"method": "GET", "path": t.Path}
	if t.Query != "" {
		r["query"] = t.Query
	}
	return r
}

func proto(t Target) string {
	if t.Test {
		return "HTTP"
	}
	return "HTTPS"
}

func port(t Target) int {
	if t.Test {
		return t.Port
	}
	// -15s: a relay may listen on another port (e.g. 8443).
	if t.Kind == "relay" && t.Port > 0 && t.Port <= 65535 {
		return t.Port
	}
	return 443
}
