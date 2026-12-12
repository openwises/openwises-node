// Package cfprovider ports website/cloudflare_provider.py: the
// explicitly enabled Cloudflare API adapter and the tunnel/DNS
// provider behind it. Only the configured account, zone, first-level
// n hostname and the fixed loopback origin are accepted. Intent is
// persisted before non-idempotent remote creates; an ambiguous create
// is blocked for operator reconciliation, never blindly retried or
// adopted. Nothing in this package is constructed by production
// defaults: the composition (liveentry) builds it only when the hub
// is enabled and a runtime credential file is present, and every
// remote call goes through the injected transport.
package cfprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Error is ProviderError: the code is the whole message. It never
// includes a response, credential or request URL.
type Error struct{ Code string }

func (e *Error) Error() string { return e.Code }

func providerError(code string) *Error {
	if code == "" {
		code = "provider_unavailable"
	}
	return &Error{Code: code}
}

// CodeOf extracts the ProviderError code from an error, or "".
func CodeOf(err error) string {
	var pe *Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

const apiBase = "https://api.cloudflare.com/client/v4"

// FailureLog receives one line per failed provider call (method, path
// class, HTTP status, Cloudflare error codes/messages). It never gets
// ids, query values, bodies or the credential. Tests replace it.
var FailureLog = log.Printf

var pathIDRe = regexp.MustCompile(`/[a-f0-9]{32}(/|$)|/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(/|$)`)

// PathClass replaces account, zone and resource ids with ":id".
func PathClass(path string) string {
	for {
		next := pathIDRe.ReplaceAllString(path, "/:id$1$2")
		if next == path {
			return path
		}
		path = next
	}
}

var cfMsgRe = regexp.MustCompile(`[^A-Za-z0-9 .,:;()'_/-]`)

// cfErrors summarises a Cloudflare error array as "code:message" items
// (message cut to 120 safe characters).
func cfErrors(v any) string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		m, _ := e.(map[string]any)
		code := ""
		switch n := m["code"].(type) {
		case float64:
			code = strconv.FormatInt(int64(n), 10)
		case nil:
		default:
			code = cfMsgRe.ReplaceAllString(fmt.Sprint(n), "")
		}
		msg, _ := m["message"].(string)
		msg = cfMsgRe.ReplaceAllString(msg, "")
		if len(msg) > 120 {
			msg = msg[:120]
		}
		out = append(out, code+":"+msg)
		if len(out) == 3 {
			break
		}
	}
	return strings.Join(out, "; ")
}

func (a *API) logFailure(method, path, reason string) {
	if FailureLog != nil {
		FailureLog("cloudflare: %s %s failed: %s", method, PathClass(path), reason)
	}
}

var (
	apiTokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,512}$`)
	apiPathRe  = regexp.MustCompile(`^/(?:accounts|zones)/[a-f0-9]{32}/[a-zA-Z0-9_/-]+$`)
)

// API is CloudflareAPI: a bounded, no-redirect, TLS-verifying client
// over an injected transport (tests substitute a fake; no call leaves
// the process by any other route).
type API struct {
	Enabled   bool
	cred      string
	Transport http.RoundTripper
	// Now is the clock seam (Python time.monotonic); tests pin it.
	Now func() time.Time
}

func NewAPI(cred string, transport http.RoundTripper, enabled bool) *API {
	return &API{Enabled: enabled, cred: cred, Transport: transport}
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// TimeoutSeconds mirrors the Python class attribute the scheduler's
// bounded-port check reads.
func (a *API) TimeoutSeconds() float64 { return 3 }

// Request performs one API call and returns the decoded "result"
// value. Every failure collapses to a ProviderError whose code is
// either the specific context code or the generic
// provider_unavailable.
func (a *API) Request(method, path string, payload any, params map[string]string, deadline time.Time) (any, error) {
	if !a.Enabled {
		return nil, providerError("provider_disabled")
	}
	if !apiTokenRe.MatchString(a.cred) || !validMethod(method) || !apiPathRe.MatchString(path) {
		return nil, providerError("invalid_provider_context")
	}
	now := a.now()
	if deadline.IsZero() {
		deadline = now.Add(3 * time.Second)
	}
	remaining := deadline.Sub(now)
	if remaining > 3*time.Second {
		remaining = 3 * time.Second
	}
	if remaining <= 0 {
		return nil, providerError("")
	}
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, providerError("")
		}
		body = bytes.NewReader(raw)
	}
	u := apiBase + path
	if len(params) > 0 {
		q := url.Values{}
		for k, v := range params {
			q.Set(k, v)
		}
		u += "?" + q.Encode()
	}
	ctx, cancel := context.WithTimeout(context.Background(), remaining)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, providerError("")
	}
	req.Header.Set("Authorization", "Bearer "+a.cred)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rt := a.Transport
	if rt == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil // trust_env=False
		rt = tr
	}
	client := &http.Client{
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		reason := "transport error"
		if errors.Is(err, context.DeadlineExceeded) {
			reason = "deadline exceeded"
		}
		a.logFailure(method, path, reason)
		return nil, providerError("")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
		detail := ""
		if v, err := parseStrictJSON(data); err == nil {
			if obj, ok := v.(map[string]any); ok {
				detail = " " + cfErrors(obj["errors"])
			}
		}
		a.logFailure(method, path, "http "+strconv.Itoa(resp.StatusCode)+detail)
		return nil, providerError("")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 131072+1))
	if err != nil || len(data) > 131072 || a.now().After(deadline) {
		a.logFailure(method, path, "read failed, too large or past deadline")
		return nil, providerError("")
	}
	result, err := parseStrictJSON(data)
	if err != nil {
		a.logFailure(method, path, "response not strict JSON")
		return nil, providerError("")
	}
	obj, ok := result.(map[string]any)
	if !ok {
		a.logFailure(method, path, "response not an object")
		return nil, providerError("")
	}
	if obj["success"] != true || truthy(obj["errors"]) {
		a.logFailure(method, path, "success=false "+cfErrors(obj["errors"]))
		return nil, providerError("")
	}
	return obj["result"], nil
}

func validMethod(m string) bool {
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	case int64:
		return t != 0
	case float64:
		return t != 0
	}
	return true
}

// parseStrictJSON decodes JSON exactly once, rejecting duplicate
// object keys and non-finite constants like Python's
// object_pairs_hook / parse_constant guards. Numbers decode to
// int64 when integral, float64 otherwise.
func parseStrictJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := strictValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data")
	}
	return v, nil
}

func strictValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := ktok.(string)
				if !ok {
					return nil, fmt.Errorf("object key not a string")
				}
				if _, dup := obj[key]; dup {
					return nil, fmt.Errorf("duplicate key")
				}
				val, err := strictValue(dec)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := strictValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		return nil, fmt.Errorf("unexpected delimiter")
	case json.Number:
		if i, err := strconv.ParseInt(t.String(), 10, 64); err == nil {
			return i, nil
		}
		return t.Float64()
	default:
		return tok, nil
	}
}

// canonicalJSON renders a decoded value deterministically (sorted
// keys, compact separators) for request/response comparison.
func canonicalJSON(v any) string {
	raw, err := marshalCanonical(v)
	if err != nil {
		return ""
	}
	return string(raw)
}

func marshalCanonical(v any) ([]byte, error) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sortStrings(keys)
		var buf bytes.Buffer
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			vb, err := marshalCanonical(t[k])
			if err != nil {
				return nil, err
			}
			buf.Write(vb)
		}
		buf.WriteByte('}')
		return buf.Bytes(), nil
	case []any:
		var buf bytes.Buffer
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			eb, err := marshalCanonical(e)
			if err != nil {
				return nil, err
			}
			buf.Write(eb)
		}
		buf.WriteByte(']')
		return buf.Bytes(), nil
	case float64:
		if t == float64(int64(t)) && !strings.Contains(fmt.Sprint(t), "e") {
			return []byte(strconv.FormatInt(int64(t), 10)), nil
		}
		return json.Marshal(t)
	default:
		return json.Marshal(v)
	}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
