package paymentprotocol

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const uncertainRequest = "Payment provider request failed or is uncertain; inspect the order before retrying"

// A remote provider response is not trusted to have a reasonable body size.
// Preserve one-attempt/uncertain semantics when refusing oversized responses.
const maxProviderResponseBytes = 1 << 20

var connectedAccountPattern = regexp.MustCompile(`^acct_[A-Za-z0-9]{1,100}$`)

// The caller must supply the transport. No default transport, environment proxy,
// credentials lookup, redirect following or automatic application retry is used.
func newProtocolClient(rt http.RoundTripper) *http.Client {
	return &http.Client{Transport: rt, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func requestJSONString(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", paymentError(uncertainRequest)
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 32 {
				const hex = "0123456789abcdef"
				b.WriteString(`\u00`)
				b.WriteByte(hex[byte(r)>>4])
				b.WriteByte(hex[byte(r)&15])
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String(), nil
}

// Match Python/httpx request JSON numeric formatting, independently of NOW's
// signed canonical representation (which intentionally drops integral .0).
func requestJSONFloat(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", paymentError(uncertainRequest)
	}
	absolute := math.Abs(f)
	if f == 0 || (absolute >= 1e-4 && absolute < 1e16) {
		s := strconv.FormatFloat(f, 'f', -1, 64)
		if !strings.Contains(s, ".") {
			s += ".0"
		}
		return s, nil
	}
	return strconv.FormatFloat(f, 'e', -1, 64), nil
}

func requestJSON(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "null", nil
	case string:
		return requestJSONString(x)
	case bool:
		if x {
			return "true", nil
		}
		return "false", nil
	case float64:
		return requestJSONFloat(x)
	case float32:
		return requestJSONFloat(float64(x))
	case json.Number:
		// Keep integer literals exact; float literals follow Python binary64.
		if n, ok := integer(x); ok {
			return n.String(), nil
		}
		f, e := strconv.ParseFloat(string(x), 64)
		if e != nil {
			return "", paymentError(uncertainRequest)
		}
		return requestJSONFloat(f)
	case Object:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			key, e := requestJSONString(k)
			if e != nil {
				return "", e
			}
			val, e := requestJSON(x[k])
			if e != nil {
				return "", e
			}
			parts = append(parts, key+":"+val)
		}
		return "{" + strings.Join(parts, ",") + "}", nil
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			p, e := requestJSON(item)
			if e != nil {
				return "", e
			}
			parts = append(parts, p)
		}
		return "[" + strings.Join(parts, ",") + "]", nil
	default:
		if n, ok := integer(v); ok {
			return n.String(), nil
		}
		return "", paymentError(uncertainRequest)
	}
}

func formValue(v any) string {
	if v == nil {
		return ""
	}
	if b, ok := v.(bool); ok {
		if b {
			return "true"
		}
		return "false"
	}
	return pyString(v)
}

// APIRequest performs one request against the canonical provider origin through
// the explicit transport, returning a snapshot or a static uncertain error.
func APIRequest(provider, method, path string, cfg Config, data Object, idempotency string, rt http.RoundTripper) (Object, error) {
	if provider != "stripe" && provider != "nowpayments" {
		return nil, paymentError("Unsupported payment provider")
	}
	apiKey, ok := cfg.object()["api_key"]
	if !ok {
		return nil, sourceError("KeyError", "'api_key'")
	}
	if !truthy(apiKey) {
		return nil, paymentError("Payment provider not configured")
	}
	key, keyOK := apiKey.(string)
	if !keyOK {
		return nil, paymentError(uncertainRequest)
	}
	connected := cfg.get("connected_account")
	if provider == "stripe" && truthy(connected) {
		s, ok := connected.(string)
		if !ok || !connectedAccountPattern.MatchString(s) {
			return nil, paymentError("Invalid connected account")
		}
	}
	if rt == nil {
		return nil, paymentError("Payment transport is not configured")
	}
	origin := "https://api.stripe.com/v1/"
	if provider == "nowpayments" {
		origin = "https://api.nowpayments.io/v1/"
	}
	var body io.Reader
	contentType := ""
	if data != nil {
		if provider == "stripe" {
			form := url.Values{}
			for k, v := range data {
				if items, ok := v.([]any); ok {
					for _, item := range items {
						form.Add(k, formValue(item))
					}
				} else {
					form.Add(k, formValue(v))
				}
			}
			body = strings.NewReader(form.Encode())
			contentType = "application/x-www-form-urlencoded"
		} else {
			raw, e := requestJSON(data)
			if e != nil {
				return nil, paymentError(uncertainRequest)
			}
			body = strings.NewReader(raw)
			contentType = "application/json"
		}
	}
	req, err := http.NewRequest(method, origin+path, body)
	if err != nil {
		return nil, paymentError(uncertainRequest)
	}
	// Do not supply an automatic body replay recipe for mutating requests.
	// An explicit transport must likewise preserve one-attempt semantics.
	if method != "GET" && method != "HEAD" {
		req.GetBody = nil
	}
	// Constant-origin concatenation must never turn a caller path into an SSRF
	// destination; query strings remain supported for charge/session reverse lookup.
	wantHost := "api.stripe.com"
	if provider == "nowpayments" {
		wantHost = "api.nowpayments.io"
	}
	if req.URL.Scheme != "https" || req.URL.Host != wantHost || req.URL.User != nil {
		return nil, paymentError(uncertainRequest)
	}
	if provider == "stripe" {
		req.Header.Set("Authorization", "Bearer "+key)
		if truthy(connected) {
			req.Header.Set("Stripe-Account", pyString(connected))
		}
		if idempotency != "" {
			req.Header.Set("Idempotency-Key", idempotency)
		}
	} else {
		req.Header.Set("x-api-key", key)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	response, err := newProtocolClient(rt).Do(req)
	if err != nil {
		return nil, paymentError(uncertainRequest)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, paymentError(uncertainRequest)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxProviderResponseBytes+1))
	if err != nil || len(raw) > maxProviderResponseBytes {
		return nil, paymentError(uncertainRequest)
	}
	value, err := decodeJSON(bytes.TrimSpace(raw), true)
	if err != nil {
		return nil, paymentError(uncertainRequest)
	}
	out, ok := value.(Object)
	if !ok {
		return nil, paymentError(uncertainRequest)
	}
	return out, nil
}
