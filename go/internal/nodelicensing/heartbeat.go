// heartbeat.go is a behavior-equivalent Go port of
// platform/app/openwises_licensing/heartbeat.py (94 lines).
//
// Default-disabled heartbeat client and pinned HTTPS transport contract.
// No route, enrollment, key creation, background polling or production
// configuration.
//
// Port notes: Python's asyncio/httpx transport maps to net/http with a
// context deadline, redirects refused, environment proxies disabled and
// compression disabled (the contract requires identity content-encoding).
// A custom http.RoundTripper plays the role of httpx's MockTransport in
// tests. The client's async refresh maps to a synchronous Refresh: callers
// that need concurrency run it on a goroutine.
package licensing

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"
)

// HeartbeatPath is the authority heartbeat endpoint (Python PATH).
const HeartbeatPath = "/instance/v1/heartbeat"

// MaxResponseBytes bounds a heartbeat response body (Python
// MAX_RESPONSE_BYTES).
const MaxResponseBytes = 12288

// ErrHeartbeat is the Go analog of heartbeat.HeartbeatError; its message
// matches the Python exception's fixed message.
var ErrHeartbeat = errors.New("invalid_heartbeat_response")

// HeartbeatPayload is the request body contract of the heartbeat endpoint.
type HeartbeatPayload struct {
	SchemaVersion int64
	InstanceID    string
	ChallengeID   string
	LastSequence  int64
}

func (p HeartbeatPayload) validate() error {
	if p.SchemaVersion != 1 ||
		p.InstanceID == "" || len(p.InstanceID) > 200 ||
		!Identifier(p.ChallengeID) ||
		p.LastSequence < 0 {
		return ErrHeartbeat
	}
	return nil
}

func validateHeartbeatHeaders(headers map[string]string) error {
	if len(headers) != 2 {
		return ErrHeartbeat
	}
	auth, okAuth := headers["Authorization"]
	dpop, okDPoP := headers["DPoP"]
	if !okAuth || !okDPoP {
		return ErrHeartbeat
	}
	for _, v := range []string{auth, dpop} {
		if v == "" || len(v) > 8192 || strings.ContainsAny(v, "\r\n") {
			return ErrHeartbeat
		}
	}
	if !strings.HasPrefix(auth, "DPoP ") {
		return ErrHeartbeat
	}
	return nil
}

// HttpsHeartbeatTransport is the pinned HTTPS transport
// (Python HttpsHeartbeatTransport).
type HttpsHeartbeatTransport struct {
	Origin  string
	timeout float64
	client  *http.Client
}

// NewHttpsHeartbeatTransport validates the origin (canonical HTTPS) and the
// bounded timeout (0 < timeout <= 3 seconds). roundTripper may be nil for
// the real pinned transport; tests inject a mock, like httpx transports.
func NewHttpsHeartbeatTransport(origin string, timeout float64, roundTripper http.RoundTripper) (*HttpsHeartbeatTransport, error) {
	canonical, err := CanonicalOrigin(origin)
	if err != nil {
		return nil, err
	}
	if !(timeout > 0 && timeout <= 3) {
		return nil, errors.New("Bounded network timeout required")
	}
	rt := roundTripper
	if rt == nil {
		rt = &http.Transport{Proxy: nil, DisableCompression: true}
	}
	return &HttpsHeartbeatTransport{
		Origin:  canonical,
		timeout: timeout,
		client: &http.Client{
			Transport: rt,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Send ports HttpsHeartbeatTransport.send: validate headers and payload,
// POST, and return the receipt string of a strictly-shaped JSON response.
// Every failure is ErrHeartbeat.
func (t *HttpsHeartbeatTransport) Send(ctx context.Context, payload HeartbeatPayload, headers map[string]string) (string, error) {
	if err := validateHeartbeatHeaders(headers); err != nil {
		return "", err
	}
	if err := payload.validate(); err != nil {
		return "", err
	}
	body, err := json.Marshal(map[string]any{
		"schema_version": payload.SchemaVersion,
		"instance_id":    payload.InstanceID,
		"challenge_id":   payload.ChallengeID,
		"last_sequence":  payload.LastSequence,
	})
	if err != nil {
		return "", ErrHeartbeat
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(t.timeout*float64(time.Second)))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.Origin+HeartbeatPath, strings.NewReader(string(body)))
	if err != nil {
		return "", ErrHeartbeat
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	// httpx json= sets it; the center answers 415 json_required without.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := t.client.Do(req)
	if err != nil {
		return "", ErrHeartbeat
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", ErrHeartbeat
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	if contentType != "application/json" {
		return "", ErrHeartbeat
	}
	encoding := resp.Header.Get("Content-Encoding")
	if encoding == "" {
		encoding = "identity"
	}
	if strings.ToLower(encoding) != "identity" {
		return "", ErrHeartbeat
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil || len(raw) > MaxResponseBytes {
		return "", ErrHeartbeat
	}
	obj, err := parseStrictJSONObject(raw)
	if err != nil {
		return "", ErrHeartbeat
	}
	if len(obj) != 2 {
		return "", ErrHeartbeat
	}
	version, ok := claimInt(obj["schema_version"])
	if !ok || version != 1 {
		return "", ErrHeartbeat
	}
	receipt, ok := obj["receipt"].(string)
	if !ok || len(receipt) > 8192 {
		return "", ErrHeartbeat
	}
	return receipt, nil
}

func parseStrictJSONObject(data []byte) (map[string]any, error) {
	v, err := parseStrictJSON(data)
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("JSON top level is not an object")
	}
	return obj, nil
}

// RefreshResult is the outcome of one heartbeat refresh
// (Python heartbeat.RefreshResult); Lease is set only for "accepted".
type RefreshResult struct {
	State string
	Lease *Lease
}

// JournalStore is the slice of StateJournal the heartbeat client needs.
type JournalStore interface {
	Load(binding *Binding) (*HeartbeatState, error)
	RecordVerified(token string, trust *ReceiptTrust, binding *Binding, now int64, expectedChallenge string) (*Lease, error)
}

// Authenticator supplies the instance-license DPoP headers for one request.
// Caller supplies separate instance-license DPoP credentials. No browser
// cookies, desktop grants, user API key or SSH credentials are sourced.
type Authenticator func(method, target string) (map[string]string, error)

// HeartbeatClient is the default-disabled heartbeat client
// (Python heartbeat.HeartbeatClient).
// HeartbeatSender is the transport seam HeartbeatClient sends receipts
// through. The pinned HttpsHeartbeatTransport implements it, and so
// does the agent transport (which rotates tokens inside Send).
// SenderOrigin is named so because HttpsHeartbeatTransport already
// has an Origin field.
type HeartbeatSender interface {
	Send(ctx context.Context, payload HeartbeatPayload, headers map[string]string) (string, error)
	SenderOrigin() string
}

// SenderOrigin reports the transport's origin for the trust-issuer check.
func (t *HttpsHeartbeatTransport) SenderOrigin() string { return t.Origin }

type HeartbeatClient struct {
	Binding          *Binding
	Trust            *ReceiptTrust
	Journal          JournalStore
	Transport        HeartbeatSender
	Authenticator    Authenticator
	Enabled          bool
	Clock            func() float64
	ChallengeFactory func() string

	mu sync.Mutex
}

// NewHeartbeatClient validates the pinned instance context: a valid
// binding, a receipt trust, and (when a transport is given) an origin that
// matches the trust issuer.
// isNilSender reports whether a HeartbeatSender holds no transport,
// including a typed nil (a *HttpsHeartbeatTransport nil passed as the
// interface is non-nil as an interface value and would panic on use).
func isNilSender(s HeartbeatSender) bool {
	if s == nil {
		return true
	}
	v := reflect.ValueOf(s)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func, reflect.Interface:
		return v.IsNil()
	}
	return false
}

func NewHeartbeatClient(binding *Binding, trust *ReceiptTrust, journal JournalStore, transport HeartbeatSender, authenticator Authenticator, enabled bool, clock func() float64, challengeFactory func() string) (*HeartbeatClient, error) {
	if !ValidBinding(binding) || trust == nil {
		return nil, errors.New("Pinned instance context required")
	}
	if isNilSender(transport) {
		transport = nil
	}
	if transport != nil && transport.SenderOrigin() != trust.Issuer {
		return nil, errors.New("Heartbeat origin mismatch")
	}
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	if challengeFactory == nil {
		challengeFactory = DefaultChallenge
	}
	return &HeartbeatClient{
		Binding: binding, Trust: trust, Journal: journal, Transport: transport,
		Authenticator: authenticator, Enabled: enabled, Clock: clock,
		ChallengeFactory: challengeFactory,
	}, nil
}

// DefaultChallenge mirrors Python's secrets.token_urlsafe(24): 24 random
// bytes, base64url without padding (32 chars).
func DefaultChallenge() string {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return b64Encode(b[:])
}

// Refresh ports HeartbeatClient.refresh. Possible states: disabled,
// not_configured, busy, failed, accepted.
func (c *HeartbeatClient) Refresh(ctx context.Context) RefreshResult {
	if !c.Enabled {
		return RefreshResult{State: "disabled"}
	}
	if c.Transport == nil || c.Authenticator == nil {
		return RefreshResult{State: "not_configured"}
	}
	if !c.mu.TryLock() {
		return RefreshResult{State: "busy"}
	}
	defer c.mu.Unlock()
	prior, err := c.Journal.Load(c.Binding)
	if err != nil {
		return RefreshResult{State: "failed"}
	}
	challenge := c.ChallengeFactory()
	if !Identifier(challenge) {
		return RefreshResult{State: "failed"}
	}
	target := c.Trust.Issuer + HeartbeatPath
	headers, err := c.Authenticator("POST", target)
	if err != nil {
		return RefreshResult{State: "failed"}
	}
	var lastSequence int64
	if prior != nil {
		lastSequence = prior.Sequence
	}
	token, err := c.Transport.Send(ctx, HeartbeatPayload{
		SchemaVersion: 1, InstanceID: c.Binding.InstanceID,
		ChallengeID: challenge, LastSequence: lastSequence,
	}, headers)
	if err != nil {
		return RefreshResult{State: "failed"}
	}
	now := int64(c.Clock())
	lease, err := c.Journal.RecordVerified(token, c.Trust, c.Binding, now, challenge)
	if err != nil {
		return RefreshResult{State: "failed"}
	}
	return RefreshResult{State: "accepted", Lease: lease}
}
