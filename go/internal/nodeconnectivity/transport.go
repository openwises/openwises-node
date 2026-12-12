// transport.go is a behavior-equivalent Go port of
// platform/app/openwises_connectivity/agent_transport.py (206 lines).
//
// The pinned semantics: one process-level HTTP client, rebuilt whenever
// the configured RoundTripper object changes (the integration-batch
// regression fix); connection-class failures drop the client and retry
// exactly once; a lost response is NOT connection-class and stays an
// ambiguous outcome; token rotation happens inside send() under the
// credential lock, before the heartbeat request.
package connectivity

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

// NetworkReportPath, ConnectorPath and the authorization-result path are
// the remaining agent endpoints (enroll/token/heartbeat live in
// licensing as EnrollPath/TokenPath/HeartbeatPath).
const (
	NetworkReportPath = "/instance/v1/network-report"
	ConnectorPath     = "/instance/v1/connector"
)

var (
	codePattern           = regexp.MustCompile(`^[A-Za-z0-9_-]{16,256}$`)
	challengePattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{16,200}$`)
	connectorTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_+/=-]{16,}$`)
	zonePattern           = regexp.MustCompile(`^(?:[a-z0-9-]+\.)+[a-z]{2,63}$`)
	noncePattern          = regexp.MustCompile(`^[A-Za-z0-9_-]{32,256}$`)
)

// TransportConfig wires an AgentTransport. TimeoutSeconds defaults to 15
// when zero (links to the centre from some regions need 4-5 s for one TLS
// request; 3 s made enrollment fail there); ConnectorZone empty means no connector endpoint.
type TransportConfig struct {
	Enabled        bool
	TimeoutSeconds float64
	ConnectorZone  string
	RoundTripper   http.RoundTripper
	// RotationReconcile is agent_cli's config "rotation_reconcile"
	// (Python AgentTransport(rotation_reconcile=...)), default false.
	// Only then does a send()-triggered rotation carry a rot record and
	// the 4-field refresh body with rotation_id; off is Python's legacy
	// 3-field refresh. A center without the rotation-op schema answers
	// the 4-field body with 400 invalid_request.
	RotationReconcile bool
	// DisableRotation (CLI --no-rotate, default off; no Python
	// counterpart) refuses every token rotation: send() fails with
	// ErrRotationDisabled before any write or request when the access
	// token is within 15 s of expiry, and ReconcileRotation reports
	// RotationDisabled without touching the record. For a first
	// heartbeat-only cutover check.
	DisableRotation bool
}

// ErrRotationDisabled is returned by Send when a rotation would be due
// but the transport was built with DisableRotation. Nothing was
// written and nothing was sent.
var ErrRotationDisabled = fmt.Errorf("%w: token rotation disabled (--no-rotate)", ErrCredentials)

// AgentTransport ports agent_transport.AgentTransport.
type AgentTransport struct {
	Credentials   *AgentCredentials
	Origin        string
	Enabled       bool
	Timeout       float64
	ConnectorZone string
	HasZone       bool

	RotationReconcile bool
	DisableRotation   bool

	mu           sync.Mutex
	roundTrip    http.RoundTripper
	client       *http.Client
	rtGen        int // incremented on every RoundTripper replacement
	clientRTGen  int // generation the shared client was built for (-1 = none)
	ClientBuilds int // observable for the A2 rebuild tests

	// RotationContext bounds one rotation attempt (#26 F1 S3, R2.2
	// rule 1) to seconds of total time. nil means context.WithTimeout;
	// tests inject a fake to observe the cap and cancel deterministically.
	RotationContext func(parent context.Context, seconds int64) (context.Context, context.CancelFunc)
}

// NewAgentTransport validates the pinned transport context.
func NewAgentTransport(creds *AgentCredentials, cfg TransportConfig) (*AgentTransport, error) {
	if creds == nil {
		return nil, fmt.Errorf("%w: credentials required", ErrCredentials)
	}
	timeout := cfg.TimeoutSeconds
	if timeout == 0 {
		timeout = 15
	}
	if !(timeout > 0 && timeout <= 30) {
		return nil, fmt.Errorf("%w: bounded network timeout required", ErrCredentials)
	}
	if cfg.ConnectorZone != "" && !zonePattern.MatchString(cfg.ConnectorZone) {
		return nil, fmt.Errorf("%w: canonical connector zone required", ErrCredentials)
	}
	return &AgentTransport{
		Credentials: creds, Origin: creds.Origin, Enabled: cfg.Enabled,
		Timeout: timeout, ConnectorZone: cfg.ConnectorZone,
		HasZone: cfg.ConnectorZone != "", roundTrip: cfg.RoundTripper,
		RotationReconcile: cfg.RotationReconcile, DisableRotation: cfg.DisableRotation,
		clientRTGen: -1,
	}, nil
}

// SetRoundTripper replaces the underlying transport; the shared client is
// rebuilt lazily on next use when the object identity changed.
func (t *AgentTransport) SetRoundTripper(rt http.RoundTripper) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.roundTrip = rt
	t.rtGen++
}

// Gate ports agent_transport.gate.
func (t *AgentTransport) Gate() error {
	if !t.Enabled {
		return fmt.Errorf("%w: agent transport disabled", ErrCredentials)
	}
	return nil
}

func (t *AgentTransport) sharedClient() *http.Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	rt := t.roundTrip
	if rt == nil {
		rt = &http.Transport{Proxy: nil, DisableCompression: true}
	}
	// Generation comparison, not interface comparison: RoundTrippers
	// may be func values, which Go cannot compare with !=.
	if t.client == nil || t.clientRTGen != t.rtGen {
		t.client = &http.Client{
			Transport: rt,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		t.clientRTGen = t.rtGen
		t.ClientBuilds++
	}
	return t.client
}

// DropClient forgets the shared client synchronously (the integration
// fix: forgetting is synchronous, closing is best-effort).
func (t *AgentTransport) DropClient() {
	t.mu.Lock()
	old := t.client
	t.client = nil
	t.clientRTGen = -1
	t.mu.Unlock()
	if old != nil {
		old.CloseIdleConnections()
	}
}

// SenderOrigin satisfies licensing.HeartbeatSender.
func (t *AgentTransport) SenderOrigin() string { return t.Origin }

// Zone reports the connector zone ("" when unset), for the reporter.
func (t *AgentTransport) Zone() string { return t.ConnectorZone }

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}

func subtleEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func marshalPayload(payload any) ([]byte, error) {
	if rec, ok := payload.(*Record); ok {
		return rec.MarshalJSON()
	}
	return json.Marshal(payload)
}

// isConnClassNetErr maps a Go transport error onto Python's
// connection-class tuple (ConnectError, ConnectTimeout, ReadError,
// RemoteProtocolError). Context deadline/cancel is handled by the caller
// first and is never connection-class.
func isConnClassNetErr(err error) bool {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, http.ErrServerClosed) ||
		strings.Contains(err.Error(), "server closed idle connection") {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var tlsErr *tls.RecordHeaderError
	if errors.As(err, &tlsErr) {
		return true
	}
	var certErr x509.CertificateInvalidError
	if errors.As(err, &certErr) {
		return true
	}
	var unknownAuthErr x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthErr) {
		return true
	}
	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		return true
	}
	return false
}

// isPreWriteNetErr reports a failure that provably happened before any
// request byte was written: dial (including DNS) and TLS handshake /
// certificate failures. Used only for TokenPath (#26 F1).
func isPreWriteNetErr(err error) bool {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr.Op == "dial"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var tlsErr *tls.RecordHeaderError
	if errors.As(err, &tlsErr) {
		return true
	}
	var certErr x509.CertificateInvalidError
	var unknownAuthErr x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	return errors.As(err, &certErr) || errors.As(err, &unknownAuthErr) || errors.As(err, &hostnameErr)
}

// Request ports agent_transport._request: an overall timeout, up to two
// attempts with a client rebuild between connection-class failures, and
// a strictly-shaped JSON object response. A body-parse failure is a
// ProofError (Python's _json requires a dict top level); a non-200 or a
// malformed shape is ErrCredentials.
func (t *AgentTransport) Request(ctx context.Context, rec *Record, path string, payload any, access *string) (any, error) {
	if err := t.Gate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(t.Timeout*float64(time.Second)))
	defer cancel()
	return t.request(ctx, rec, path, payload, access, nil)
}

// request is Request without its own timeout. beforePost, when set, runs
// (and may refuse) immediately before every HTTP POST (#26 F1 S3 wire
// budget, persisted before the bytes can leave).
func (t *AgentTransport) request(ctx context.Context, rec *Record, path string, payload any, access *string, beforePost func() error) (any, error) {
	return t.requestAth(ctx, rec, path, payload, access, access, beforePost)
}

// requestAth is request with the proof's ath input given separately
// from the bearer access token (#26 self-recovery binds a statement
// through ath and sends no Authorization header).
func (t *AgentTransport) requestAth(ctx context.Context, rec *Record, path string, payload any, access, ath *string, beforePost func() error) (any, error) {
	for attempt := 0; attempt < 2; attempt++ {
		body, err := t.requestOnce(ctx, rec, path, payload, access, ath, beforePost)
		if err == nil {
			return body, nil
		}
		if IsConnClass(err) {
			t.DropClient()
			if attempt == 1 {
				return nil, ErrTransportFailed
			}
			continue
		}
		return nil, err
	}
	return nil, ErrTransportFailed
}

func isUseDPoPNonce(body *Record) bool {
	if len(body.Keys()) != 1 {
		return false
	}
	v, ok := body.Str("error")
	return ok && v == "use_dpop_nonce"
}

func (t *AgentTransport) requestOnce(ctx context.Context, rec *Record, path string, payload any, access, ath *string, beforePost func() error) (any, error) {
	for attempt := 0; attempt < 2; attempt++ {
		proof, err := t.Credentials.Proof(rec, path, ath)
		if err != nil {
			return nil, err
		}
		bodyBytes, err := marshalPayload(payload)
		if err != nil {
			return nil, err
		}
		// #26 F1 (R1.2 rule 5): TokenPath is not idempotent at the
		// center (a re-sent refresh after COMMIT revokes the device),
		// so once its request bytes may have been written no
		// connection-class error may trigger Request's retry.
		var wrote atomic.Bool
		reqCtx := ctx
		if path == licensing.TokenPath {
			reqCtx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				WroteHeaders: func() { wrote.Store(true) },
				WroteRequest: func(httptrace.WroteRequestInfo) { wrote.Store(true) },
			})
		}
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, t.Origin+path, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, err
		}
		// Python's httpx json= sets Content-Type: application/json; the
		// center's /instance/v1 route refuses any other type with 415
		// json_required before it looks at the proof (hubroutes native).
		// Without this header every agent POST failed in production.
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("DPoP", proof)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Accept-Encoding", "identity")
		if access != nil {
			req.Header.Set("Authorization", "DPoP "+*access)
		}
		if beforePost != nil {
			if err := beforePost(); err != nil {
				return nil, err
			}
		}
		resp, err := t.sharedClient().Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if path == licensing.TokenPath && (wrote.Load() || !isPreWriteNetErr(err)) {
				return nil, &AmbiguousError{Op: "request", Err: err}
			}
			if IsConnClass(err) {
				return nil, err
			}
			if isConnClassNetErr(err) {
				return nil, &ConnClassError{Op: "request", Err: err}
			}
			return nil, err
		}
		contentType := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
		encoding := resp.Header.Get("Content-Encoding")
		if encoding == "" {
			encoding = "identity"
		}
		if contentType != "application/json" || strings.ToLower(encoding) != "identity" {
			resp.Body.Close()
			return nil, fmt.Errorf("%w: invalid response headers", ErrCredentials)
		}
		limit := int64(12288)
		if path == NodeConfigPath {
			limit = NodeConfigMaxResponse
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		status := resp.StatusCode
		nonceHeaders := resp.Header.Values("DPoP-Nonce")
		resp.Body.Close()
		if readErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if path == licensing.TokenPath {
				return nil, &AmbiguousError{Op: "read", Err: readErr}
			}
			if IsConnClass(readErr) {
				return nil, readErr
			}
			if isConnClassNetErr(readErr) {
				return nil, &ConnClassError{Op: "read", Err: readErr}
			}
			return nil, readErr
		}
		if int64(len(raw)) > limit {
			return nil, fmt.Errorf("%w: response too large", ErrCredentials)
		}
		parsed, err := ParseOrderedJSON(raw)
		if err != nil {
			return nil, identity.NewProofError()
		}
		body, ok := parsed.(*Record)
		if !ok {
			return nil, identity.NewProofError()
		}
		if (status == 400 || status == 401) && isUseDPoPNonce(body) && attempt == 0 {
			if len(nonceHeaders) != 1 || !noncePattern.MatchString(nonceHeaders[0]) {
				return nil, fmt.Errorf("%w: invalid DPoP nonce", ErrCredentials)
			}
			rec.Set("nonce", nonceHeaders[0])
			if err := t.Credentials.Write(rec); err != nil {
				return nil, err
			}
			continue
		}
		if status != 200 {
			code := ""
			if len(body.Keys()) == 1 {
				code, _ = body.Str("error")
			}
			return nil, &StatusError{Status: status, Code: code}
		}
		return body, nil
	}
	return nil, fmt.Errorf("%w: nonce retry exhausted", ErrCredentials)
}

// BeginResult is agent_transport.begin's return value; Recovery is only
// present (HasRecovery) when the record carries recovery.
type BeginResult struct {
	RequestID   string
	State       string
	Recovery    bool
	HasRecovery bool
}

// Begin ports agent_transport.begin.
func (t *AgentTransport) Begin(ctx context.Context) (BeginResult, error) {
	if err := t.Gate(); err != nil {
		return BeginResult{}, err
	}
	var out BeginResult
	err := t.Credentials.Locked(func() error {
		rec, err := t.Credentials.Read()
		if err != nil {
			return err
		}
		phase, _ := rec.Str("phase")
		if phase == "pending" {
			if rid, ok := rec.Str("request_id"); ok && rid != "" {
				out.RequestID = rid
				out.State, _ = rec.Str("state")
				if r, ok := rec.Bool("recovery"); ok && r {
					out.Recovery = true
					out.HasRecovery = true
				}
				return nil
			}
		}
		if phase != "new" {
			return fmt.Errorf("%w: enrollment requires a new record", ErrCredentials)
		}
		rec.Set("phase", "pending")
		if err := t.Credentials.Write(rec); err != nil {
			return err
		}
		params, err := t.Credentials.Parameters(rec)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"instance_id": t.Credentials.Binding.InstanceID,
			"parameters":  params,
		}
		result, err := t.Request(ctx, rec, licensing.EnrollPath, payload, nil)
		if err != nil {
			return err
		}
		resultRec, ok := result.(*Record)
		if !ok || len(resultRec.Keys()) != 2 {
			return fmt.Errorf("%w: enroll response shape required", ErrCredentials)
		}
		rid, ok := resultRec.Str("request_id")
		if !ok || !CanonicalUUID(rid) {
			return fmt.Errorf("%w: canonical request id required", ErrCredentials)
		}
		expiresAt, ok := resultRec.Int("expires_at")
		if !ok {
			return fmt.Errorf("%w: integer expires_at required", ErrCredentials)
		}
		// Python calls clock() twice here; keep the two reads.
		now1 := int64(t.Credentials.Clock())
		now2 := int64(t.Credentials.Clock())
		if !(now1 < expiresAt && expiresAt <= now2+180) {
			return fmt.Errorf("%w: enroll expiry window required", ErrCredentials)
		}
		rec.Set("request_id", rid)
		if err := t.Credentials.Write(rec); err != nil {
			return err
		}
		out.RequestID = rid
		out.State, _ = rec.Str("state")
		return nil
	})
	return out, err
}

// Complete ports agent_transport.complete: the state is re-validated
// under the lock, phase moves to 'exchanging' and is written BEFORE the
// token request, so a lost response leaves a durably ambiguous record
// that is never replayed.
func (t *AgentTransport) Complete(ctx context.Context, code, state string) error {
	if err := t.Gate(); err != nil {
		return err
	}
	if !codePattern.MatchString(code) {
		return fmt.Errorf("%w: authorization code shape required", ErrCredentials)
	}
	return t.Credentials.Locked(func() error {
		rec, err := t.Credentials.Read()
		if err != nil {
			return err
		}
		phase, _ := rec.Str("phase")
		rid, ridOK := rec.Str("request_id")
		recState, stateOK := rec.Str("state")
		if phase != "pending" || !ridOK || rid == "" || !stateOK ||
			!isASCII(state) || !subtleEqual(recState, state) {
			return fmt.Errorf("%w: pending enrollment state required", ErrCredentials)
		}
		rec.Set("phase", "exchanging")
		if err := t.Credentials.Write(rec); err != nil {
			return err
		}
		verifier, ok := rec.Str("verifier")
		if !ok {
			return fmt.Errorf("%w: verifier required", ErrCredentials)
		}
		payload := map[string]any{
			"grant_type":    "authorization_code",
			"code":          code,
			"code_verifier": verifier,
			"client_id":     identity.RenamedInstanceClientID,
			"redirect_uri":  identity.RenamedInstanceCallback,
		}
		value, err := t.Request(ctx, rec, licensing.TokenPath, payload, nil)
		if err != nil {
			return err
		}
		valueRec, ok := value.(*Record)
		if !ok {
			return fmt.Errorf("%w: token response shape required", ErrCredentials)
		}
		return t.Credentials.Tokens(rec, valueRec)
	})
}

// Headers ports agent_transport.headers: the DPoP headers for one
// heartbeat request, minted under the lock from a 'ready' record.
func (t *AgentTransport) Headers(method, target string) (map[string]string, error) {
	if err := t.Gate(); err != nil {
		return nil, err
	}
	if method != "POST" || target != t.Origin+licensing.HeartbeatPath {
		return nil, fmt.Errorf("%w: heartbeat target required", ErrCredentials)
	}
	var out map[string]string
	err := t.Credentials.Locked(func() error {
		rec, err := t.Credentials.Read()
		if err != nil {
			return err
		}
		phase, _ := rec.Str("phase")
		if phase != "ready" {
			return fmt.Errorf("%w: ready record required", ErrCredentials)
		}
		access, _ := rec.Str("access")
		proof, err := t.Credentials.Proof(rec, licensing.HeartbeatPath, &access)
		if err != nil {
			return err
		}
		out = map[string]string{"Authorization": "DPoP " + access, "DPoP": proof}
		return nil
	})
	return out, err
}

// Send ports agent_transport.send, the HeartbeatClient transport seam:
// the passed headers are validated, not sent (the request rebuilds proof
// and access itself); an expiring access token rotates under the lock
// first, and the extra write after rotation refreshes max_seen_at.
func (t *AgentTransport) Send(ctx context.Context, payload licensing.HeartbeatPayload, headers map[string]string) (string, error) {
	if err := t.Gate(); err != nil {
		return "", err
	}
	if payload.SchemaVersion != 1 ||
		payload.InstanceID != t.Credentials.Binding.InstanceID ||
		!challengePattern.MatchString(payload.ChallengeID) ||
		payload.LastSequence < 0 {
		return "", fmt.Errorf("%w: heartbeat payload shape required", ErrCredentials)
	}
	if len(headers) != 2 {
		return "", fmt.Errorf("%w: heartbeat headers required", ErrCredentials)
	}
	auth, okAuth := headers["Authorization"]
	if _, okDPoP := headers["DPoP"]; !okAuth || !okDPoP {
		return "", fmt.Errorf("%w: heartbeat headers required", ErrCredentials)
	}
	var receipt string
	err := t.Credentials.Locked(func() error {
		rec, err := t.Credentials.Read()
		if err != nil {
			return err
		}
		phase, _ := rec.Str("phase")
		if phase != "ready" {
			return fmt.Errorf("%w: ready record required", ErrCredentials)
		}
		if _, pending := PendingGrantOf(rec); pending {
			// owner rebind window: no heartbeat as the old owner (pending_grant.go)
			return ErrRebindPending
		}
		access, _ := rec.Str("access")
		if auth != "DPoP "+access {
			return fmt.Errorf("%w: heartbeat authorization mismatch", ErrCredentials)
		}
		expiresAt, ok := rec.Int("access_expires_at")
		if !ok {
			return fmt.Errorf("%w: access expiry required", ErrCredentials)
		}
		nowMs := int64(t.Credentials.Clock() * 1000)
		if expiresAt <= nowMs+15000 && t.DisableRotation {
			return ErrRotationDisabled
		}
		if expiresAt <= nowMs+15000 && !t.RotationReconcile {
			// Python's legacy branch (rotation_reconcile off, the
			// default): phase=rotating is written, then one 3-field
			// refresh. Any failure leaves the record rotating without a
			// rot record (legacy_uncovered, run_recover), exactly as in
			// Python; it is never retried here.
			rec.Set("phase", "rotating")
			if err := t.Credentials.Write(rec); err != nil {
				return err
			}
			refresh, _ := rec.Str("refresh")
			tokenPayload := NewRecord()
			tokenPayload.Set("grant_type", "refresh_token")
			tokenPayload.Set("refresh_token", refresh)
			tokenPayload.Set("client_id", identity.RenamedInstanceClientID)
			value, err := t.Request(ctx, rec, licensing.TokenPath, tokenPayload, nil)
			if err != nil {
				if isNodeRemovedSignal(err) {
					// The centre's explicit removal; terminal (noderemoved.go).
					return t.Credentials.removeNodeLocked(NodeRemovedCode)
				}
				// device_revoked / device_expired / license_inactive
				// (1.0.25): the record stays rotating with its chain
				// point; the rotation resolve retries (capped backoff).
				return err
			}
			valueRec, ok := value.(*Record)
			if !ok {
				return fmt.Errorf("%w: token response shape required", ErrCredentials)
			}
			if err := t.Credentials.Tokens(rec, valueRec); err != nil {
				return err
			}
		} else if expiresAt <= nowMs+15000 {
			// #26 F1 S3: rotation_id and phase=rotating in ONE durable
			// write, then attempt 1 (offset 0) right here; later
			// attempts belong to the RotationScheduler.
			if _, err := t.Credentials.BeginRotation(rec); err != nil {
				return err
			}
			if err := t.Credentials.Write(rec); err != nil {
				return err
			}
			out, adopted := t.rotationAttemptLocked(ctx, rec)
			if out.State != RotationReady {
				if out.Err != nil {
					return out.Err
				}
				return fmt.Errorf("%w: token rotation %s", ErrCredentials, out.State)
			}
			rec = adopted
		}
		// Python send(): self.credentials.write(record) before the
		// heartbeat on every path (max_seen_at advances).
		if err := t.Credentials.Write(rec); err != nil {
			return err
		}
		access, _ = rec.Str("access")
		// Python's dict order (heartbeat.py refresh): the body bytes
		// equal httpx's compact json= serialization.
		hbPayload := NewRecord()
		hbPayload.Set("schema_version", int64(1))
		hbPayload.Set("instance_id", payload.InstanceID)
		hbPayload.Set("challenge_id", payload.ChallengeID)
		hbPayload.Set("last_sequence", payload.LastSequence)
		result, err := t.Request(ctx, rec, licensing.HeartbeatPath, hbPayload, &access)
		if err != nil {
			return err
		}
		resultRec, ok := result.(*Record)
		if !ok || len(resultRec.Keys()) != 2 {
			return fmt.Errorf("%w: heartbeat response shape required", ErrCredentials)
		}
		version, ok := resultRec.Int("schema_version")
		if !ok || version != 1 {
			return fmt.Errorf("%w: heartbeat response shape required", ErrCredentials)
		}
		r, ok := resultRec.Str("receipt")
		if !ok || len(r) == 0 || len(r) > 8192 {
			return fmt.Errorf("%w: heartbeat receipt required", ErrCredentials)
		}
		receipt = r
		return nil
	})
	return receipt, err
}

// ReportNetwork ports agent_transport.report_network: validated
// global-candidate addresses, sequence allocated and written before the
// request, and an exact accepted response.
func (t *AgentTransport) ReportNetwork(ctx context.Context, addresses []string) (string, error) {
	if err := t.Gate(); err != nil {
		return "", err
	}
	if len(addresses) > 16 {
		return "", fmt.Errorf("%w: at most 16 report addresses", ErrCredentials)
	}
	seen := map[string]bool{}
	for _, a := range addresses {
		c := ClassifyAddress(a)
		if !c.GlobalCandidate || c.Canonical != a || seen[a] {
			return "", fmt.Errorf("%w: global candidate address required", ErrCredentials)
		}
		seen[a] = true
	}
	var result string
	err := t.Credentials.Locked(func() error {
		rec, err := t.Credentials.Read()
		if err != nil {
			return err
		}
		phase, _ := rec.Str("phase")
		if phase != "ready" {
			return fmt.Errorf("%w: ready record required", ErrCredentials)
		}
		expiresAt, ok := rec.Int("access_expires_at")
		nowMs := int64(t.Credentials.Clock() * 1000)
		if !ok || expiresAt <= nowMs {
			return fmt.Errorf("%w: unexpired access required", ErrCredentials)
		}
		var sequence int64
		if rec.Has("network_sequence") {
			sequence, ok = rec.Int("network_sequence")
			if !ok {
				return fmt.Errorf("%w: integer network sequence required", ErrCredentials)
			}
		}
		sequence++
		// Overflow past MaxInt64 wraps negative in Go and is caught
		// here, matching Python's 1..2^63-1 range check.
		if sequence < 1 {
			return fmt.Errorf("%w: network sequence range required", ErrCredentials)
		}
		rec.Set("network_sequence", sequence)
		if err := t.Credentials.Write(rec); err != nil {
			return err
		}
		// never nil: json.Marshal writes a nil slice as null, which the
		// centre refuses (400 invalid_request) for a node with no global
		// address (Docker Desktop on a Mac, a NAT-only VM)
		sorted := append(make([]string, 0, len(addresses)), addresses...)
		sort.Strings(sorted)
		payload := map[string]any{
			"schema_version": int64(1),
			"instance_id":    t.Credentials.Binding.InstanceID,
			"sequence":       sequence,
			"addresses":      sorted,
		}
		access, _ := rec.Str("access")
		value, err := t.Request(ctx, rec, NetworkReportPath, payload, &access)
		if err != nil {
			return err
		}
		valueRec, ok := value.(*Record)
		if !ok || len(valueRec.Keys()) != 2 {
			return fmt.Errorf("%w: report response shape required", ErrCredentials)
		}
		accepted, ok := valueRec.Bool("accepted")
		if !ok || !accepted {
			return fmt.Errorf("%w: report acceptance required", ErrCredentials)
		}
		seq, ok := valueRec.Int("sequence")
		if !ok || seq != sequence {
			return fmt.Errorf("%w: report sequence required", ErrCredentials)
		}
		result = "reported"
		return nil
	})
	return result, err
}

// The local connector-fetch refusals while the credential cannot be
// used yet (rotating / expired access): nothing was sent.
var (
	errFetchNotReady      = fmt.Errorf("%w: ready record required", ErrCredentials)
	errFetchAccessExpired = fmt.Errorf("%w: unexpired access required", ErrCredentials)
)

// IsCredentialNotReady reports whether a connector fetch was refused
// locally because the credential is not usable yet (no request sent).
func IsCredentialNotReady(err error) bool {
	return errors.Is(err, errFetchNotReady) || errors.Is(err, errFetchAccessExpired)
}

// FetchConnector ports agent_transport.fetch_connector. The bundle
// type lives in connector.go (shared with ConnectorDelivery).
func (t *AgentTransport) FetchConnector(ctx context.Context) (*ConnectorBundle, error) {
	if err := t.Gate(); err != nil {
		return nil, err
	}
	if !t.HasZone {
		return nil, fmt.Errorf("%w: connector zone required", ErrCredentials)
	}
	var bundle *ConnectorBundle
	err := t.Credentials.Locked(func() error {
		rec, err := t.Credentials.Read()
		if err != nil {
			return err
		}
		phase, _ := rec.Str("phase")
		if phase != "ready" {
			return errFetchNotReady
		}
		expiresAt, ok := rec.Int("access_expires_at")
		nowMs := int64(t.Credentials.Clock() * 1000)
		if !ok || expiresAt <= nowMs {
			return errFetchAccessExpired
		}
		payload := map[string]any{"instance_id": t.Credentials.Binding.InstanceID}
		access, _ := rec.Str("access")
		value, err := t.Request(ctx, rec, ConnectorPath, payload, &access)
		if err != nil {
			return err
		}
		valueRec, ok := value.(*Record)
		if !ok || len(valueRec.Keys()) != 5 {
			return fmt.Errorf("%w: connector response shape required", ErrCredentials)
		}
		instanceID, _ := valueRec.Str("instance_id")
		hostname, _ := valueRec.Str("hostname")
		tunnelID, _ := valueRec.Str("tunnel_id")
		token, _ := valueRec.Str("token")
		dpopJKT, _ := valueRec.Str("dpop_jkt")
		if instanceID != t.Credentials.Binding.InstanceID ||
			!ValidHostname(hostname, t.ConnectorZone) ||
			!CanonicalUUID(tunnelID) ||
			!connectorTokenPattern.MatchString(token) || len(token) > 8192 {
			return fmt.Errorf("%w: connector response rejected", ErrCredentials)
		}
		pub, err := PublicJWK(rec)
		if err != nil {
			return err
		}
		thumb, err := identity.PublicThumbprint(pub)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrCredentials, err)
		}
		if dpopJKT != thumb {
			return fmt.Errorf("%w: connector DPoP thumbprint mismatch", ErrCredentials)
		}
		if rec.Has("connector_hostname") {
			old, ok := rec.Str("connector_hostname")
			// The only accepted change is the centre moving this node from
			// its n<cc><hex> name to its own ows<hex> name.
			if !ok || (old != hostname && !HostnameMove(old, hostname, t.ConnectorZone)) {
				return fmt.Errorf("%w: connector hostname changed", ErrCredentials)
			}
		}
		rec.Set("connector_hostname", hostname)
		if err := t.Credentials.Write(rec); err != nil {
			return err
		}
		bundle = &ConnectorBundle{InstanceID: instanceID, Hostname: hostname,
			TunnelID: tunnelID, Token: token, DPoPJKT: dpopJKT}
		return nil
	})
	return bundle, err
}

// #30 F5 registered F1-file hunk (contract §3.1 port 4, §8.1, §8.2).

// ErrRotatingStale and ErrRotatingYield are FetchConnectorRotating's
// in-lock refusal categories: no Request was sent.
var (
	ErrRotatingStale = fmt.Errorf("%w: rotating delivery stale", ErrCredentials)
	ErrRotatingYield = fmt.Errorf("%w: rotating delivery yield", ErrCredentials)
)

var errRotatingDelivery = fmt.Errorf("%w: rotating delivery refused", ErrCredentials)

// RotatingDeliveryValid is contract port 4: a pure check on a record the
// caller read under the credential lock. It is usable only when the
// record is rotating with a strict, unfailed rotation record, now is
// before the rotation deadline, the ORIGINAL access is present and
// unexpired, the record context instance equals binding, and the record
// key parses; it then returns the key thumbprint. It grants nothing: it
// only lets the agent ask, and the center decides.
func RotatingDeliveryValid(rec *Record, binding *licensing.Binding, nowMs int64) (string, error) {
	if rec == nil || binding == nil {
		return "", errRotatingDelivery
	}
	if phase, _ := rec.Str("phase"); phase != "rotating" {
		return "", errRotatingDelivery
	}
	rot, present, err := RotationOf(rec)
	if err != nil || !present || rot.Failed != "" {
		return "", errRotatingDelivery
	}
	if rot.Deadline > math.MaxInt64/1000 || nowMs >= rot.Deadline*1000 {
		return "", errRotatingDelivery
	}
	access, ok := rec.Str("access")
	if !ok || access == "" {
		return "", errRotatingDelivery
	}
	expiresAt, ok := rec.Int("access_expires_at")
	if !ok || expiresAt <= nowMs {
		return "", errRotatingDelivery
	}
	ctxValue, _ := rec.Get("context")
	ctxRec, ok := ctxValue.(*Record)
	if !ok {
		return "", errRotatingDelivery
	}
	bindingValue, _ := ctxRec.Get("binding")
	bindingRec, ok := bindingValue.(*Record)
	if !ok {
		return "", errRotatingDelivery
	}
	if instanceID, ok := bindingRec.Str("instance_id"); !ok || instanceID != binding.InstanceID {
		return "", errRotatingDelivery
	}
	pub, err := PublicJWK(rec)
	if err != nil {
		return "", errRotatingDelivery
	}
	thumb, err := identity.PublicThumbprint(pub)
	if err != nil || thumb == "" {
		return "", errRotatingDelivery
	}
	return thumb, nil
}

// FetchConnectorRotating is the poll-only Fetch entry (§8.2). Under the
// credential lock and before any Request it re-reads the record and
// requires phase rotating, the expected rot.id, port 4, and the yield
// rule recomputed from the in-lock values:
// now + yieldSeconds < min(access_expires_at, rot.next_at, rot.deadline).
// A miss returns ErrRotatingStale / ErrRotatingYield with 0 Requests. It
// never takes the ready path. The response checks and the
// connector_hostname write equal FetchConnector's. The returned bundle
// carries the local opaque fetch context (§8.1), built from the in-lock
// record; it is never serialized, sent or persisted.
func (t *AgentTransport) FetchConnectorRotating(ctx context.Context, expectedRotID string, yieldSeconds float64) (*ConnectorBundle, error) {
	if err := t.Gate(); err != nil {
		return nil, err
	}
	if !t.HasZone {
		return nil, fmt.Errorf("%w: connector zone required", ErrCredentials)
	}
	if expectedRotID == "" || math.IsNaN(yieldSeconds) || math.IsInf(yieldSeconds, 0) || yieldSeconds < 0 {
		return nil, ErrRotatingStale
	}
	var bundle *ConnectorBundle
	err := t.Credentials.Locked(func() error {
		rec, err := t.Credentials.Read()
		if err != nil {
			return err
		}
		if phase, _ := rec.Str("phase"); phase != "rotating" {
			return ErrRotatingStale
		}
		rot, present, err := RotationOf(rec)
		if err != nil || !present || rot.ID != expectedRotID {
			return ErrRotatingStale
		}
		nowF := t.Credentials.Clock()
		nowMs := int64(nowF * 1000)
		jkt, err := RotatingDeliveryValid(rec, t.Credentials.Binding, nowMs)
		if err != nil {
			return ErrRotatingStale
		}
		expiresAt, _ := rec.Int("access_expires_at")
		limit := float64(expiresAt) / 1000
		if v := float64(rot.NextAt); v < limit {
			limit = v
		}
		if v := float64(rot.Deadline); v < limit {
			limit = v
		}
		if !(nowF+yieldSeconds < limit) {
			return ErrRotatingYield
		}
		access, _ := rec.Str("access")
		fc := newFetchContext(rot.ID, jkt, t.Credentials.Binding.InstanceID, expiresAt, access)
		payload := map[string]any{"instance_id": t.Credentials.Binding.InstanceID}
		value, err := t.Request(ctx, rec, ConnectorPath, payload, &access)
		if err != nil {
			return err
		}
		valueRec, ok := value.(*Record)
		if !ok || len(valueRec.Keys()) != 5 {
			return fmt.Errorf("%w: connector response shape required", ErrCredentials)
		}
		instanceID, _ := valueRec.Str("instance_id")
		hostname, _ := valueRec.Str("hostname")
		tunnelID, _ := valueRec.Str("tunnel_id")
		token, _ := valueRec.Str("token")
		dpopJKT, _ := valueRec.Str("dpop_jkt")
		if instanceID != t.Credentials.Binding.InstanceID ||
			!ValidHostname(hostname, t.ConnectorZone) ||
			!CanonicalUUID(tunnelID) ||
			!connectorTokenPattern.MatchString(token) || len(token) > 8192 {
			return fmt.Errorf("%w: connector response rejected", ErrCredentials)
		}
		if dpopJKT != jkt {
			return fmt.Errorf("%w: connector DPoP thumbprint mismatch", ErrCredentials)
		}
		if rec.Has("connector_hostname") {
			old, ok := rec.Str("connector_hostname")
			// The only accepted change is the centre moving this node from
			// its n<cc><hex> name to its own ows<hex> name.
			if !ok || (old != hostname && !HostnameMove(old, hostname, t.ConnectorZone)) {
				return fmt.Errorf("%w: connector hostname changed", ErrCredentials)
			}
		}
		rec.Set("connector_hostname", hostname)
		if err := t.Credentials.Write(rec); err != nil {
			return err
		}
		bundle = &ConnectorBundle{InstanceID: instanceID, Hostname: hostname,
			TunnelID: tunnelID, Token: token, DPoPJKT: dpopJKT, fetch: fc}
		return nil
	})
	return bundle, err
}

// HeartbeatClient ports agent_transport.heartbeat_client: the transport
// itself is the HeartbeatSender, so rotation inside send() is preserved.
func (t *AgentTransport) HeartbeatClient(trust *licensing.ReceiptTrust, journal licensing.JournalStore) (*licensing.HeartbeatClient, error) {
	return licensing.NewHeartbeatClient(t.Credentials.Binding, trust, journal,
		t, t.Headers, t.Enabled, t.Credentials.Clock, nil)
}

// Rotation outcomes (#26 F1 S3). ready / still_ambiguous / failed /
// not_rotating are the contract §4 port 2 closed set; not_due, busy,
// discarded and legacy_uncovered are scheduler-facing refinements that
// never write a grant.
const (
	RotationReady       = "ready"
	RotationAmbiguous   = "still_ambiguous"
	RotationFailed      = "failed"
	RotationNotRotating = "not_rotating"
	RotationNotDue      = "not_due"
	RotationBusy        = "busy"
	RotationDiscarded   = "discarded"
	RotationLegacy      = "legacy_uncovered"
	// RotationDisabled: the transport runs with DisableRotation
	// (--no-rotate); the record was not read under the lock or touched.
	RotationDisabled = "disabled"
)

// RotationOutcome is ReconcileRotation's result. NextAt is the persisted
// next attempt time (agent seconds) for still_ambiguous / not_due.
type RotationOutcome struct {
	State  string
	Code   string
	NextAt int64
	Err    error
}

var errRotationWireBudget = fmt.Errorf("%w: rotation wire budget exhausted", ErrCredentials)

// ReconcileRotation is contract port 2: run the due rotation attempt, if
// any, for a rotating record that carries a rotation record. A record
// that is not rotating, or a legacy rotating record without rot, is
// never touched (the legacy case stays run_recover). The unlocked
// pre-read only decides whether to take the lock; every decision that
// leads to a POST or a write is re-made under the lock.
func (t *AgentTransport) ReconcileRotation(ctx context.Context) (RotationOutcome, error) {
	if err := t.Gate(); err != nil {
		return RotationOutcome{}, err
	}
	if t.DisableRotation {
		return RotationOutcome{State: RotationDisabled}, nil
	}
	peek := func(rec *Record) (RotationOutcome, *Rotation, bool, error) {
		phase, _ := rec.Str("phase")
		if phase != "rotating" {
			return RotationOutcome{State: RotationNotRotating}, nil, true, nil
		}
		rot, present, err := RotationOf(rec)
		if err != nil {
			return RotationOutcome{}, nil, true, err
		}
		if !present {
			return RotationOutcome{State: RotationLegacy}, nil, true, nil
		}
		if rot.Failed != "" {
			return RotationOutcome{State: RotationFailed, Code: rot.Failed}, rot, true, nil
		}
		now := int64(t.Credentials.Clock())
		if now < rot.NextAt && now < rot.Deadline {
			return RotationOutcome{State: RotationNotDue, NextAt: rot.NextAt}, rot, true, nil
		}
		return RotationOutcome{}, rot, false, nil
	}
	rec, err := t.Credentials.Read()
	if err != nil {
		return RotationOutcome{}, err
	}
	if out, _, done, err := peek(rec); done || err != nil {
		return out, err
	}
	var out RotationOutcome
	err = t.Credentials.Locked(func() error {
		rec, err := t.Credentials.Read()
		if err != nil {
			return err
		}
		o, _, done, err := peek(rec)
		if err != nil {
			return err
		}
		if done {
			out = o
			return nil
		}
		out, _ = t.rotationAttemptLocked(ctx, rec)
		return nil
	})
	if err != nil && IsLockHeld(err) {
		return RotationOutcome{State: RotationBusy}, nil
	}
	return out, err
}

func (t *AgentTransport) rotationContext(ctx context.Context, seconds int64) (context.Context, context.CancelFunc) {
	if t.RotationContext != nil {
		return t.RotationContext(ctx, seconds)
	}
	return context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
}

// rotationAttemptLocked runs one logical refresh attempt for the rotating
// record rec (caller holds the credential lock). Order (R1.2, R2.2):
// window/budget checks on the persisted counters; the attempt counter and
// next_at are written durably BEFORE the POST; the total time of the
// attempt (both wire posts) is min(15, deadline-now-1) and an attempt
// with less than 2s is not started; every wire POST is counted and
// persisted before it is sent. A 200 is adopted only after re-reading the
// record under the lock (same rot.id, rotating, not failed,
// now < deadline) and the new grant, phase=ready and the cleared rot are
// one write. On ready the adopted record is returned.
func (t *AgentTransport) rotationAttemptLocked(ctx context.Context, rec *Record) (RotationOutcome, *Record) {
	rot, present, err := RotationOf(rec)
	if err != nil || !present {
		if err == nil {
			err = fmt.Errorf("%w: rotation record required", ErrCredentials)
		}
		return RotationOutcome{State: RotationAmbiguous, Err: err}, nil
	}
	fail := func(target *Record, r *Rotation, code string, cause error) (RotationOutcome, *Record) {
		r.Failed = code
		target.Set("rot", r.record())
		if err := t.Credentials.Write(target); err != nil {
			return RotationOutcome{State: RotationAmbiguous, Err: err}, nil
		}
		if cause == nil {
			cause = fmt.Errorf("%w: token rotation failed: %s", ErrCredentials, code)
		}
		return RotationOutcome{State: RotationFailed, Code: code, Err: cause}, nil
	}
	nowF := t.Credentials.Clock()
	now := int64(nowF)
	if now >= rot.Deadline || rot.MintAttempts >= RotationMintBudget || rot.WirePosts >= RotationWireBudget {
		return fail(rec, rot, RotationFailWindowClosed, nil)
	}
	// The remaining cap is computed at the Clock's real float64-seconds
	// precision (truncating now first would round the budget up). The 2s
	// floor is checked on that exact value; only then is the cap converted
	// to whole seconds conservatively (floor, never up).
	remaining := float64(rot.Deadline) - nowF - RotationEpsilonSeconds
	if remaining > RotationAttemptMaxSeconds {
		remaining = RotationAttemptMaxSeconds
	}
	if !(remaining >= RotationMinAttemptSeconds) {
		return fail(rec, rot, RotationFailWindowClosed, nil)
	}
	budget := int64(math.Floor(remaining))
	rot.MintAttempts++
	if rot.MintAttempts < RotationMintBudget {
		rot.NextAt = rot.StartedAt + RotationOffsets[rot.MintAttempts]
	} else {
		rot.NextAt = rot.Deadline
	}
	rec.Set("rot", rot.record())
	if err := t.Credentials.Write(rec); err != nil {
		return RotationOutcome{State: RotationAmbiguous, Err: err}, nil
	}
	refresh, _ := rec.Str("refresh")
	tokenPayload := NewRecord()
	tokenPayload.Set("grant_type", "refresh_token")
	tokenPayload.Set("refresh_token", refresh)
	tokenPayload.Set("client_id", identity.RenamedInstanceClientID)
	tokenPayload.Set("rotation_id", rot.ID)
	attemptWire := 0
	beforePost := func() error {
		if attemptWire >= RotationWirePerAttempt || rot.WirePosts >= RotationWireBudget {
			return errRotationWireBudget
		}
		attemptWire++
		rot.WirePosts++
		rec.Set("rot", rot.record())
		return t.Credentials.Write(rec)
	}
	reqCtx, cancel := t.rotationContext(ctx, budget)
	value, reqErr := t.request(reqCtx, rec, licensing.TokenPath, tokenPayload, nil, beforePost)
	cancel()
	if reqErr != nil {
		var se *StatusError
		if errors.As(reqErr, &se) {
			switch {
			case se.Status == 400 && se.Code == "invalid_grant":
				return fail(rec, rot, RotationFailInvalidGrant, reqErr)
			case isNodeRemovedSignal(reqErr):
				// The centre's explicit removal: terminal
				// (noderemoved.go). The rot record is marked failed
				// first, then the record is moved aside.
				out, _ := fail(rec, rot, RotationFailRevoked, reqErr)
				if out.State != RotationFailed {
					return out, nil
				}
				if err := t.Credentials.removeNodeLocked(NodeRemovedCode); !errors.Is(err, ErrNodeRemoved) {
					return RotationOutcome{State: RotationFailed, Code: RotationFailRevoked, Err: err}, nil
				}
				return RotationOutcome{State: RotationFailed, Code: NodeRemovedCode, Err: ErrNodeRemoved}, nil
			case isInactive(reqErr):
				// license_inactive, device_revoked, device_expired
				// (1.0.25): a retryable lock, never a removal. No
				// further mint in this window; once it closes the
				// rotation resolve retries the same chain point (and
				// rotation_id) with its capped backoff.
				rot.NextAt = rot.Deadline
				rec.Set("rot", rot.record())
				if err := t.Credentials.Write(rec); err != nil {
					return RotationOutcome{State: RotationAmbiguous, Err: err}, nil
				}
				return RotationOutcome{State: RotationAmbiguous, Code: se.Code, NextAt: rot.Deadline, Err: reqErr}, nil
			case se.Status == 403 && se.Code == "binding_changed":
				return fail(rec, rot, RotationFailBinding, reqErr)
			}
		}
		// Timeout, lost response, nonce exhaustion, any other status:
		// the outcome is unknown; the next scheduled attempt reconciles
		// with the same rotation_id. Never ready, never a new key.
		return RotationOutcome{State: RotationAmbiguous, NextAt: rot.NextAt, Err: reqErr}, nil
	}
	valueRec, ok := value.(*Record)
	if !ok {
		return RotationOutcome{State: RotationAmbiguous, NextAt: rot.NextAt,
			Err: fmt.Errorf("%w: token response shape required", ErrCredentials)}, nil
	}
	// Adoption recheck (R2.2 rule 3), inside the lock the caller holds.
	fresh, err := t.Credentials.Read()
	if err != nil {
		return RotationOutcome{State: RotationDiscarded, Err: err}, nil
	}
	freshPhase, _ := fresh.Str("phase")
	freshRot, freshPresent, err := RotationOf(fresh)
	if err != nil || freshPhase != "rotating" || !freshPresent || freshRot.ID != rot.ID || freshRot.Failed != "" {
		return RotationOutcome{State: RotationDiscarded,
			Err: fmt.Errorf("%w: rotation response discarded", ErrCredentials)}, nil
	}
	if int64(t.Credentials.Clock()) >= freshRot.Deadline {
		return fail(fresh, freshRot, RotationFailWindowClosed, nil)
	}
	if err := t.Credentials.Tokens(fresh, valueRec); err != nil {
		// Tokens validates before it mutates or writes: a rejected grant
		// leaves fresh rotating, so the failure is recorded on it.
		if p, _ := fresh.Str("phase"); p == "rotating" && fresh.Has("rot") {
			return fail(fresh, freshRot, RotationFailGrantRejected, err)
		}
		return RotationOutcome{State: RotationAmbiguous, NextAt: rot.NextAt, Err: err}, nil
	}
	return RotationOutcome{State: RotationReady}, fresh
}
