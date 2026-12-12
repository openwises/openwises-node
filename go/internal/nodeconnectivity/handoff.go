// handoff.go is the shared authorization-handoff protocol package.
//
// This is where the two Python envelope implementations converge: the
// platform client (platform/app/openwises_connectivity/authorization_handoff.py,
// 87 lines) and the website server (website/instance_authorization_handoff.py,
// 131 lines) both speak PATH with the same 180-second window, the same
// envelope field set and the same poll response shapes. The Go port holds
// exactly one copy of that contract here; the website's WSGI/DB/cipher
// web layer is NOT ported in this slice (it lands with the web shell),
// only the contract both sides must agree on.
package connectivity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"openwises/platform/internal/nodelicensing"
)

// AuthorizationResultPath is the shared authorization-result endpoint
// (both Python implementations define the same PATH constant).
const AuthorizationResultPath = "/instance/v1/authorization-result"

// HandoffWindowSeconds is the 180-second envelope window both sides
// enforce (save window and code lifetime share it).
const HandoffWindowSeconds = 180

// AuthorizationResult is a validated poll response: 'pending', or
// 'approved' with the code and state the agent then exchanges.
type AuthorizationResult struct {
	Status string
	Code   string
	State  string
}

// ValidateAuthorizationResult ports AuthorizationDelivery.poll_once's
// response validation (shape only; the state equality check against the
// credential record happens in PollOnce, as in Python).
// A 'completed' status is rejected here exactly as Python rejects it:
// the client only accepts pending/approved.
func ValidateAuthorizationResult(value *Record) (*AuthorizationResult, error) {
	status, ok := value.Str("status")
	if !ok {
		return nil, fmt.Errorf("%w: authorization result status required", ErrCredentials)
	}
	if len(value.Keys()) == 1 && status == "pending" {
		return &AuthorizationResult{Status: "pending"}, nil
	}
	if len(value.Keys()) != 3 {
		return nil, fmt.Errorf("%w: authorization result shape required", ErrCredentials)
	}
	code, okCode := value.Str("code")
	state, okState := value.Str("state")
	if !okCode || !okState || status != "approved" ||
		!codePattern.MatchString(code) || !isASCII(state) {
		return nil, fmt.Errorf("%w: approved authorization result required", ErrCredentials)
	}
	return &AuthorizationResult{Status: "approved", Code: code, State: state}, nil
}

// AuthorizationDelivery ports authorization_handoff.AuthorizationDelivery.
type AuthorizationDelivery struct {
	Transport *AgentTransport
}

// PollOnce ports AuthorizationDelivery.poll_once: a 'ready' record
// short-circuits to 'connected'; a 'pending' record polls once; an
// approved result is completed OUTSIDE the credential lock (complete()
// reacquires it), and the exchange ambiguity rules then apply.
func (d *AuthorizationDelivery) PollOnce(ctx context.Context) (string, error) {
	if err := d.Transport.Gate(); err != nil {
		return "", err
	}
	var status, code, state string
	err := d.Transport.Credentials.Locked(func() error {
		rec, err := d.Transport.Credentials.Read()
		if err != nil {
			return err
		}
		phase, _ := rec.Str("phase")
		if phase == "ready" {
			status = "connected"
			return nil
		}
		if phase != "pending" {
			return fmt.Errorf("%w: pending enrollment required", ErrCredentials)
		}
		requestID, ok := rec.Str("request_id")
		if !ok || requestID == "" {
			return fmt.Errorf("%w: pending enrollment request required", ErrCredentials)
		}
		payload := map[string]any{"request_id": requestID}
		value, err := d.Transport.Request(ctx, rec, AuthorizationResultPath, payload, nil)
		if err != nil {
			return err
		}
		valueRec, ok := value.(*Record)
		if !ok {
			return fmt.Errorf("%w: authorization result shape required", ErrCredentials)
		}
		result, err := ValidateAuthorizationResult(valueRec)
		if err != nil {
			return err
		}
		if result.Status == "pending" {
			status = "pending"
			return nil
		}
		recState, _ := rec.Str("state")
		if !subtleEqual(recState, result.State) {
			return fmt.Errorf("%w: authorization state mismatch", ErrCredentials)
		}
		code, state = result.Code, result.State
		return nil
	})
	if err != nil {
		return "", err
	}
	switch status {
	case "connected", "pending":
		return status, nil
	}
	if err := d.Transport.Complete(ctx, code, state); err != nil {
		return "", err
	}
	return "connected", nil
}

// HandoffEnvelope is the server-side envelope payload contract
// (website save_approved's payload dict): exactly these nine fields.
type HandoffEnvelope struct {
	RequestID  string
	DeviceID   string
	OwnerID    string
	InstanceID string
	JKT        string
	Code       string
	State      string
	Challenge  string
	ExpiresAt  int64
}

// ParseHandoffEnvelope validates a decrypted envelope payload: the exact
// nine-field set, eight strings and an integer expires_at.
func ParseHandoffEnvelope(value *Record) (*HandoffEnvelope, error) {
	if len(value.Keys()) != 9 {
		return nil, fmt.Errorf("handoff envelope field set required")
	}
	get := func(k string) (string, bool) { return value.Str(k) }
	expiresAt, okExp := value.Int("expires_at")
	requestID, ok1 := get("request_id")
	deviceID, ok2 := get("device_id")
	ownerID, ok3 := get("owner_id")
	instanceID, ok4 := get("instance_id")
	jkt, ok5 := get("jkt")
	code, ok6 := get("code")
	state, ok7 := get("state")
	challenge, ok8 := get("challenge")
	if !okExp || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 {
		return nil, fmt.Errorf("handoff envelope field types required")
	}
	return &HandoffEnvelope{
		RequestID: requestID, DeviceID: deviceID, OwnerID: ownerID,
		InstanceID: instanceID, JKT: jkt, Code: code, State: state,
		Challenge: challenge, ExpiresAt: expiresAt,
	}, nil
}

// SaveWindowOK ports save_approved's enrollment window: the enrollment
// row must satisfy 0 <= now-used_at <= 180. (At exactly +180 the fixture
// still fails, but on the desktop code's own expiry, not this window;
// the two checks are separate and both must pass.)
func SaveWindowOK(usedAt, now int64) bool {
	age := now - usedAt
	return age >= 0 && age <= HandoffWindowSeconds
}

// ErrHandoffMethod and ErrHandoffRequest are the server route's error
// classes: 405 method_not_allowed vs 400 invalid_request. They are
// deliberately distinct from ErrCredentials (this is the server side).
var (
	ErrHandoffMethod  = errors.New("method_not_allowed")
	ErrHandoffRequest = errors.New("invalid_request")
)

var contentLengthPattern = regexp.MustCompile(`^[0-9]{1,4}$`)

// AuthorizationRouteRequest carries the WSGI fields HandoffRoutes
// gates on, before any credential or proof work.
type AuthorizationRouteRequest struct {
	Method        string
	QueryString   string
	Cookie        string
	Origin        string
	ContentType   string
	ContentLength string
	Body          []byte
	DPoPHeader    string
}

// ValidateAuthorizationRouteRequest ports HandoffRoutes' request gates
// and returns the request_id. The website's WSGI binding itself lands
// with the web shell; this pure validator is shared now.
func ValidateAuthorizationRouteRequest(r AuthorizationRouteRequest) (string, error) {
	if r.Method != "POST" {
		return "", ErrHandoffMethod
	}
	if r.QueryString != "" || r.Cookie != "" || r.Origin != "" ||
		strings.Split(r.ContentType, ";")[0] != "application/json" ||
		!contentLengthPattern.MatchString(r.ContentLength) {
		return "", ErrHandoffRequest
	}
	size := 0
	for i := 0; i < len(r.ContentLength); i++ {
		size = size*10 + int(r.ContentLength[i]-'0')
	}
	if size <= 0 || size > 1024 || len(r.Body) != size {
		return "", ErrHandoffRequest
	}
	parsed, err := ParseOrderedJSON(r.Body)
	if err != nil {
		return "", ErrHandoffRequest
	}
	body, ok := parsed.(*Record)
	if !ok || len(body.Keys()) != 1 {
		return "", ErrHandoffRequest
	}
	requestID, ok := body.Str("request_id")
	if !ok {
		return "", ErrHandoffRequest
	}
	if len(r.DPoPHeader) == 0 || len(r.DPoPHeader) > 8192 {
		return "", ErrHandoffRequest
	}
	return requestID, nil
}

// LoadConfigFile ports the two CLIs' shared config parsing: a private
// file (agent_credentials._open gates), at most 16384 bytes, strict
// ordered JSON, required keys {origin, site_id, binding, receipt_keys}
// and no key outside required ∪ allowed. Note the handoff CLI's
// _json(b64(raw)) round-trip is the identity on plain JSON text: the
// file is plain JSON, parsed strictly, in both CLIs.
func LoadConfigFile(path string, allowed map[string]bool) (*Record, error) {
	f, err := OpenPrivateFile(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(raw) > 16384 {
		return nil, fmt.Errorf("%w: config file too large", ErrCredentials)
	}
	parsed, err := ParseOrderedJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	config, ok := parsed.(*Record)
	if !ok {
		return nil, fmt.Errorf("%w: config must be an object", ErrCredentials)
	}
	required := []string{"origin", "site_id", "binding", "receipt_keys"}
	for _, k := range required {
		if !config.Has(k) {
			return nil, fmt.Errorf("%w: config key %s required", ErrCredentials, k)
		}
	}
	for _, k := range config.Keys() {
		known := false
		for _, r := range required {
			if k == r {
				known = true
			}
		}
		if !known && !allowed[k] {
			return nil, fmt.Errorf("%w: unknown config key %s", ErrCredentials, k)
		}
	}
	return config, nil
}

// BindingFromRecord ports Binding(**config['binding']): exactly the four
// binding fields, all strings.
func BindingFromRecord(value any) (*licensing.Binding, error) {
	rec, ok := value.(*Record)
	if !ok || len(rec.Keys()) != 4 {
		return nil, fmt.Errorf("%w: binding shape required", ErrCredentials)
	}
	owner, ok1 := rec.Str("owner_id")
	order, ok2 := rec.Str("order_id")
	license, ok3 := rec.Str("license_id")
	instance, ok4 := rec.Str("instance_id")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return nil, fmt.Errorf("%w: binding fields required", ErrCredentials)
	}
	return &licensing.Binding{OwnerID: owner, OrderID: order,
		LicenseID: license, InstanceID: instance}, nil
}

// RunAuthorizationConnect ports authorization_handoff.main's --apply flow
// (minus argparse and config loading, which the future cmd wiring owns):
// begin, print the owner-confirmation URI, then poll every pollInterval
// until connected or the timeout fires. Any failure prints the fixed
// error object and returns exit code 1, never logging code or tokens.
func RunAuthorizationConnect(ctx context.Context, transport *AgentTransport, delivery *AuthorizationDelivery, out io.Writer, pollInterval, timeout time.Duration) int {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pending, err := transport.Begin(ctx)
	if err != nil {
		writeConnectError(out)
		return 1
	}
	uri := transport.Origin + "/instances/v1/onboarding/authorize?request_id=" + pending.RequestID
	writeOrderedJSON(out, [2]any{"state", "owner_confirmation_required"},
		[2]any{"verification_uri", uri})
	return pollUntilConnected(ctx, delivery.PollOnce, out, pollInterval)
}

// pollUntilConnected polls until connected, a definitive error or ctx
// ends. A transient failure (IsTransient: a dropped connection on a slow
// link, a platform 5xx) is retried at the next tick: before 1.0.14 one
// such poll ended the install with "not confirmed in time" well inside
// the owner's 3 minutes.
func pollUntilConnected(ctx context.Context, poll func(context.Context) (string, error), out io.Writer, pollInterval time.Duration) int {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		result, err := poll(ctx)
		if err != nil && (!IsTransient(err) || ctx.Err() != nil) {
			writeConnectError(out)
			return 1
		}
		if err == nil && result == "connected" {
			writeOrderedJSON(out, [2]any{"state", result},
				[2]any{"code_or_tokens_logged", false})
			return 0
		}
		select {
		case <-ctx.Done():
			writeConnectError(out)
			return 1
		case <-ticker.C:
		}
	}
}

// writeOrderedJSON writes a JSON object in the caller's pair order
// (Python json.dumps preserves insertion order; Go's map marshal sorts
// keys, which would reorder the error object). Values are strings or
// bools; strings are escaped with the Python-compatible escaper.
func writeOrderedJSON(out io.Writer, pairs ...[2]any) {
	var sb strings.Builder
	sb.WriteByte('{')
	for i, p := range pairs {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(pyJSONString(p[0].(string)))
		sb.WriteByte(':')
		switch v := p[1].(type) {
		case string:
			sb.WriteString(pyJSONString(v))
		case bool:
			if v {
				sb.WriteString("true")
			} else {
				sb.WriteString("false")
			}
		default:
			sb.WriteString(fmt.Sprint(v))
		}
	}
	sb.WriteByte('}')
	sb.WriteByte('\n')
	io.WriteString(out, sb.String())
}

func writeConnectError(out io.Writer) {
	writeOrderedJSON(out,
		[2]any{"error", "owner_confirmation_or_registration_required"},
		[2]any{"credentials_logged", false})
}
