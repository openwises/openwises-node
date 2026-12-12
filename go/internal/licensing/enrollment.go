// enrollment.go is a behavior-equivalent Go port of
// platform/app/openwises_licensing/enrollment.py (227 lines).
//
// Instance-consent/DPoP server contract built on the shared grant store
// and DPoP core in internal/identity. No router or runtime initializer:
// the service is inert unless a caller constructs it with trusted
// adapters and explicitly enables it, exactly as in Python.
//
// Port notes: Python's load_binding receives the raw sqlite connection;
// the Go adapter receives *identity.Conn, which satisfies the rowQuerier
// shape Authority.Load consumes, so adapters compose inside the same
// transaction. Pairing/Proof errors keep their identity-package types and
// codes across the boundary.
package licensing

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"unicode/utf8"

	"openwises/platform/internal/identity"
)

// EnrollPath is enrollment.ENROLL_PATH.
const EnrollPath = "/instance/v1/enroll"

// TokenPath is enrollment.TOKEN_PATH.
const TokenPath = "/instance/v1/token"

// EnrollmentSchema is enrollment.SCHEMA, verbatim: the pending-consent
// table and the durable instance registration table.
const EnrollmentSchema = `
CREATE TABLE IF NOT EXISTS instance_enrollments(
 request_id TEXT PRIMARY KEY,issuer TEXT NOT NULL,site_id TEXT NOT NULL,
 instance_id TEXT NOT NULL,parameters TEXT NOT NULL,expires_at INTEGER NOT NULL,used_at INTEGER);
CREATE TABLE IF NOT EXISTS instance_registrations(
 issuer TEXT NOT NULL,site_id TEXT NOT NULL,instance_id TEXT NOT NULL,device_id TEXT UNIQUE NOT NULL,
 owner_id TEXT NOT NULL,order_id TEXT NOT NULL,license_id TEXT NOT NULL,
 binding_revision INTEGER NOT NULL,sequence INTEGER NOT NULL DEFAULT 0,
 last_issued_at INTEGER,last_receipt_id TEXT,
 PRIMARY KEY(issuer,site_id,instance_id));
`

// AuthoritySnapshot is a verified binding plus its authority revision,
// entitlement end and status (Python enrollment.AuthoritySnapshot, whose
// status defaults to "active" at construction sites in Python; Go callers
// set it explicitly).
type AuthoritySnapshot struct {
	Binding        Binding
	Revision       int64
	EntitlementEnd int64
	Status         string
}

// NonceContext ports enrollment.nonce_context: the DPoP nonce domain
// separator binding a grant store origin, site and client together.
// (Python json.dumps with compact separators; origins/client IDs are ASCII
// in practice, matching Go's encoding here.)
func NonceContext(origin, siteID, clientID string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode([]string{origin, siteID, clientID})
	return "instance-license:" + string(bytes.TrimRight(buf.Bytes(), "\n"))
}

// LoadSessionFunc loads the server-side session for an owner handle;
// a nil session (with nil error) fails the session-shape checks.
type LoadSessionFunc func(handle string) (map[string]any, error)

// LoadBindingFunc loads the verified authority snapshot for an instance
// inside the caller's transaction; a nil snapshot fails verification.
type LoadBindingFunc func(c *identity.Conn, instanceID string) (*AuthoritySnapshot, error)

// SignerFunc mints a signed license receipt for a heartbeat.
type SignerFunc func(binding Binding, now, revision, entitlementEnd, sequence int64, challengeID string) (string, error)

// InstanceService is enrollment.InstanceService: the consent/DPoP server
// contract for instance enrollment, token exchange/refresh and receipt
// heartbeats.
type InstanceService struct {
	Store       *identity.Store
	Nonces      *identity.Nonces
	LoadSession LoadSessionFunc
	LoadBinding LoadBindingFunc
	Signer      SignerFunc
	Trust       *ReceiptTrust
	Enabled     bool

	// AuthFailure (issue #31), when set, is told about each credential
	// refusal on the token, heartbeat or self-recovery path that is
	// attributable to an instance: the request's DPoP key is the key
	// of a device registered for that instance. It runs after the
	// request's transaction settled; nil (the default) records nothing.
	AuthFailure func(instanceID, code string)
	// OwnerGate (-14b) refuses enrolment for a banned owner; nil = none.
	OwnerGate func(owner string) error
}

// InstanceServiceConfig carries NewInstanceService's injected adapters
// (Python's keyword-only constructor arguments).
type InstanceServiceConfig struct {
	Store       *identity.Store
	Nonces      *identity.Nonces
	LoadSession LoadSessionFunc
	LoadBinding LoadBindingFunc
	Signer      SignerFunc
	Trust       *ReceiptTrust
	Enabled     bool
}

// NewInstanceService validates the composition in Python's order: a
// consent-gated instance-profile store, a nonce context bound to that
// store, a receipt trust pinned to the store origin, and callable
// adapters.
func NewInstanceService(cfg InstanceServiceConfig) (*InstanceService, error) {
	if cfg.Store == nil || cfg.Store.Profile() != identity.InstanceProfile ||
		!cfg.Store.RequireSiteConsent {
		return nil, errors.New("Consent-gated instance profile required")
	}
	if cfg.Nonces == nil ||
		cfg.Nonces.SiteID != NonceContext(cfg.Store.Origin, cfg.Store.SiteID, identity.InstanceClientID) {
		return nil, errors.New("Instance nonce context required")
	}
	if cfg.Trust == nil || cfg.Trust.Issuer != cfg.Store.Origin {
		return nil, errors.New("Pinned authority required")
	}
	if cfg.LoadSession == nil || cfg.LoadBinding == nil || cfg.Signer == nil {
		return nil, errors.New("Trusted adapters required")
	}
	service := &InstanceService{
		Store: cfg.Store, Nonces: cfg.Nonces, LoadSession: cfg.LoadSession,
		LoadBinding: cfg.LoadBinding, Signer: cfg.Signer, Trust: cfg.Trust,
		Enabled: cfg.Enabled,
	}
	// #26 F1: the store's rotation-op gate resolves bindings through
	// this service's verified authority snapshot.
	cfg.Store.RotationAuthority = service.rotationAuthority
	return service, nil
}

// Initialize creates the grant schema (via the store) and the enrollment
// schema. Explicit isolated setup only, not an enable flag or production
// migration.
func (s *InstanceService) Initialize() error {
	if err := s.Store.Initialize(); err != nil {
		return err
	}
	return s.Store.WithConn(func(c *identity.Conn) error {
		return c.ExecuteScript(EnrollmentSchema)
	})
}

// Gate hides the whole contract while the service is disabled.
func (s *InstanceService) Gate() error {
	if !s.Enabled {
		return identity.NewPairingError("not_found", 404)
	}
	return nil
}

// NonceFor answers a verified proof's use_dpop_nonce challenge with a
// fresh server nonce for its device thumbprint.
func (s *InstanceService) NonceFor(proofErr error) (string, error) {
	if err := s.Gate(); err != nil {
		return "", err
	}
	pe, ok := proofErr.(*identity.ProofError)
	if !ok || pe.Code != "use_dpop_nonce" {
		return "", identity.NewPairingError("invalid_request", 400)
	}
	return s.Nonces.Issue(pe.Thumbprint, s.Store.Now())
}

// proof rate-limits, then verifies a DPoP proof for one POST endpoint of
// this contract.
func (s *InstanceService) proof(rawProof, path string, access *string, kind, peer string) (*identity.Proof, error) {
	if err := s.Gate(); err != nil {
		return nil, err
	}
	if err := s.Store.Limit(kind, peer); err != nil {
		return nil, err
	}
	return identity.Verify(rawProof, "POST", s.Store.Origin+path, s.Store.Now(), s.Nonces, access)
}

// BeginResult is the dict returned by InstanceService.Begin.
type BeginResult struct {
	RequestID string
	ExpiresAt int64
}

var beginAllowedKeys = map[string]bool{
	"client_id": true, "redirect_uri": true, "code_challenge_method": true,
	"code_challenge": true, "state": true, "dpop_jkt": true, "scope": true,
}

// storedParameters is the JSON document Begin stores and Confirm reads
// back (the dict returned by desktop authorization_parameters).
type storedParameters struct {
	ClientID    string   `json:"client_id"`
	RedirectURI string   `json:"redirect_uri"`
	State       string   `json:"state"`
	Challenge   string   `json:"challenge"`
	DPoPJKT     string   `json:"dpop_jkt"`
	Scopes      []string `json:"scopes"`
}

// Begin starts an enrollment: validate the authorization parameters,
// verify the instance's DPoP proof against them, reserve the proof, and
// record a short-lived pending consent request.
func (s *InstanceService) Begin(instanceID string, parameters map[string]any, rawProof string, peer string) (*BeginResult, error) {
	if err := s.Gate(); err != nil {
		return nil, err
	}
	if instanceID == "" || utf8.RuneCountInString(instanceID) > 200 {
		return nil, identity.NewPairingError("invalid_request", 400)
	}
	for key := range parameters {
		if !beginAllowedKeys[key] {
			return nil, identity.NewPairingError("invalid_request", 400)
		}
	}
	params, err := identity.AuthorizationParameters(parameters, identity.InstanceProfile)
	if err != nil {
		return nil, err
	}
	proof, err := s.proof(rawProof, EnrollPath, nil, "authorize", peer)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(params.DPoPJKT), []byte(proof.Thumbprint)) != 1 {
		return nil, identity.NewPairingError("invalid_dpop_proof", 400)
	}
	if err := s.Store.ReserveProof(proof); err != nil {
		return nil, err
	}
	requestID := identity.NewUUIDString()
	now := s.Store.Now()
	stored, err := json.Marshal(storedParameters{
		ClientID: params.ClientID, RedirectURI: params.RedirectURI,
		State: params.State, Challenge: params.Challenge,
		DPoPJKT: params.DPoPJKT, Scopes: params.Scopes,
	})
	if err != nil {
		return nil, err
	}
	err = s.Store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		if err := s.Store.RequireSiteAllowed(c); err != nil {
			return err
		}
		if _, err := c.Exec("DELETE FROM instance_enrollments WHERE expires_at<=?", now); err != nil {
			return err
		}
		_, err := c.Exec("INSERT INTO instance_enrollments VALUES(?,?,?,?,?,?,NULL)",
			requestID, s.Store.Origin, s.Store.SiteID, instanceID, string(stored), now+identity.CodeTTL)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &BeginResult{RequestID: requestID, ExpiresAt: now + identity.CodeTTL}, nil
}

// sessionInt reads a session value that Python would require to be of
// exact type int (bool excluded).
func sessionInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		if !integerSyntax.MatchString(n.String()) {
			return 0, false
		}
		parsed, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return parsed, true
	}
	return 0, false
}

func asciiShortString(v any, maxLen int) (string, bool) {
	text, ok := v.(string)
	if !ok || text == "" || utf8.RuneCountInString(text) > maxLen || !isASCII(text) {
		return "", false
	}
	return text, true
}

// Owner authenticates an owner browser session for consent actions:
// same-origin handle, CSRF match, recent identity auth, then the
// authorize rate limit. Every shape failure is access_denied.
func (s *InstanceService) Owner(handle, origin, csrf string) (string, error) {
	if err := s.Gate(); err != nil {
		return "", err
	}
	denied := func() (string, error) {
		return "", identity.NewPairingError("access_denied", 403)
	}
	if origin != s.Store.Origin || handle == "" || utf8.RuneCountInString(handle) > 256 {
		return denied()
	}
	session, err := s.LoadSession(handle)
	if err != nil {
		return "", err
	}
	now := s.Store.Now()
	uid, uidOK := asciiShortString(session["uid"], 200)
	authAt, authOK := sessionInt(session["auth_at"])
	csrfSession, csrfOK := asciiShortString(session["csrf"], 256)
	_, givenOK := asciiShortString(csrf, 256)
	if session == nil || !uidOK || !authOK || authAt < 0 || authAt > now ||
		!csrfOK || !givenOK || subtle.ConstantTimeCompare([]byte(csrf), []byte(csrfSession)) != 1 {
		return denied()
	}
	if err := identity.RequireRecentIdentityAuth(session, now, 300); err != nil {
		return "", identity.NewPairingError("recent_auth_required", 403)
	}
	if err := s.Store.Limit("authorize", "owner:"+uid); err != nil {
		return "", err
	}
	return uid, nil
}

// snapshot loads and verifies the authority snapshot for an instance.
// (Python also re-checks that revision/entitlement_end are ints; the Go
// snapshot's int64 fields make that check structural.)
func (s *InstanceService) snapshot(c *identity.Conn, instanceID string, now int64, requireActive bool) (*AuthoritySnapshot, error) {
	value, err := s.LoadBinding(c, instanceID)
	if err != nil {
		return nil, err
	}
	if value == nil || !ValidBinding(&value.Binding) || value.Binding.InstanceID != instanceID {
		return nil, identity.NewPairingError("binding_not_verified", 403)
	}
	if requireActive && (value.Status != "active" || now >= value.EntitlementEnd) {
		return nil, identity.NewPairingError("license_inactive", 403)
	}
	return value, nil
}

func (s *InstanceService) enrollmentRow(c *identity.Conn, requestID string) (*identity.Row, error) {
	return c.QueryRow("SELECT * FROM instance_enrollments WHERE request_id=? AND issuer=? AND site_id=?",
		requestID, s.Store.Origin, s.Store.SiteID)
}

func liveEnrollment(row *identity.Row, now int64) bool {
	return row != nil && row.Null("used_at") && now < row.Int("expires_at")
}

func requireBindingOwner(binding Binding, owner string) error {
	if err := binding.RequireOwner(owner); err != nil {
		if errors.Is(err, ErrPermission) {
			return identity.NewPairingError("access_denied", 403)
		}
		return err
	}
	return nil
}

// PreviewResult is the dict returned by InstanceService.Preview.
type PreviewResult struct {
	InstanceID     string
	OrderID        string
	LicenseID      string
	EntitlementEnd int64
	RequestID      string
	ExpiresAt      int64
}

// Preview shows the verified binding a pending consent request would
// authorize, without consuming anything.
func (s *InstanceService) Preview(handle, origin, csrf, requestID string) (*PreviewResult, error) {
	owner, err := s.Owner(handle, origin, csrf)
	if err != nil {
		return nil, err
	}
	now := s.Store.Now()
	if !identity.CanonicalUUID(requestID) {
		return nil, identity.NewPairingError("invalid_request", 400)
	}
	var result *PreviewResult
	err = s.Store.WithConn(func(c *identity.Conn) error {
		row, err := s.enrollmentRow(c, requestID)
		if err != nil {
			return err
		}
		if !liveEnrollment(row, now) {
			return identity.NewPairingError("invalid_grant", 400)
		}
		snapshot, err := s.snapshot(c, row.Str("instance_id"), now, true)
		if err != nil {
			return err
		}
		if err := requireBindingOwner(snapshot.Binding, owner); err != nil {
			return err
		}
		result = &PreviewResult{
			InstanceID: snapshot.Binding.InstanceID, OrderID: snapshot.Binding.OrderID,
			LicenseID: snapshot.Binding.LicenseID, EntitlementEnd: snapshot.EntitlementEnd,
			RequestID: requestID, ExpiresAt: row.Int("expires_at"),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Confirm consumes a pending consent request: issue the instance grant
// inside the same transaction and record the durable registration.
func (s *InstanceService) Confirm(handle, origin, csrf, requestID string) (*identity.IssueResult, error) {
	owner, err := s.Owner(handle, origin, csrf)
	if err != nil {
		return nil, err
	}
	return s.ConfirmFor(owner, requestID)
}

// ConfirmFor is the approve step of Confirm for an owner the caller has
// already established: the owner's signed-in POST (Confirm) and the
// centre-side 「自动确认」 (-14b, hubroutes autoConfirm) both end here.
// The binding's owner must be owner, exactly as for the POST.
func (s *InstanceService) ConfirmFor(owner, requestID string) (*identity.IssueResult, error) {
	if err := s.Gate(); err != nil {
		return nil, err
	}
	if owner == "" || (s.OwnerGate != nil && s.OwnerGate(owner) != nil) {
		return nil, identity.NewPairingError("access_denied", 403)
	}
	now := s.Store.Now()
	if !identity.CanonicalUUID(requestID) {
		return nil, identity.NewPairingError("invalid_request", 400)
	}
	var result *identity.IssueResult
	err := s.Store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		row, err := s.enrollmentRow(c, requestID)
		if err != nil {
			return err
		}
		if !liveEnrollment(row, now) {
			return identity.NewPairingError("invalid_grant", 400)
		}
		snapshot, err := s.snapshot(c, row.Str("instance_id"), now, true)
		if err != nil {
			return err
		}
		if err := requireBindingOwner(snapshot.Binding, owner); err != nil {
			return err
		}
		bound, err := c.QueryRow("SELECT 1 FROM instance_registrations WHERE issuer=? AND site_id=? AND instance_id=?",
			s.Store.Origin, s.Store.SiteID, row.Str("instance_id"))
		if err != nil {
			return err
		}
		if bound != nil {
			return identity.NewPairingError("instance_already_bound", 409)
		}
		var params storedParameters
		if err := json.Unmarshal([]byte(row.Str("parameters")), &params); err != nil {
			return err
		}
		parameters := map[string]any{
			"client_id": params.ClientID, "redirect_uri": params.RedirectURI,
			"code_challenge_method": "S256", "code_challenge": params.Challenge,
			"state": params.State, "dpop_jkt": params.DPoPJKT,
			"scope": strings.Join(params.Scopes, " "),
		}
		issued, err := s.Store.IssueInTransaction(c, owner, parameters, requestID)
		if err != nil {
			return err
		}
		b := snapshot.Binding
		if _, err := c.Exec("INSERT INTO instance_registrations(issuer,site_id,instance_id,device_id,owner_id,order_id,license_id,binding_revision) VALUES(?,?,?,?,?,?,?,?)",
			s.Store.Origin, s.Store.SiteID, b.InstanceID, issued.DeviceID,
			b.OwnerID, b.OrderID, b.LicenseID, snapshot.Revision); err != nil {
			return err
		}
		if _, err := c.Exec("UPDATE instance_enrollments SET used_at=? WHERE request_id=?", now, requestID); err != nil {
			return err
		}
		if err := s.Store.Audit(c, "instance_bound", issued.DeviceID, owner); err != nil {
			return err
		}
		result = issued
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Exchange verifies the token-endpoint proof and redeems an enrollment
// authorization code through the shared store.
func (s *InstanceService) Exchange(code, verifier, clientID, redirectURI, rawProof, peer string) (*identity.TokenResult, error) {
	proof, err := s.proof(rawProof, TokenPath, nil, "token", peer)
	if err != nil {
		return nil, err
	}
	return s.Store.Exchange(code, verifier, clientID, redirectURI, proof)
}

// Refresh rotates an instance refresh token, renewing the device lifetime
// up to the verified entitlement end. Any soft failure of the
// in-transaction refresh surfaces as invalid_grant, as in Python.
// It is exactly RefreshOp without a rotation_id (the 4ac path).
func (s *InstanceService) Refresh(refreshToken, clientID, rawProof, peer string) (*identity.TokenResult, error) {
	return s.RefreshOp(refreshToken, clientID, "", rawProof, peer)
}

// ErrRotationUnavailable is returned (as invalid_request 400, no state
// change) for an opt-in rotation request the center cannot serve: the
// private schema is absent, or the op path is not enabled in this build.
// It never falls back to the legacy refresh, so the old refresh token is
// neither consumed nor replay-revoked (#26 F1, Root GO DB boundary).
func errRotationUnavailable() error { return identity.NewPairingError("invalid_request", 400) }

// RefreshOp is the #26 F1 refresh entry. rotationID == "" is the 4ac
// legacy path, unchanged. A non-empty rotationID (already shape-checked
// by the route) opts into the rotation-op contract.
func (s *InstanceService) RefreshOp(refreshToken, clientID, rotationID, rawProof, peer string) (_ *identity.TokenResult, retErr error) {
	proof, err := s.proof(rawProof, TokenPath, nil, "token", peer)
	if err != nil {
		return nil, err
	}
	defer func() { s.noteRefusal(retErr, proof, "") }()
	if rotationID != "" {
		present, err := s.Store.RotationSchemaPresent()
		if err != nil {
			return nil, err
		}
		if !present {
			return nil, errRotationUnavailable()
		}
		return s.refreshRotation(refreshToken, clientID, rotationID, proof)
	}
	if err := s.Store.ReserveProof(proof); err != nil {
		return nil, err
	}
	now := s.Store.Now()
	var result *identity.TokenResult
	var soft *identity.PairingError
	err = s.Store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		digest, err := s.Store.Digest(refreshToken)
		if err != nil {
			return err
		}
		tokenRow, err := c.QueryRow(s.Store.SQL("SELECT device_id FROM desktop_tokens WHERE digest=? AND kind='refresh'"), digest)
		if err != nil {
			return err
		}
		var row *identity.Row
		if tokenRow != nil {
			if row, err = c.QueryRow("SELECT * FROM instance_registrations WHERE issuer=? AND site_id=? AND device_id=?",
				s.Store.Origin, s.Store.SiteID, tokenRow.Str("device_id")); err != nil {
				return err
			}
		}
		if row == nil {
			// A node removed by its owner or an administrator has a
			// revoked device and no registration: say so plainly with
			// the explicit removal code (2026-12-05: node_removed, not
			// device_revoked, which an expired device also gets), so the
			// agent sets its credentials aside and starts over.
			if tokenRow != nil && s.deviceRevoked(c, "id", tokenRow.Str("device_id")) {
				return identity.NewPairingError(NodeRemovedCode, 401)
			}
			return identity.NewPairingError("invalid_grant", 400)
		}
		snapshot, err := s.snapshot(c, row.Str("instance_id"), now, true)
		if err != nil {
			return err
		}
		b := snapshot.Binding
		if row.Str("owner_id") != b.OwnerID || row.Str("order_id") != b.OrderID ||
			row.Str("license_id") != b.LicenseID || snapshot.Revision < row.Int("binding_revision") {
			return identity.NewPairingError("binding_changed", 403)
		}
		renewUntil := now + identity.RefreshTTL
		if snapshot.EntitlementEnd < renewUntil {
			renewUntil = snapshot.EntitlementEnd
		}
		var hardErr error
		result, soft, hardErr = s.Store.RefreshInTransaction(c, refreshToken, clientID, proof, &renewUntil)
		return hardErr
	})
	if err != nil {
		return nil, err
	}
	if soft != nil {
		return nil, identity.NewPairingError("invalid_grant", 400)
	}
	return result, nil
}

// payloadInt reads a heartbeat payload value that Python would require
// to be of exact type int (bool excluded).
func payloadInt(v any) (int64, bool) { return sessionInt(v) }

// HeartbeatResult is the dict returned by InstanceService.Heartbeat.
type HeartbeatResult struct {
	SchemaVersion int
	Receipt       string
}

// Heartbeat validates one instance heartbeat and answers with a freshly
// signed, sequence-bound license receipt. The registration row is the
// replay/clock authority: sequences only move forward, receipts are
// never re-issued for the same instant, and the signer's output is
// verified against the pinned trust before it is recorded or returned.
func (s *InstanceService) Heartbeat(accessToken, rawProof string, payload map[string]any, peer string) (_ *HeartbeatResult, retErr error) {
	if err := s.Gate(); err != nil {
		return nil, err
	}
	invalid := func() error { return identity.NewPairingError("invalid_request", 400) }
	if len(payload) != 4 {
		return nil, invalid()
	}
	for _, key := range []string{"schema_version", "instance_id", "challenge_id", "last_sequence"} {
		if _, ok := payload[key]; !ok {
			return nil, invalid()
		}
	}
	schemaVersion, ok := payloadInt(payload["schema_version"])
	if !ok || schemaVersion != 1 {
		return nil, invalid()
	}
	instanceID, ok := payload["instance_id"].(string)
	if !ok || instanceID == "" || utf8.RuneCountInString(instanceID) > 200 {
		return nil, invalid()
	}
	challengeID, ok := payload["challenge_id"].(string)
	if !ok || !Identifier(challengeID) {
		return nil, invalid()
	}
	if _, ok := payloadInt(payload["last_sequence"]); !ok {
		return nil, invalid()
	}
	proof, err := s.proof(rawProof, HeartbeatPath, &accessToken, "resource", peer)
	if err != nil {
		return nil, err
	}
	defer func() { s.noteRefusal(retErr, proof, instanceID) }()
	if err := s.Store.ReserveProof(proof); err != nil {
		return nil, err
	}
	now := s.Store.Now()
	var result *HeartbeatResult
	var soft *identity.PairingError
	err = s.Store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		auth, authSoft, hardErr := s.Store.AuthorizeInTransaction(c, accessToken, proof, "license:heartbeat", false)
		if hardErr != nil {
			return hardErr
		}
		if authSoft != nil {
			soft = authSoft
			return nil
		}
		row, err := c.QueryRow("SELECT * FROM instance_registrations WHERE issuer=? AND site_id=? AND instance_id=? AND device_id=?",
			s.Store.Origin, s.Store.SiteID, instanceID, auth.DeviceID)
		if err != nil {
			return err
		}
		if row == nil || row.Str("owner_id") != auth.UserID || auth.Subject != row.Str("owner_id") {
			return identity.NewPairingError("binding_mismatch", 403)
		}
		snapshot, err := s.snapshot(c, row.Str("instance_id"), now, true)
		if err != nil {
			return err
		}
		b := snapshot.Binding
		if b.OwnerID != row.Str("owner_id") || b.OrderID != row.Str("order_id") ||
			b.LicenseID != row.Str("license_id") || snapshot.Revision < row.Int("binding_revision") {
			return identity.NewPairingError("binding_changed", 403)
		}
		if !row.Null("last_issued_at") && now <= row.Int("last_issued_at") {
			code := "heartbeat_too_soon"
			if now < row.Int("last_issued_at") {
				code = "authority_clock_rollback"
			}
			return identity.NewPairingError(code, 429)
		}
		if row.Int("sequence") >= math.MaxInt64 {
			return identity.NewPairingError("counter_exhausted", 409)
		}
		sequence := row.Int("sequence") + 1
		token, err := s.Signer(b, now, snapshot.Revision, snapshot.EntitlementEnd, sequence, challengeID)
		if err != nil {
			return err
		}
		lease, err := VerifyReceipt(token, s.Trust, &b, challengeID, now)
		if err != nil {
			return err
		}
		if lease.Sequence != sequence || lease.IssuedAt != now ||
			lease.Revision != snapshot.Revision ||
			lease.EntitlementEnd != snapshot.EntitlementEnd ||
			lease.ReceiptID == row.Str("last_receipt_id") {
			return identity.NewPairingError("invalid_authority_receipt", 503)
		}
		if _, err := c.Exec("UPDATE instance_registrations SET sequence=?,last_issued_at=?,last_receipt_id=?,binding_revision=? WHERE issuer=? AND site_id=? AND instance_id=?",
			sequence, now, lease.ReceiptID, snapshot.Revision,
			s.Store.Origin, s.Store.SiteID, b.InstanceID); err != nil {
			return err
		}
		if err := s.Store.Audit(c, "heartbeat_receipt", auth.DeviceID, auth.UserID); err != nil {
			return err
		}
		result = &HeartbeatResult{SchemaVersion: 1, Receipt: token}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if soft != nil {
		return nil, soft
	}
	return result, nil
}

// RevokeResult is the dict returned by InstanceService.RevokeOwner.
type RevokeResult struct {
	Revoked bool
}

// RevokeOwner revokes the device registered for an owner's instance. The
// registration row stays occupied: revocation is not permission to
// silently rebind.
func (s *InstanceService) RevokeOwner(handle, origin, csrf, instanceID string) (*RevokeResult, error) {
	owner, err := s.Owner(handle, origin, csrf)
	if err != nil {
		return nil, err
	}
	var deviceID string
	err = s.Store.WithConn(func(c *identity.Conn) error {
		snapshot, err := s.snapshot(c, instanceID, s.Store.Now(), false)
		if err != nil {
			return err
		}
		if err := requireBindingOwner(snapshot.Binding, owner); err != nil {
			return err
		}
		row, err := c.QueryRow("SELECT device_id FROM instance_registrations WHERE issuer=? AND site_id=? AND instance_id=? AND owner_id=?",
			s.Store.Origin, s.Store.SiteID, instanceID, owner)
		if err != nil {
			return err
		}
		if row == nil {
			return identity.NewPairingError("invalid_grant", 400)
		}
		deviceID = row.Str("device_id")
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := s.Store.RevokeOwner(deviceID, owner); err != nil {
		return nil, err
	}
	return &RevokeResult{Revoked: true}, nil
}

// rotationWriterBarrier is a test-only hook (nil in production) run
// between the proof reservation (t_res) and BEGIN IMMEDIATE (t_w).
var rotationWriterBarrier func(rotationID string)

// refreshRotation is the opt-in rotation-op path (#26 F1 S2, contract
// R2.1/R3.1/R4). t_res is the proof-reservation time; t_w is read after
// BEGIN IMMEDIATE and is the only writer clock. Op, result and token
// changes happen in that one transaction; a hard error rolls all back.
func (s *InstanceService) refreshRotation(refreshToken, clientID, rotationID string, proof *identity.Proof) (*identity.TokenResult, error) {
	tRes, err := s.Store.ReserveProofAt(proof)
	if err != nil {
		return nil, err
	}
	if rotationWriterBarrier != nil {
		rotationWriterBarrier(rotationID)
	}
	var result *identity.TokenResult
	var soft *identity.PairingError
	err = s.Store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		tW := s.Store.Now()
		var hardErr error
		result, soft, hardErr = s.Store.RotateInTransaction(c, identity.RotationRequest{
			RefreshToken: refreshToken, ClientID: clientID, RotationID: rotationID,
			Proof: proof, TRes: tRes, TW: tW,
		})
		return hardErr
	})
	if err != nil {
		return nil, err
	}
	if soft != nil {
		if soft.Code == "invalid_request" {
			return nil, errRotationUnavailable()
		}
		return nil, identity.NewPairingError("invalid_grant", 400)
	}
	return result, nil
}

// rotationAuthority is the identity.RotationAuthorityFunc of this
// service: the device's registration against the verified authority
// snapshot at the writer clock (no requireActive; Active reports it).
func (s *InstanceService) rotationAuthority(c *identity.Conn, deviceID string, now int64) (*identity.RotationBinding, error) {
	row, err := c.QueryRow("SELECT * FROM instance_registrations WHERE issuer=? AND site_id=? AND device_id=?",
		s.Store.Origin, s.Store.SiteID, deviceID)
	if err != nil || row == nil {
		return nil, err
	}
	snapshot, err := s.snapshot(c, row.Str("instance_id"), now, false)
	if err != nil {
		return nil, err
	}
	b := snapshot.Binding
	same := b.OwnerID == row.Str("owner_id") && b.OrderID == row.Str("order_id") &&
		b.LicenseID == row.Str("license_id") && b.InstanceID == row.Str("instance_id")
	renew := now + identity.RefreshTTL
	if snapshot.EntitlementEnd < renew {
		renew = snapshot.EntitlementEnd
	}
	return &identity.RotationBinding{
		InstanceID: row.Str("instance_id"), OwnerID: row.Str("owner_id"),
		OrderID: row.Str("order_id"), LicenseID: row.Str("license_id"),
		Revision:    row.Int("binding_revision"),
		SameBinding: same,
		Current:     same && snapshot.Revision == row.Int("binding_revision"),
		Active:      snapshot.Status == "active" && now < snapshot.EntitlementEnd,
		RenewUntil:  renew,
	}, nil
}

// authFailureCodes are the refusals that mean "this instance's
// credentials no longer work" (issue #31). License or binding changes,
// rate limits and malformed requests are not counted.
var authFailureCodes = map[string]bool{
	"invalid_token": true, "invalid_grant": true, "device_revoked": true, NodeRemovedCode: true, DeviceExpiredCode: true,
	"binding_mismatch": true, "recovery_state_mismatch": true, "rotation_stale": true,
}

// noteRefusal reports a credential refusal to AuthFailure when the
// verified DPoP key belongs to a device registered for an instance
// (and, when wantInstance is set, that very instance). A request
// without the instance's key can never raise its alert.
func (s *InstanceService) noteRefusal(err error, proof *identity.Proof, wantInstance string) {
	if s.AuthFailure == nil || err == nil || proof == nil || proof.Thumbprint == "" {
		return
	}
	var pe *identity.PairingError
	if !errors.As(err, &pe) || !authFailureCodes[pe.Code] {
		return
	}
	instanceID := ""
	_ = s.Store.WithConn(func(c *identity.Conn) error {
		row, qerr := c.QueryRow(s.Store.SQL(`SELECT r.instance_id AS instance_id FROM instance_registrations r JOIN desktop_devices d ON d.id=r.device_id
 WHERE r.issuer=? AND r.site_id=? AND d.jkt=? ORDER BY r.instance_id LIMIT 1`), s.Store.Origin, s.Store.SiteID, proof.Thumbprint)
		if qerr == nil && row != nil {
			instanceID = row.Str("instance_id")
		}
		return nil
	})
	if instanceID == "" || (wantInstance != "" && instanceID != wantInstance) {
		return
	}
	s.AuthFailure(instanceID, pe.Code)
}

// NodeRemovedCode is the explicit removal refusal (2026-12-05): the
// registration is gone and the device key is revoked, i.e. the node was
// removed under My nodes or by an administrator. It is the only token
// refusal after which an agent may set its credentials aside;
// device_revoked / device_expired stay retryable for the agent.
const NodeRemovedCode = "node_removed"

// DeviceExpiredCode answers a rotation resolve proved by a device whose
// expiry passed but that was never revoked (licence lapsed; renewing the
// binding renews the device, centre-81).
const DeviceExpiredCode = "device_expired"

// deviceRevoked reports whether the instance device found by col (id or
// jkt) is revoked (removed nodes; since 2026-12-05 they get node_removed).
func (s *InstanceService) deviceRevoked(c *identity.Conn, col, value string) bool {
	if value == "" || (col != "id" && col != "jkt") {
		return false
	}
	row, err := c.QueryRow(s.Store.SQL("SELECT revoked_at FROM desktop_devices WHERE "+col+"=? AND issuer=? AND site_id=? ORDER BY revoked_at DESC LIMIT 1"), value, s.Store.Origin, s.Store.SiteID)
	return err == nil && row != nil && !row.Null("revoked_at")
}
