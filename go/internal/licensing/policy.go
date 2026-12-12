// policy.go is a behavior-equivalent Go port of
// platform/app/openwises_licensing/policy.py (182 lines).
//
// Pure decisions only. Transport must authenticate the owner and verify
// lease signatures.
//
// Semantic mapping notes (Python -> Go):
//   - Python integer(v) is "type(v) is int and v >= 0": bool is NOT an int.
//     Go int64 parameters make the type half structural; the >= 0 half is
//     checked explicitly wherever Python checks it.
//   - Python None maps to a nil pointer (or a nil *Lease / *HeartbeatState).
//   - Python ValueError maps to a plain error carrying the same message;
//     PermissionError maps to ErrPermission (wrapped, test with errors.Is).
package licensing

import (
	"errors"
	"fmt"
)

// ErrPermission is the Go analog of Python's PermissionError for this package.
var ErrPermission = errors.New("permission error")

const (
	// Day is one day in seconds (Python DAY).
	Day = 86400
	// TrialDays is the trial length in days (Python TRIAL_DAYS).
	TrialDays = 15
	// OfflineSeconds is the offline entitlement window: 3 days
	// (Python OFFLINE_SECONDS). It never extends the paid/trial cutoff.
	OfflineSeconds = 3 * Day
	// MaxReceiptTransitSeconds is the fresh-response acceptance bound in
	// seconds (Python MAX_RECEIPT_TRANSIT_SECONDS). It is NOT the offline
	// entitlement window.
	MaxReceiptTransitSeconds = 300
)

// RecoveryActions are always reachable subject to ordinary
// session/ownership/route guards (Python RECOVERY_ACTIONS).
var RecoveryActions = map[string]bool{
	"account.login":  true,
	"billing.renew":  true,
	"data.backup":    true,
	"data.export":    true,
	"support.submit": true,
}

// LicensedActions require a valid license decision (Python LICENSED_ACTIONS,
// including the second assignment that unions in stream/IDE actions).
var LicensedActions = map[string]bool{
	"users.create": true,
	"keys.create":  true,
	"ai.invoke":    true,
	"ai.stream":    true,
	"ide.open":     true,
	"ide.session":  true,
}

var errTimestamps = errors.New("UTC integer timestamps required")

// EffectiveEnd ports policy.effective_end: the entitlement end is the maximum
// of the plan end, the manual end and (first activation + trial), or 0 when
// no input is present. A nil pointer is Python's None. As in Python, any
// provided value that is negative is rejected (Python integer() requires
// type int and >= 0; int64 makes the type half structural).
func EffectiveEnd(firstActivation, planEnd, manualEnd *int64) (int64, error) {
	for _, v := range []*int64{firstActivation, planEnd, manualEnd} {
		if v != nil && *v < 0 {
			return 0, errTimestamps
		}
	}
	var end int64
	if planEnd != nil && *planEnd > end {
		end = *planEnd
	}
	if manualEnd != nil && *manualEnd > end {
		end = *manualEnd
	}
	if firstActivation != nil {
		if trial := *firstActivation + TrialDays*Day; trial > end {
			end = trial
		}
	}
	return end, nil
}

// ActivationTime ports policy.activation_time: the first activation timestamp
// is installed once; the persistence adapter must use a transaction/CAS.
// A nil existing is Python's None.
func ActivationTime(existing *int64, now int64) (int64, error) {
	if now < 0 || (existing != nil && *existing < 0) {
		return 0, errTimestamps
	}
	if existing == nil {
		return now, nil
	}
	return *existing, nil
}

// Binding identifies the licensed instance (Python policy.Binding).
type Binding struct {
	OwnerID    string `json:"owner_id"`
	OrderID    string `json:"order_id"`
	LicenseID  string `json:"license_id"`
	InstanceID string `json:"instance_id"`
}

// RequireOwner ports Binding.require_owner. The authenticated owner arrives
// as any so non-string values fail exactly like Python's isinstance check:
// a non-string, empty or mismatching owner is ErrPermission; a matching owner
// with an incomplete binding is a plain ValueError-analog error.
func (b Binding) RequireOwner(authenticatedOwner any) error {
	owner, ok := authenticatedOwner.(string)
	if !ok || owner == "" || owner != b.OwnerID {
		return fmt.Errorf("%w: Verified owner does not match", ErrPermission)
	}
	if b.OwnerID == "" || b.OrderID == "" || b.LicenseID == "" || b.InstanceID == "" {
		return errors.New("Complete binding required")
	}
	return nil
}

// Lease is a verified license lease (Python policy.Lease).
type Lease struct {
	LicenseID         string `json:"license_id"`
	InstanceID        string `json:"instance_id"`
	Revision          int64  `json:"revision"`
	IssuedAt          int64  `json:"issued_at"`
	ExpiresAt         int64  `json:"expires_at"`
	EntitlementEnd    int64  `json:"entitlement_end"`
	SignatureVerified bool   `json:"signature_verified"`
	ChallengeID       string `json:"challenge_id"`
	Sequence          int64  `json:"sequence"`
	ReceiptID         string `json:"receipt_id"`
}

// HeartbeatState is the persisted heartbeat watermark state
// (Python policy.HeartbeatState). JSON tags match the Python dataclass field
// names so journal payloads stay byte-compatible with the Python journal.
type HeartbeatState struct {
	LicenseID     string `json:"license_id"`
	InstanceID    string `json:"instance_id"`
	Revision      int64  `json:"revision"`
	LastSuccessAt int64  `json:"last_success_at"`
	MaxSeenAt     int64  `json:"max_seen_at"`
	ChallengeID   string `json:"challenge_id"`
	Sequence      int64  `json:"sequence"`
	ReceiptID     string `json:"receipt_id"`
}

// Decision is the outcome of a license check (Python policy.Decision).
type Decision struct {
	Allowed            bool   `json:"allowed"`
	Reason             string `json:"reason"`
	InterruptInference bool   `json:"interrupt_inference"`
	CloseIDE           bool   `json:"close_ide"`
}

// Deny ports policy.deny: a denial that interrupts inference and closes IDEs.
func Deny(reason string) Decision {
	return Decision{Allowed: false, Reason: reason, InterruptInference: true, CloseIDE: true}
}

func validShortString(v string) bool { return v != "" && len(v) <= 200 }

// ValidBinding ports policy.valid_binding.
func ValidBinding(b *Binding) bool {
	return b != nil &&
		validShortString(b.OwnerID) && validShortString(b.OrderID) &&
		validShortString(b.LicenseID) && validShortString(b.InstanceID)
}

// ValidLease ports policy.valid_lease.
func ValidLease(lease *Lease, binding *Binding, now int64) bool {
	if lease == nil || binding == nil || !lease.SignatureVerified {
		return false
	}
	if lease.LicenseID != binding.LicenseID || lease.InstanceID != binding.InstanceID {
		return false
	}
	if lease.Revision < 0 || lease.IssuedAt < 0 || lease.ExpiresAt < 0 || lease.EntitlementEnd < 0 {
		return false
	}
	if lease.IssuedAt > now || lease.EntitlementEnd <= lease.IssuedAt {
		return false
	}
	want := lease.IssuedAt + OfflineSeconds
	if lease.EntitlementEnd < want {
		want = lease.EntitlementEnd
	}
	if lease.ExpiresAt != want {
		return false
	}
	return validShortString(lease.ChallengeID) &&
		lease.Sequence > 0 && validShortString(lease.ReceiptID)
}

// ValidState ports policy.valid_state.
func ValidState(state *HeartbeatState, binding *Binding) bool {
	if state == nil || binding == nil {
		return false
	}
	if state.LicenseID != binding.LicenseID || state.InstanceID != binding.InstanceID {
		return false
	}
	if state.Revision < 0 || state.LastSuccessAt < 0 || state.MaxSeenAt < 0 {
		return false
	}
	if state.MaxSeenAt < state.LastSuccessAt {
		return false
	}
	return validShortString(state.ChallengeID) &&
		state.Sequence > 0 && validShortString(state.ReceiptID)
}

// AcceptHeartbeat ports policy.accept_heartbeat.
//
// Trusted verifier precondition: signed response to THIS fresh online
// challenge. Use VerifyReceipt for JWT verification; identity enrollment
// remains external.
//
// expectedChallenge is any so a non-string fails exactly like Python's
// isinstance check. previous is nil for Python's None.
func AcceptHeartbeat(binding *Binding, lease *Lease, now int64, expectedChallenge any, previous *HeartbeatState) (*HeartbeatState, error) {
	if !ValidBinding(binding) || now < 0 || !ValidLease(lease, binding, now) {
		return nil, errors.New("Invalid verified receipt")
	}
	challenge, ok := expectedChallenge.(string)
	if !ok || challenge == "" || challenge != lease.ChallengeID {
		return nil, errors.New("Heartbeat challenge mismatch")
	}
	if now-lease.IssuedAt > MaxReceiptTransitSeconds || now >= lease.ExpiresAt {
		return nil, errors.New("Stale heartbeat response")
	}
	if previous != nil {
		if !ValidState(previous, binding) || now < previous.MaxSeenAt {
			return nil, errors.New("Invalid state or clock rollback")
		}
		if lease.Revision < previous.Revision || lease.IssuedAt <= previous.LastSuccessAt ||
			lease.ChallengeID == previous.ChallengeID || lease.Sequence <= previous.Sequence ||
			lease.ReceiptID == previous.ReceiptID {
			return nil, errors.New("Replayed heartbeat")
		}
	}
	// Never use boot/install/receipt-arrival time as the start of offline tolerance.
	return &HeartbeatState{
		LicenseID: binding.LicenseID, InstanceID: binding.InstanceID,
		Revision: lease.Revision, LastSuccessAt: lease.IssuedAt, MaxSeenAt: now,
		ChallengeID: lease.ChallengeID, Sequence: lease.Sequence, ReceiptID: lease.ReceiptID,
	}, nil
}

// ObserveTime ports policy.observe_time: advance the wall-clock high-water
// mark; a rollback or invalid state is an error.
func ObserveTime(state *HeartbeatState, binding *Binding, now int64) (*HeartbeatState, error) {
	if now < 0 || !ValidState(state, binding) || now < state.MaxSeenAt {
		return nil, errors.New("Invalid state or clock rollback")
	}
	next := *state
	next.MaxSeenAt = now
	return &next, nil
}

// Decide ports policy.decide: the central license decision. status defaults
// to "active" at Python call sites; pass it explicitly here. heartbeat may
// be nil (Python's None).
func Decide(action string, binding *Binding, lease *Lease, now, revision, entitlementEnd int64, status string, heartbeat *HeartbeatState) Decision {
	// Recovery always retains ordinary session/ownership/route guards.
	if RecoveryActions[action] {
		return Decision{Allowed: true, Reason: "recovery_route"}
	}
	if !LicensedActions[action] {
		return Decision{Allowed: false, Reason: "unknown_action"}
	}
	if !ValidBinding(binding) || now < 0 || revision < 0 || entitlementEnd < 0 {
		return Deny("invalid_authority_state")
	}
	if status != "active" {
		return Deny("license_suspended")
	}
	// Paid/trial cutoff is independent; offline tolerance never extends it.
	if now >= entitlementEnd {
		return Deny("license_expired")
	}
	if lease == nil || !lease.SignatureVerified {
		return Deny("unverified_lease")
	}
	if lease.LicenseID != binding.LicenseID || lease.InstanceID != binding.InstanceID {
		return Deny("binding_mismatch")
	}
	if !ValidLease(lease, binding, now) {
		return Deny("invalid_lease")
	}
	if lease.Revision != revision {
		return Deny("stale_revision")
	}
	if !ValidState(heartbeat, binding) {
		return Deny("missing_heartbeat_state")
	}
	if now < heartbeat.MaxSeenAt {
		return Deny("clock_rollback")
	}
	if heartbeat.LastSuccessAt != lease.IssuedAt || heartbeat.Revision != lease.Revision ||
		heartbeat.ChallengeID != lease.ChallengeID || heartbeat.Sequence != lease.Sequence ||
		heartbeat.ReceiptID != lease.ReceiptID {
		return Deny("stale_receipt")
	}
	if now >= heartbeat.LastSuccessAt+OfflineSeconds {
		return Deny("offline_timeout")
	}
	leaseEnd := lease.EntitlementEnd
	if entitlementEnd < leaseEnd {
		leaseEnd = entitlementEnd
	}
	if now >= leaseEnd {
		return Deny("license_expired")
	}
	return Decision{Allowed: true, Reason: "licensed"}
}

// RemoteAction ports policy.remote_action: the human has not approved a
// remote-control action allowlist.
func RemoteAction(action string) Decision {
	return Decision{Allowed: false, Reason: "remote_actions_not_approved"}
}

// InterruptActive ports policy.interrupt_active. Injected local application
// handles only; never execute remote shell commands. Only an explicit true
// closure acknowledgment counts as stopped: a false return, an error or a
// panic are all "failed". The caller must retry failed closures and deny
// new work throughout; no production callbacks are wired. The returned map
// has an entry only for closures the decision required.
func InterruptActive(decision Decision, stopInference, closeIDE func() (bool, error)) map[string]string {
	outcomes := map[string]string{}
	// Each callback is isolated, like Python's per-callback try/except: a
	// panic or error in one is "failed" and never skips the other.
	call := func(callback func() (bool, error)) (acknowledged bool) {
		defer func() {
			if recover() != nil {
				acknowledged = false
			}
		}()
		ok, err := callback()
		return err == nil && ok
	}
	for _, item := range []struct {
		name     string
		required bool
		callback func() (bool, error)
	}{
		{"inference", decision.InterruptInference, stopInference},
		{"ide", decision.CloseIDE, closeIDE},
	} {
		if !item.required {
			continue
		}
		if call(item.callback) {
			outcomes[item.name] = "stopped"
		} else {
			outcomes[item.name] = "failed"
		}
	}
	return outcomes
}
