// rotationresolve.go: crash-safe rotation resolve, agent side
// (docs/agent-rotation-resolve.md).
//
// A rotation interrupted by a crash, freeze or power loss leaves the
// durable pending record that was fsynced BEFORE the token request:
// phase rotating, the device key, the OLD refresh token and (in
// rotation_reconcile mode) the rotation id. The new pair only ever
// exists in the center's response, so the outcome is ambiguous: the
// center may or may not have committed. A plain refresh replay of a
// consumed refresh would revoke the device, so it is never replayed.
//
// Instead the agent asks the center to resolve the rotation: it proves
// the device key (DPoP, ath over identity.RotationResolveStatement) and
// presents the persisted chain point. The center mints the current pair
// when that chain point is still the device's newest (never committed,
// or committed but the new pair never used) and refuses a stale copy.
// An interrupted code exchange (phase exchanging) is resolved the same
// way with an empty refresh token.
//
// No owner is involved. The owner path stays for a lost or mismatched
// device key, a revoked device, a binding change, and a stale copy of
// the state directory (after self-recovery, when enabled, also failed).
//
// credentials.json changes only through the ordinary nonce update and,
// on success, the ordinary Tokens() adoption under the credential lock.
// The attempt and its backoff window are persisted in rotation-resolve.json
// BEFORE any byte is sent, so a crash loop cannot spin against the center.
package connectivity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

// Rotation resolve outcomes.
const (
	ResolveDisabled    = "disabled"     // --no-rotate
	ResolveNotEligible = "not_eligible" // nothing ambiguous to resolve
	ResolveNotDue      = "not_due"      // inside the backoff window
	ResolveResolved    = "resolved"     // current pair adopted, phase ready
	ResolveRetry       = "retry_later"  // transient / ambiguous; next window
	ResolveHalted      = "halted"       // refused for this key and chain point
	ResolveBusy        = "busy"         // credential lock held
)

// RotationResolveBackoff is the wait after the n-th sent attempt (the
// last value repeats). The first attempt is immediate.
var RotationResolveBackoff = []int64{30, 120, 600, 1800, 3600}

// resolveTerminal are the center refusals after which resolving this
// chain point with this key cannot succeed.
// device_revoked / device_expired / license_inactive are NOT terminal
// (1.0.25, noderemoved.go): they retry with the backoff capped at
// InactiveRetryCapSeconds. node_removed sets the record aside.
var resolveTerminal = map[string]bool{
	"invalid_grant": true, NodeRemovedCode: true, "binding_changed": true,
	"binding_not_verified": true, "rotation_stale": true,
}

// RotationResolveOutcome is one ResolveRotation result.
type RotationResolveOutcome struct {
	State  string
	Code   string
	NextAt int64
	Err    error
}

// RotationResolveStatePath is the backoff state file of a credential path.
func RotationResolveStatePath(credentialsPath string) string {
	return filepath.Join(filepath.Dir(credentialsPath), "rotation-resolve.json")
}

// RotationResolveStatus reads rotation-resolve.json (no lock; status only).
func (c *AgentCredentials) RotationResolveStatus() (SelfRecoveryView, error) {
	path := RotationResolveStatePath(c.Path)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return SelfRecoveryView{}, nil
	}
	st, err := c.readBackoffState(path)
	if err != nil {
		return SelfRecoveryView{}, err
	}
	return SelfRecoveryView{Present: true, Attempts: st.Attempts, NextAt: st.NextAt, Halted: st.Halted, Last: st.Last}, nil
}

// resolvePoint is the persisted chain point of an ambiguous record.
type resolvePoint struct {
	why        string
	rotationID string
	refresh    string
	access     string // history key only, never sent
}

// resolveEligible: a rotating record whose rotation cannot progress by
// itself (legacy without rot, failed rot, rot past its window) and that
// still holds its old refresh, or an exchanging record. A rot record
// inside its window belongs to the RotationScheduler (same rotation_id
// retries).
func (c *AgentCredentials) resolveEligible(rec *Record) (bool, resolvePoint, error) {
	phase, _ := rec.Str("phase")
	switch phase {
	case "exchanging":
		return true, resolvePoint{why: "exchange_interrupted"}, nil
	case "rotating":
	default:
		return false, resolvePoint{why: "phase"}, nil
	}
	rot, present, err := RotationOf(rec)
	if err != nil {
		return false, resolvePoint{}, err
	}
	p := resolvePoint{why: "legacy_rotating"}
	if present {
		p.rotationID = rot.ID
		switch {
		case rot.Failed != "":
			p.why = "rotation_failed"
		case int64(c.Clock()) >= rot.Deadline || rot.MintAttempts >= RotationMintBudget || rot.WirePosts >= RotationWireBudget:
			p.why = "rotation_window_closed"
		default:
			return false, resolvePoint{why: "rotation_window_open"}, nil
		}
	}
	refresh, ok := rec.Str("refresh")
	if !ok || refresh == "" {
		return false, resolvePoint{why: "no_refresh"}, nil
	}
	p.refresh = refresh
	p.access, _ = rec.Str("access")
	return true, p, nil
}

// historyKey ties the backoff history to the device key, the chain
// point AND the stored access token: a new key (owner recovery), a later
// rotation or credentials replaced since the last attempt (an operator
// restore, a self-heal) start afresh (1.0.25: "c2" marks the new form,
// so a history written by an older agent is reset once).
func historyKey(jkt string, p resolvePoint) string {
	sum := sha256.Sum256([]byte("c2\x00" + p.rotationID + "\x00" + p.refresh + "\x00" + p.access))
	return jkt + "." + hex.EncodeToString(sum[:8])
}

// ResetRotationResolve drops the persisted resolve backoff (1.0.25):
// after a successful heartbeat nothing is pending, and an old window
// must never delay a later resolve. A held lock skips it (next time).
func (c *AgentCredentials) ResetRotationResolve() error {
	path := RotationResolveStatePath(c.Path)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	err := c.Locked(func() error {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return FsyncDir(filepath.Dir(path))
	})
	if err != nil && IsLockHeld(err) {
		return nil
	}
	return err
}

// ResolveRotation runs at most one resolve attempt (see the file comment).
func (t *AgentTransport) ResolveRotation(ctx context.Context) (RotationResolveOutcome, error) {
	if err := t.Gate(); err != nil {
		return RotationResolveOutcome{}, err
	}
	if t.DisableRotation {
		return RotationResolveOutcome{State: ResolveDisabled}, nil
	}
	c := t.Credentials
	if _, err := os.Lstat(c.Path); errors.Is(err, os.ErrNotExist) {
		// No record (never initialized, or removed: noderemoved.go).
		return RotationResolveOutcome{State: ResolveNotEligible, Code: "no_record"}, nil
	}
	statePath := RotationResolveStatePath(c.Path)
	decide := func() (RotationResolveOutcome, *Record, *selfRecoveryState, resolvePoint, bool, error) {
		rec, err := c.Read()
		if err != nil {
			return RotationResolveOutcome{}, nil, nil, resolvePoint{}, true, err
		}
		eligible, p, err := c.resolveEligible(rec)
		if err != nil {
			return RotationResolveOutcome{}, nil, nil, p, true, err
		}
		if !eligible {
			return RotationResolveOutcome{State: ResolveNotEligible, Code: p.why}, nil, nil, p, true, nil
		}
		jkt, err := recordJKT(rec)
		if err != nil {
			return RotationResolveOutcome{}, nil, nil, p, true, err
		}
		key := historyKey(jkt, p)
		st, err := c.readBackoffState(statePath)
		if err != nil {
			return RotationResolveOutcome{}, nil, nil, p, true, err
		}
		if st.JKT != key {
			st = &selfRecoveryState{JKT: key}
		}
		if st.Halted && IsInactiveCode(st.Last) {
			// 1.0.14-1.0.24 halted on device_revoked; since 1.0.25 an
			// inactive device is retried: start the history afresh.
			st = &selfRecoveryState{JKT: key}
		}
		if st.Halted {
			return RotationResolveOutcome{State: ResolveHalted, Code: st.Last}, nil, nil, p, true, nil
		}
		if now := int64(c.Clock()); now < st.NextAt {
			return RotationResolveOutcome{State: ResolveNotDue, NextAt: st.NextAt}, nil, nil, p, true, nil
		}
		return RotationResolveOutcome{}, rec, st, p, false, nil
	}
	if out, _, _, _, done, err := decide(); done || err != nil {
		return out, err
	}
	var out RotationResolveOutcome
	err := c.Locked(func() error {
		o, rec, st, p, done, err := decide()
		if err != nil {
			return err
		}
		if done {
			out = o
			return nil
		}
		out = t.resolveLocked(ctx, rec, st, p, statePath)
		return nil
	})
	if err != nil && IsLockHeld(err) {
		return RotationResolveOutcome{State: ResolveBusy}, nil
	}
	return out, err
}

// resolveLocked: the attempt is counted and the next window persisted
// BEFORE any byte is sent; then one logical request (the nonce
// challenge may add a second POST); a 200 is adopted through Tokens() in
// the same lock.
func (t *AgentTransport) resolveLocked(ctx context.Context, rec *Record, st *selfRecoveryState, p resolvePoint, statePath string) RotationResolveOutcome {
	c := t.Credentials
	now := int64(c.Clock())
	idx := st.Attempts
	if idx >= int64(len(RotationResolveBackoff)) {
		idx = int64(len(RotationResolveBackoff)) - 1
	}
	st.Attempts++
	st.NextAt = now + RotationResolveBackoff[idx]
	st.Last = "sent"
	if err := c.writeBackoffState(statePath, st); err != nil {
		return RotationResolveOutcome{State: ResolveRetry, Code: "state_write", NextAt: now, Err: err}
	}
	retry := func(code string, err error) RotationResolveOutcome {
		st.Last = code
		if werr := c.writeBackoffState(statePath, st); werr != nil && err == nil {
			err = werr
		}
		return RotationResolveOutcome{State: ResolveRetry, Code: code, NextAt: st.NextAt, Err: err}
	}
	instanceID := c.Binding.InstanceID
	statement := identity.RotationResolveStatement(c.Origin, c.SiteID, instanceID, p.rotationID, p.refresh)
	payload := NewRecord()
	payload.Set("grant_type", identity.RotationResolveGrantType)
	payload.Set("client_id", identity.RenamedInstanceClientID)
	payload.Set("instance_id", instanceID)
	payload.Set("rotation_id", p.rotationID)
	payload.Set("refresh_token", p.refresh)
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(t.Timeout*float64(time.Second)))
	value, err := t.requestAth(reqCtx, rec, licensing.TokenPath, payload, nil, &statement, nil)
	cancel()
	if err != nil {
		var se *StatusError
		if errors.As(err, &se) {
			if resolveTerminal[se.Code] {
				st.Halted = true
				st.Last = se.Code
				if werr := c.writeBackoffState(statePath, st); werr != nil {
					return RotationResolveOutcome{State: ResolveRetry, Code: "state_write", NextAt: st.NextAt, Err: werr}
				}
				if isNodeRemovedSignal(err) {
					// The device key was proved and the centre says the
					// node was removed (explicit node_removed only).
					if rerr := c.removeNodeLocked(NodeRemovedCode); !errors.Is(rerr, ErrNodeRemoved) {
						return RotationResolveOutcome{State: ResolveHalted, Code: se.Code, Err: rerr}
					}
					return RotationResolveOutcome{State: ResolveHalted, Code: NodeRemovedCode, Err: ErrNodeRemoved}
				}
				return RotationResolveOutcome{State: ResolveHalted, Code: se.Code, Err: err}
			}
			if isInactive(err) {
				// 1.0.25: inactive licence or device: retryable, same
				// chain point, backoff capped at InactiveRetryCapSeconds.
				st.NextAt = now + inactiveDelay(RotationResolveBackoff[idx])
			}
			if se.Code == "invalid_request" || se.Code == "unsupported_grant_type" {
				// A center without the grant: wait the longest window.
				st.NextAt = now + RotationResolveBackoff[len(RotationResolveBackoff)-1]
			}
			code := se.Code
			if code == "" {
				code = fmt.Sprintf("http_%d", se.Status)
			}
			return retry(code, err)
		}
		var amb *AmbiguousError
		if errors.As(err, &amb) {
			// The center may have resolved and minted a pair we never
			// saw; the same chain point resolves again next window.
			return retry("ambiguous", err)
		}
		return retry("transport", err)
	}
	valueRec, ok := value.(*Record)
	if !ok {
		return retry("response_shape", fmt.Errorf("%w: token response shape required", ErrCredentials))
	}
	if err := c.Tokens(rec, valueRec); err != nil {
		return retry("grant_rejected", err)
	}
	*st = selfRecoveryState{JKT: st.JKT, Last: ResolveResolved}
	if err := c.writeBackoffState(statePath, st); err != nil {
		return RotationResolveOutcome{State: ResolveResolved, Code: p.why, Err: err}
	}
	return RotationResolveOutcome{State: ResolveResolved, Code: p.why}
}
