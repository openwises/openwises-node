// selfrecovery.go: #26 agent self-recovery (docs/agent-self-recovery.md).
//
// When the credential record is stuck in phase "rotating" with no live
// rotation window (a legacy rotating record, a failed rot record, or a
// rot record past its deadline: the states local_status reports as
// run_recover) and the record still holds its device key, the agent
// asks the center for a fresh pair by proving possession of that key
// (token endpoint, grant_type identity.SelfRecoveryGrantType). It tries
// at most once per backoff window; a refusal the center attributes to
// the device (revoked, wrong key, watermark mismatch, binding change)
// halts self-recovery for this key and leaves the owner path.
//
// credentials.json is never deleted, restored or rewritten except by the
// ordinary nonce update and, on success, the ordinary Tokens() adoption
// (phase ready, rot dropped) under the credential lock. The backoff state
// lives in a separate private file, self-recovery.json, next to it.
package connectivity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

// Self-recovery modes (agent config "self_recovery"; absent = off).
const (
	SelfRecoveryOff    = "off"
	SelfRecoveryDryRun = "dry_run"
	SelfRecoveryOn     = "on"
)

// ValidSelfRecoveryMode reports whether mode is one of the three modes.
func ValidSelfRecoveryMode(mode string) bool {
	return mode == SelfRecoveryOff || mode == SelfRecoveryDryRun || mode == SelfRecoveryOn
}

// Self-recovery outcomes.
const (
	SelfRecoveryDisabled      = "disabled"           // mode off, or --no-rotate
	SelfRecoveryNotEligible   = "not_eligible"       // not a run_recover record
	SelfRecoveryNotDue        = "not_due"            // inside the backoff window
	SelfRecoveryWould         = "would_self_recover" // dry run: nothing written or sent
	SelfRecoveryRecovered     = "recovered"          // new pair adopted, phase ready
	SelfRecoveryRetry         = "retry_later"        // transient / ambiguous; next window
	SelfRecoveryOwnerRequired = "owner_required"     // halted for this key: owner recovery
	SelfRecoveryBusy          = "busy"               // credential lock held
)

// SelfRecoveryBackoff is the wait after the n-th sent attempt (the last
// value repeats). The center allows identity.SelfRecoveryMax attempts per
// identity.SelfRecoveryWindow; this schedule stays under it.
var SelfRecoveryBackoff = []int64{120, 600, 1800, 3600}

// selfRecoveryTerminal are the center refusals after which the agent
// stops trying for this key: the center is not sure, or knows, that the
// requester is not the registered, live device.
var selfRecoveryTerminal = map[string]bool{
	"invalid_grant": true, "device_revoked": true, "binding_changed": true,
	"binding_not_verified": true, "recovery_state_mismatch": true,
}

// SelfRecoveryOutcome is one SelfRecover result.
type SelfRecoveryOutcome struct {
	State  string
	Code   string // center error code or local reason
	NextAt int64  // agent seconds of the next allowed attempt (not_due / retry_later)
	Err    error
}

// Watermark is the instance's last verified heartbeat receipt.
type Watermark struct {
	Sequence  int64
	ReceiptID string
}

// WatermarkFunc loads the current watermark (journal); no state is zero.
type WatermarkFunc func() (Watermark, error)

// selfRecoveryState is self-recovery.json.
type selfRecoveryState struct {
	JKT      string
	Attempts int64
	NextAt   int64
	Halted   bool
	Last     string
}

// SelfRecoveryStatePath is the backoff state file of a credential path.
func SelfRecoveryStatePath(credentialsPath string) string {
	return filepath.Join(filepath.Dir(credentialsPath), "self-recovery.json")
}

func (c *AgentCredentials) readSelfRecoveryState() (*selfRecoveryState, error) {
	return c.readBackoffState(SelfRecoveryStatePath(c.Path))
}

// readBackoffState reads a private backoff state file (self-recovery.json
// or rotation-resolve.json; same shape). A missing file is a fresh state.
func (c *AgentCredentials) readBackoffState(path string) (*selfRecoveryState, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return &selfRecoveryState{}, nil
	}
	f, err := OpenPrivateFile(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return nil, fmt.Errorf("%w: self-recovery state too large", ErrCredentials)
	}
	v, err := ParseOrderedJSON(raw)
	rec, ok := v.(*Record)
	if err != nil || !ok {
		return nil, fmt.Errorf("%w: self-recovery state shape required", ErrCredentials)
	}
	st := &selfRecoveryState{}
	version, ok1 := rec.Int("version")
	jkt, ok2 := rec.Str("jkt")
	attempts, ok3 := rec.Int("attempts")
	next, ok4 := rec.Int("next_at")
	halted, ok5 := rec.Bool("halted")
	last, ok6 := rec.Str("last")
	if !ok1 || version != 1 || !ok2 || !ok3 || attempts < 0 || !ok4 || !ok5 || !ok6 || len(rec.Keys()) != 6 {
		return nil, fmt.Errorf("%w: self-recovery state shape required", ErrCredentials)
	}
	st.JKT, st.Attempts, st.NextAt, st.Halted, st.Last = jkt, attempts, next, halted, last
	return st, nil
}

// writeSelfRecoveryState writes the state privately and atomically (temp
// file, fsync, rename, directory fsync). The caller holds the lock.
func (c *AgentCredentials) writeSelfRecoveryState(st *selfRecoveryState) error {
	return c.writeBackoffState(SelfRecoveryStatePath(c.Path), st)
}

// writeBackoffState writes a backoff state file privately and atomically.
func (c *AgentCredentials) writeBackoffState(path string, st *selfRecoveryState) error {
	rec := NewRecord()
	rec.Set("version", int64(1))
	rec.Set("jkt", st.JKT)
	rec.Set("attempts", st.Attempts)
	rec.Set("next_at", st.NextAt)
	rec.Set("halted", st.Halted)
	rec.Set("last", st.Last)
	raw, err := rec.MarshalJSON()
	if err != nil {
		return err
	}
	suffix, err := c.tokenHex(12)
	if err != nil {
		return err
	}
	tmp := path + ".tmp-" + suffix
	f, err := OpenPrivateFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		f.Close()
		if !renamed {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(raw); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	renamed = true
	return FsyncDir(filepath.Dir(path))
}

// SelfRecoveryView is the secret-free status of self-recovery.json.
type SelfRecoveryView struct {
	Present  bool
	Attempts int64
	NextAt   int64
	Halted   bool
	Last     string
}

// SelfRecoveryStatus reads self-recovery.json (no lock; status only).
func (c *AgentCredentials) SelfRecoveryStatus() (SelfRecoveryView, error) {
	if _, err := os.Lstat(SelfRecoveryStatePath(c.Path)); errors.Is(err, os.ErrNotExist) {
		return SelfRecoveryView{}, nil
	}
	st, err := c.readSelfRecoveryState()
	if err != nil {
		return SelfRecoveryView{}, err
	}
	return SelfRecoveryView{Present: true, Attempts: st.Attempts, NextAt: st.NextAt, Halted: st.Halted, Last: st.Last}, nil
}

func recordJKT(rec *Record) (string, error) {
	pub, err := PublicJWK(rec)
	if err != nil {
		return "", err
	}
	thumb, err := identity.PublicThumbprint(pub)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	return thumb, nil
}

// selfRecoveryEligible: a rotating record whose rotation can no longer
// progress by itself (legacy without rot, failed rot, rot past its
// deadline or budget). A rot record still inside its window belongs to
// the RotationScheduler.
func (c *AgentCredentials) selfRecoveryEligible(rec *Record) (bool, string, error) {
	if phase, _ := rec.Str("phase"); phase != "rotating" {
		return false, "phase", nil
	}
	rot, present, err := RotationOf(rec)
	if err != nil {
		return false, "", err
	}
	if !present {
		return true, "legacy_rotating", nil
	}
	if rot.Failed != "" {
		return true, "rotation_failed", nil
	}
	if int64(c.Clock()) >= rot.Deadline || rot.MintAttempts >= RotationMintBudget || rot.WirePosts >= RotationWireBudget {
		return true, "rotation_window_closed", nil
	}
	return false, "rotation_window_open", nil
}

// SelfRecover runs at most one self-recovery attempt (see the file
// comment). mode dry_run decides everything an attempt would decide and
// then returns would_self_recover without writing or sending anything.
func (t *AgentTransport) SelfRecover(ctx context.Context, mode string, watermark WatermarkFunc) (SelfRecoveryOutcome, error) {
	if err := t.Gate(); err != nil {
		return SelfRecoveryOutcome{}, err
	}
	if !ValidSelfRecoveryMode(mode) {
		return SelfRecoveryOutcome{}, fmt.Errorf("%w: self-recovery mode required", ErrCredentials)
	}
	if mode == SelfRecoveryOff || t.DisableRotation {
		return SelfRecoveryOutcome{State: SelfRecoveryDisabled}, nil
	}
	if watermark == nil {
		return SelfRecoveryOutcome{}, fmt.Errorf("%w: heartbeat watermark source required", ErrCredentials)
	}
	c := t.Credentials
	// decide is re-run under the lock; unlocked it only avoids taking
	// the lock every idle poll.
	decide := func() (SelfRecoveryOutcome, *Record, *selfRecoveryState, string, bool, error) {
		rec, err := c.Read()
		if err != nil {
			return SelfRecoveryOutcome{}, nil, nil, "", true, err
		}
		eligible, why, err := c.selfRecoveryEligible(rec)
		if err != nil {
			return SelfRecoveryOutcome{}, nil, nil, "", true, err
		}
		if !eligible {
			return SelfRecoveryOutcome{State: SelfRecoveryNotEligible, Code: why}, nil, nil, "", true, nil
		}
		jkt, err := recordJKT(rec)
		if err != nil {
			return SelfRecoveryOutcome{}, nil, nil, "", true, err
		}
		st, err := c.readSelfRecoveryState()
		if err != nil {
			return SelfRecoveryOutcome{}, nil, nil, "", true, err
		}
		if st.JKT != jkt {
			// A different key (or no history): a fresh history.
			st = &selfRecoveryState{JKT: jkt}
		}
		if st.Halted {
			return SelfRecoveryOutcome{State: SelfRecoveryOwnerRequired, Code: st.Last}, nil, nil, "", true, nil
		}
		if now := int64(c.Clock()); now < st.NextAt {
			return SelfRecoveryOutcome{State: SelfRecoveryNotDue, NextAt: st.NextAt}, nil, nil, "", true, nil
		}
		return SelfRecoveryOutcome{}, rec, st, why, false, nil
	}
	if out, _, _, _, done, err := decide(); done || err != nil {
		return out, err
	}
	var out SelfRecoveryOutcome
	err := c.Locked(func() error {
		o, rec, st, why, done, err := decide()
		if err != nil {
			return err
		}
		if done {
			out = o
			return nil
		}
		wm, err := watermark()
		if err != nil {
			return err
		}
		if mode == SelfRecoveryDryRun {
			out = SelfRecoveryOutcome{State: SelfRecoveryWould, Code: why}
			return nil
		}
		out = t.selfRecoverLocked(ctx, rec, st, wm)
		return nil
	})
	if err != nil && IsLockHeld(err) {
		return SelfRecoveryOutcome{State: SelfRecoveryBusy}, nil
	}
	return out, err
}

// selfRecoverLocked: the attempt is counted and the next window
// persisted BEFORE any byte is sent; then one logical request (the
// nonce challenge may add a second POST); a 200 is adopted through
// Tokens() in the same lock.
func (t *AgentTransport) selfRecoverLocked(ctx context.Context, rec *Record, st *selfRecoveryState, wm Watermark) SelfRecoveryOutcome {
	c := t.Credentials
	now := int64(c.Clock())
	idx := st.Attempts
	if idx >= int64(len(SelfRecoveryBackoff)) {
		idx = int64(len(SelfRecoveryBackoff)) - 1
	}
	st.Attempts++
	st.NextAt = now + SelfRecoveryBackoff[idx]
	st.Last = "sent"
	if err := c.writeSelfRecoveryState(st); err != nil {
		return SelfRecoveryOutcome{State: SelfRecoveryRetry, Code: "state_write", NextAt: now, Err: err}
	}
	retry := func(code string, err error) SelfRecoveryOutcome {
		st.Last = code
		if werr := c.writeSelfRecoveryState(st); werr != nil && err == nil {
			err = werr
		}
		return SelfRecoveryOutcome{State: SelfRecoveryRetry, Code: code, NextAt: st.NextAt, Err: err}
	}
	instanceID := c.Binding.InstanceID
	statement := identity.SelfRecoveryStatement(c.Origin, c.SiteID, instanceID, wm.Sequence, wm.ReceiptID)
	payload := NewRecord()
	payload.Set("grant_type", identity.SelfRecoveryGrantType)
	payload.Set("client_id", identity.RenamedInstanceClientID)
	payload.Set("instance_id", instanceID)
	payload.Set("sequence", wm.Sequence)
	payload.Set("receipt_id", wm.ReceiptID)
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(t.Timeout*float64(time.Second)))
	value, err := t.requestAth(reqCtx, rec, licensing.TokenPath, payload, nil, &statement, nil)
	cancel()
	if err != nil {
		var se *StatusError
		if errors.As(err, &se) {
			if selfRecoveryTerminal[se.Code] {
				st.Halted = true
				st.Last = se.Code
				if werr := c.writeSelfRecoveryState(st); werr != nil {
					return SelfRecoveryOutcome{State: SelfRecoveryRetry, Code: "state_write", NextAt: st.NextAt, Err: werr}
				}
				return SelfRecoveryOutcome{State: SelfRecoveryOwnerRequired, Code: se.Code, Err: err}
			}
			if se.Code == "invalid_request" {
				// A center without the grant (or a shape bug): wait the
				// longest window, never escalate.
				st.NextAt = now + SelfRecoveryBackoff[len(SelfRecoveryBackoff)-1]
			}
			code := se.Code
			if code == "" {
				code = fmt.Sprintf("http_%d", se.Status)
			}
			return retry(code, err)
		}
		var amb *AmbiguousError
		if errors.As(err, &amb) {
			// The center may have retired the old chain and minted a pair
			// we never saw; only another self-recovery converges.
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
	*st = selfRecoveryState{JKT: st.JKT, Last: SelfRecoveryRecovered}
	if err := c.writeSelfRecoveryState(st); err != nil {
		// The grant is adopted (credentials.json is ready); only the
		// bookkeeping failed.
		return SelfRecoveryOutcome{State: SelfRecoveryRecovered, Err: err}
	}
	return SelfRecoveryOutcome{State: SelfRecoveryRecovered}
}
