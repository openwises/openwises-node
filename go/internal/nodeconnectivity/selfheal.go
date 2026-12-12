// selfheal.go: restore credentials set aside by mistake (node 1.0.25).
//
// Agents 1.0.14-1.0.24 treated any device_revoked answer as "removed
// under My nodes": credentials.json was moved to credentials.removed.json
// and node-removed.json written with code "device_revoked". An older
// centre also answers device_revoked for an EXPIRED device (its expiry
// follows the licence), so on 2026-12-03 a lapsed licence on a production node set
// valid credentials aside; once the licence and device were renewed the
// node never asked again.
//
// The self-heal asks the centre whether the set-aside device is valid
// and restores the record only when the centre proves it is:
//
//   - Preconditions (anything else is left alone, fail closed): no
//     credentials.json; node-removed.json is a regular file whose code is
//     exactly "device_revoked" (the ambiguous legacy code; "node_removed"
//     written since 1.0.25, or anything unknown, is a real removal);
//     credentials.removed.json is a regular private file that parses as
//     this binding's record, in phase rotating or exchanging (it was set
//     aside in the middle of a token call).
//   - The question is the rotation resolve (rotationresolve.go) for the
//     record's persisted chain point, proved by its device key. There is
//     no read-only authenticated instance call that works with a record
//     whose 300 s access token expired long ago; the resolve is the
//     narrowest one that proves the key, never revokes, is idempotent for
//     the chain point, and refuses a removed node (node_removed), a
//     changed binding, an inactive licence or device, or a stale copy.
//   - It runs on a private copy (credentials.selfheal.json) under the
//     credential lock, so credentials.json never exists before the centre
//     answered 200. On success: atomic rename copy -> credentials.json
//     (0600, directory fsynced), then credentials.removed.json, the
//     marker and the resolve backoff are removed.
//   - node_removed: the copy is set aside again and the marker rewritten
//     with code node_removed, so it is never asked again. invalid_grant,
//     binding_changed, binding_not_verified, rotation_stale: halted for
//     good (self-heal.json). Inactive licence or device, rate limit or
//     transport errors: retried with the resolve backoff (inactive capped
//     at InactiveRetryCapSeconds), one request per window, persisted
//     before the request in self-heal.json.
package connectivity

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Self-heal outcomes.
const (
	SelfHealNotApplicable = "not_applicable" // nothing set aside by mistake
	SelfHealNotDue        = "not_due"        // inside the backoff window
	SelfHealRestored      = "restored"       // credentials.json restored
	SelfHealRetry         = "retry_later"    // no definitive answer yet
	SelfHealRefused       = "refused"        // definitive: stays removed
	SelfHealBusy          = "busy"           // credential lock held
)

// SelfHealOutcome is one SelfHealRemoved result.
type SelfHealOutcome struct {
	State string
	Code  string
	Err   error
}

// SelfHealStatePath is the self-heal backoff state file.
func SelfHealStatePath(credentialsPath string) string {
	return filepath.Join(filepath.Dir(credentialsPath), "self-heal.json")
}

func selfHealShadowPath(credentialsPath string) string {
	return filepath.Join(filepath.Dir(credentialsPath), "credentials.selfheal.json")
}

// RemovedMarkerCode reads node-removed.json's code ("" when absent or
// unreadable).
func (c *AgentCredentials) RemovedMarkerCode() string {
	raw, err := readPrivateSmall(NodeRemovedPath(c.Path), 4096)
	if err != nil {
		return ""
	}
	v, err := ParseOrderedJSON(raw)
	rec, ok := v.(*Record)
	if err != nil || !ok {
		return ""
	}
	code, _ := rec.Str("code")
	return code
}

// SelfHealPending reports a legacy set-aside that the self-heal may
// still restore (status only).
func (c *AgentCredentials) SelfHealPending() bool {
	if c.RemovedMarkerCode() != DeviceRevokedCode {
		return false
	}
	if st, err := os.Lstat(RemovedCredentialsPath(c.Path)); err != nil || !st.Mode().IsRegular() {
		return false
	}
	st, err := c.readBackoffState(SelfHealStatePath(c.Path))
	return err == nil && !st.Halted
}

// readPrivateSmall reads a regular, non-symlink file of at most limit
// bytes whose mode grants nothing to group or others.
func readPrivateSmall(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return nil, ErrCredentials
	}
	f, err := OpenPrivateFile(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, ErrCredentials
	}
	return raw, nil
}

// shadowTransport is a transport over another credential file with the
// same pinned context and HTTP stack.
func (t *AgentTransport) shadowTransport(creds *AgentCredentials) *AgentTransport {
	t.mu.Lock()
	rt := t.roundTrip
	t.mu.Unlock()
	return &AgentTransport{
		Credentials: creds, Origin: t.Origin, Enabled: t.Enabled, Timeout: t.Timeout,
		ConnectorZone: t.ConnectorZone, HasZone: t.HasZone, roundTrip: rt,
		RotationReconcile: t.RotationReconcile, RotationContext: t.RotationContext,
		clientRTGen: -1,
	}
}

// SelfHealRemoved runs at most one self-heal request (see file comment).
func (t *AgentTransport) SelfHealRemoved(ctx context.Context) (SelfHealOutcome, error) {
	if err := t.Gate(); err != nil {
		return SelfHealOutcome{}, err
	}
	c := t.Credentials
	if t.DisableRotation {
		return SelfHealOutcome{State: SelfHealNotApplicable, Code: "disabled"}, nil
	}
	if _, err := os.Lstat(c.Path); err == nil {
		c.finishSelfHeal()
		return SelfHealOutcome{State: SelfHealNotApplicable, Code: "record_present"}, nil
	}
	if c.RemovedMarkerCode() != DeviceRevokedCode {
		return SelfHealOutcome{State: SelfHealNotApplicable, Code: "marker"}, nil
	}
	var out SelfHealOutcome
	err := c.Locked(func() error {
		out = t.selfHealLocked(ctx)
		return nil
	})
	if err != nil && IsLockHeld(err) {
		return SelfHealOutcome{State: SelfHealBusy}, nil
	}
	return out, err
}

func (t *AgentTransport) selfHealLocked(ctx context.Context) SelfHealOutcome {
	c := t.Credentials
	notApplicable := func(code string) SelfHealOutcome {
		return SelfHealOutcome{State: SelfHealNotApplicable, Code: code}
	}
	// Re-check under the lock.
	if _, err := os.Lstat(c.Path); err == nil {
		return notApplicable("record_present")
	}
	if c.RemovedMarkerCode() != DeviceRevokedCode {
		return notApplicable("marker")
	}
	statePath := SelfHealStatePath(c.Path)
	st, err := c.readBackoffState(statePath)
	if err != nil {
		return SelfHealOutcome{State: SelfHealRefused, Code: "state_unreadable", Err: err}
	}
	if st.Halted {
		return SelfHealOutcome{State: SelfHealRefused, Code: st.Last}
	}
	if now := int64(c.Clock()); now < st.NextAt {
		return SelfHealOutcome{State: SelfHealNotDue, Code: st.Last}
	}
	raw, err := readPrivateSmall(RemovedCredentialsPath(c.Path), 1<<20)
	if err != nil {
		return notApplicable("removed_record")
	}
	shadowPath := selfHealShadowPath(c.Path)
	_ = os.Remove(shadowPath) // a copy left by a crash is redone
	if err := c.writePrivateAtomic(shadowPath, raw); err != nil {
		return SelfHealOutcome{State: SelfHealRetry, Code: "copy", Err: err}
	}
	keep := false
	defer func() {
		if !keep {
			if err := os.Remove(shadowPath); err == nil {
				_ = FsyncDir(filepath.Dir(shadowPath))
			}
		}
	}()
	shadow := *c
	shadow.Path = shadowPath
	rec, err := shadow.Read()
	if err != nil {
		// Not this binding's record, or not a record at all.
		return notApplicable("removed_record")
	}
	eligible, p, err := shadow.resolveEligible(rec)
	if err != nil || !eligible {
		return notApplicable("not_resolvable")
	}
	jkt, err := recordJKT(rec)
	if err != nil {
		return notApplicable("removed_record")
	}
	if key := historyKey(jkt, p); st.JKT != key {
		*st = selfRecoveryState{JKT: key}
	}
	st2 := t.shadowTransport(&shadow)
	ro := st2.resolveLocked(ctx, rec, st, p, statePath)
	switch {
	case ro.State == ResolveResolved:
		// The centre minted the current pair for this device: restore.
		if err := os.Rename(shadowPath, c.Path); err != nil {
			return SelfHealOutcome{State: SelfHealRetry, Code: "rename", Err: err}
		}
		keep = true
		dir := filepath.Dir(c.Path)
		if err := FsyncDir(dir); err != nil {
			return SelfHealOutcome{State: SelfHealRestored, Code: ro.Code, Err: err}
		}
		_ = os.Remove(RemovedCredentialsPath(c.Path))
		_ = os.Remove(NodeRemovedPath(c.Path))
		_ = os.Remove(RotationResolveStatePath(c.Path))
		*st = selfRecoveryState{JKT: st.JKT, Last: SelfHealRestored}
		_ = c.writeBackoffState(statePath, st)
		return SelfHealOutcome{State: SelfHealRestored, Code: ro.Code, Err: FsyncDir(dir)}
	case ro.Code == NodeRemovedCode || errors.Is(ro.Err, ErrNodeRemoved):
		// Real removal: removeNodeLocked moved the copy aside and wrote
		// the marker with code node_removed (never asked again).
		keep = true
		return SelfHealOutcome{State: SelfHealRefused, Code: NodeRemovedCode}
	case ro.State == ResolveHalted:
		return SelfHealOutcome{State: SelfHealRefused, Code: ro.Code, Err: ro.Err}
	}
	return SelfHealOutcome{State: SelfHealRetry, Code: ro.Code, Err: ro.Err}
}

// finishSelfHeal completes a restore interrupted after the rename (a
// crash left credentials.json next to the legacy marker and the old
// copy): only when self-heal.json records the restore.
func (c *AgentCredentials) finishSelfHeal() {
	if c.RemovedMarkerCode() != DeviceRevokedCode {
		return
	}
	st, err := c.readBackoffState(SelfHealStatePath(c.Path))
	if err != nil || st.Last != SelfHealRestored {
		return
	}
	_ = c.Locked(func() error {
		_ = os.Remove(RemovedCredentialsPath(c.Path))
		_ = os.Remove(NodeRemovedPath(c.Path))
		return FsyncDir(filepath.Dir(c.Path))
	})
}
