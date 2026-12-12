// noderemoved.go: terminal and retryable token refusals (node 1.0.14,
// revised in 1.0.25 after the a production node incident of 2026-12-03).
//
// node_removed (HTTP 401/403 on POST /instance/v1/token: refresh with or
// without rotation_id, or the rotation resolve) is the centre's explicit
// removal answer: the registration is gone and the device key revoked
// (My nodes, or an administrator). It is the ONLY answer after which the
// agent moves credentials.json aside as credentials.removed.json
// (private, kept for diagnosis) and leaves node-removed.json with code
// "node_removed"; status then reports state "uninitialized", lock_reason
// "node_removed", next_action "reinstall", and node.sh needs a new
// install code (init writes a fresh record and drops the marker).
//
// device_revoked and device_expired are NOT a removal any more. An
// expired device (its expiry follows the licence) is answered
// device_revoked by older centres, so on 2026-12-03 a lapsed licence set
// the pilot node credentials aside. Both are now, like license_inactive, a
// retryable lock: the record keeps its chain point (and rotation_id),
// no new key is minted, and the rotation resolve retries with its
// backoff capped at InactiveRetryCapSeconds. Status reports lock_reason
// license_inactive / device_inactive and next_action "retry_soon".
//
// A record set aside by 1.0.14-1.0.24 on device_revoked (marker code
// "device_revoked") is restored by the self-heal (selfheal.go) once the
// centre resolves its chain point.
package connectivity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	// NodeRemovedCode is the centre's explicit removal refusal and the
	// local lock_reason after it.
	NodeRemovedCode = "node_removed"
	// LicenseInactiveCode is the centre's refusal for an inactive licence.
	LicenseInactiveCode = "license_inactive"
	// DeviceRevokedCode: revoked or expired device (older centres answer
	// an expired device with it too). Retryable since 1.0.25.
	DeviceRevokedCode = "device_revoked"
	// DeviceExpiredCode: an expired, never revoked device (centre
	// 2026-12-05, rotation resolve). Retryable.
	DeviceExpiredCode = "device_expired"
	// DeviceInactiveReason is the local lock_reason for both device codes.
	DeviceInactiveReason = "device_inactive"
	// InactiveRetryCapSeconds caps the resolve backoff while the cause
	// is an inactive licence or device (was a fixed hour before 1.0.25).
	InactiveRetryCapSeconds = 120
	// LicenseInactiveRetrySeconds is kept for callers; equal to the cap.
	LicenseInactiveRetrySeconds = InactiveRetryCapSeconds
)

// ErrNodeRemoved is returned once the agent recorded the removal.
var ErrNodeRemoved = errors.New("node removed by the platform (node_removed)")

// IsInactiveCode reports a retryable inactive licence / device refusal.
func IsInactiveCode(code string) bool {
	return code == LicenseInactiveCode || code == DeviceRevokedCode || code == DeviceExpiredCode
}

// InactiveLockReason maps an inactive refusal to the status lock_reason.
func InactiveLockReason(code string) string {
	if code == LicenseInactiveCode {
		return LicenseInactiveCode
	}
	return DeviceInactiveReason
}

// NodeRemovedPath is the marker next to credentials.json.
func NodeRemovedPath(credentialsPath string) string {
	return filepath.Join(filepath.Dir(credentialsPath), "node-removed.json")
}

// RemovedCredentialsPath is where the revoked record is kept.
func RemovedCredentialsPath(credentialsPath string) string {
	return filepath.Join(filepath.Dir(credentialsPath), "credentials.removed.json")
}

// NodeRemoved reports whether the removal marker exists (status only).
func (c *AgentCredentials) NodeRemoved() bool {
	st, err := os.Lstat(NodeRemovedPath(c.Path))
	return err == nil && st.Mode().IsRegular()
}

// isNodeRemovedSignal: the centre's explicit removal (401 or 403).
func isNodeRemovedSignal(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && (se.Status == 403 || se.Status == 401) && se.Code == NodeRemovedCode
}

// isDeviceRevoked: device_revoked or device_expired (401 or 403). Since
// 1.0.25 a retryable lock, never a removal: an older centre answers an
// expired device (lapsed licence) with device_revoked.
func isDeviceRevoked(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && (se.Status == 403 || se.Status == 401) &&
		(se.Code == DeviceRevokedCode || se.Code == DeviceExpiredCode)
}

func isLicenseInactive(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == 403 && se.Code == LicenseInactiveCode
}

// isInactive: licence or device inactive (retryable, capped backoff).
func isInactive(err error) bool { return isLicenseInactive(err) || isDeviceRevoked(err) }

// inactiveDelay is the resolve backoff for an inactive cause: the
// ordinary step, capped at InactiveRetryCapSeconds.
func inactiveDelay(step int64) int64 {
	if step > InactiveRetryCapSeconds {
		return InactiveRetryCapSeconds
	}
	return step
}

// removeNodeLocked records the terminal removal. The caller holds the
// credential lock. The marker is written first (a crash between the two
// steps leaves marker + record: the next refusal repeats the move), then
// the record is renamed aside and the directory synced.
func (c *AgentCredentials) removeNodeLocked(code string) error {
	if code == "" {
		code = NodeRemovedCode
	}
	rec := NewRecord()
	rec.Set("schema_version", int64(1))
	rec.Set("at", int64(c.Clock()))
	rec.Set("code", code)
	raw, err := rec.MarshalJSON()
	if err != nil {
		return err
	}
	if err := c.writePrivateAtomic(NodeRemovedPath(c.Path), append(raw, '\n')); err != nil {
		return err
	}
	if _, err := os.Lstat(c.Path); err == nil {
		if err := os.Rename(c.Path, RemovedCredentialsPath(c.Path)); err != nil {
			return err
		}
	}
	if err := FsyncDir(filepath.Dir(c.Path)); err != nil {
		return err
	}
	return fmt.Errorf("%w", ErrNodeRemoved)
}

// clearNodeRemoved drops the marker once a fresh record exists.
func (c *AgentCredentials) clearNodeRemoved() {
	if err := os.Remove(NodeRemovedPath(c.Path)); err == nil {
		_ = FsyncDir(filepath.Dir(c.Path))
	}
}

// writePrivateAtomic writes raw privately and atomically (temp file,
// fsync, rename, directory fsync).
func (c *AgentCredentials) writePrivateAtomic(path string, raw []byte) error {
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
