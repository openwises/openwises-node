// proxy_runtime.go is a behavior-equivalent Go port of
// platform/app/openwises_licensing/proxy_runtime.py (72 lines).
//
// Explicitly injected modproxy supervisor. No global runtime or activation.
//
// Port notes: Python raises LicenseBlocked; Go returns it as an error value
// (test with errors.As). The asyncio watch/run pair maps to goroutines and
// a context: the watcher polls Check until it fails, Run returns the
// operation result only after a final Check passes, and a losing operation
// result that can be closed is closed instead of orphaned (the Python
// aclose rule). One ordering approximation: when the operation and the
// watcher complete in the same instant, Python awaits the watcher first;
// Run checks for an already-failed watcher before accepting the operation
// result, which preserves that outcome.
package licensing

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
)

// LicenseBlocked is the Go analog of proxy_runtime.LicenseBlocked: the
// operation is denied with a machine-readable Reason.
type LicenseBlocked struct {
	Reason string
}

func (e *LicenseBlocked) Error() string { return e.Reason }

func blocked(reason string) error { return &LicenseBlocked{Reason: reason} }

// SnapshotLoader supplies the current authority snapshot; an error maps to
// authorization_unavailable, a nil snapshot to binding_mismatch (Python
// load_snapshot callables either return a snapshot or raise).
type SnapshotLoader func() (*AuthoritySnapshot, error)

// UserPlan is one row of the user/plan lookup. ExpiresAt is nil when the
// stored value is NULL or not an integer — both are user_plan_inactive in
// Python, which requires type(expires_at) is int. PlanSSH is nil for NULL.
type UserPlan struct {
	Status    string
	ExpiresAt *int64
	SSHAccess bool
	PlanSSH   *bool
}

// UserStore abstracts the instance's own user database (Python user_db
// connection factory) for the runtime checks.
type UserStore interface {
	// UserIDsByPort resolves ide_access rows for a port.
	UserIDsByPort(port int64) ([]string, error)
	// LookupUser returns the joined user/plan row, or (nil, nil) when the
	// user does not exist.
	LookupUser(userID string) (*UserPlan, error)
}

// VerifiedChecker is the slice of StateJournal the runtime needs.
type VerifiedChecker interface {
	CheckVerified(action string, trust *ReceiptTrust, binding *Binding, now, revision, entitlementEnd int64, status string) Decision
}

// ProxyLicenseRuntime is the injected license supervisor
// (Python proxy_runtime.ProxyLicenseRuntime).
type ProxyLicenseRuntime struct {
	Journal      VerifiedChecker
	Trust        *ReceiptTrust
	Binding      *Binding
	LoadSnapshot SnapshotLoader
	Users        UserStore
	Clock        func() float64
	PollSeconds  float64
}

// NewProxyLicenseRuntime validates the fixed binding and bounded polling
// (0 < pollSeconds <= 5).
func NewProxyLicenseRuntime(journal VerifiedChecker, trust *ReceiptTrust, binding *Binding, loadSnapshot SnapshotLoader, users UserStore, clock func() float64, pollSeconds float64) (*ProxyLicenseRuntime, error) {
	if !ValidBinding(binding) || !(pollSeconds > 0 && pollSeconds <= 5) {
		return nil, errors.New("Fixed binding and bounded polling required")
	}
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixNano()) / 1e9 }
	}
	return &ProxyLicenseRuntime{
		Journal: journal, Trust: trust, Binding: binding,
		LoadSnapshot: loadSnapshot, Users: users, Clock: clock,
		PollSeconds: pollSeconds,
	}, nil
}

// IdeUser ports ide_user: resolve a trusted registered port to its user id,
// never a browser-supplied user id. Returns "" unless exactly one row
// matches (Python returns None then).
func (r *ProxyLicenseRuntime) IdeUser(port int64) (string, error) {
	rows, err := r.Users.UserIDsByPort(port)
	if err != nil {
		return "", err
	}
	if len(rows) != 1 {
		return "", nil
	}
	return rows[0], nil
}

// Check ports ProxyLicenseRuntime.check: the operator license decision plus
// the end user's own plan/SSH grant (the operator license never replaces
// the end user's separate grant). Returns nil when allowed, otherwise a
// *LicenseBlocked error.
func (r *ProxyLicenseRuntime) Check(userID, action string) error {
	now := int64(r.Clock())
	snapshot, err := r.LoadSnapshot()
	if err != nil {
		return blocked("authorization_unavailable")
	}
	if snapshot == nil || snapshot.Binding != *r.Binding {
		return blocked("binding_mismatch")
	}
	decision := r.Journal.CheckVerified(action, r.Trust, r.Binding, now,
		snapshot.Revision, snapshot.EntitlementEnd, snapshot.Status)
	if !decision.Allowed {
		return blocked(decision.Reason)
	}
	row, err := r.Users.LookupUser(userID)
	if err != nil {
		return blocked("authorization_unavailable")
	}
	if row == nil || row.Status != "active" || row.ExpiresAt == nil || now >= *row.ExpiresAt {
		return blocked("user_plan_inactive")
	}
	if strings.HasPrefix(action, "ide.") && !row.SSHAccess && (row.PlanSSH == nil || !*row.PlanSSH) {
		return blocked("workspace_not_allowed")
	}
	return nil
}

// Watch ports watch: poll Check until it fails or the context ends.
func (r *ProxyLicenseRuntime) Watch(ctx context.Context, userID, action string) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(r.PollSeconds * float64(time.Second))):
		}
		if err := r.Check(userID, action); err != nil {
			return err
		}
	}
}

// Operation is the supervised unit of work (Python's operation coroutine).
type Operation func(ctx context.Context) (any, error)

func closeOrphan(v any) {
	if c, ok := v.(io.Closer); ok {
		_ = c.Close()
	}
}

// Run ports run: check, run the operation under the watcher, and check
// again before accepting its result (covers pending upstream headers /
// error bodies as well as the WS bridge).
func (r *ProxyLicenseRuntime) Run(ctx context.Context, operation Operation, userID, action string) (any, error) {
	if err := r.Check(userID, action); err != nil {
		return nil, err
	}
	opCtx, cancelOp := context.WithCancel(ctx)
	defer cancelOp()
	type opResult struct {
		val any
		err error
	}
	opDone := make(chan opResult, 1)
	go func() {
		v, err := operation(opCtx)
		opDone <- opResult{val: v, err: err}
	}()
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	watchDone := make(chan error, 1)
	go func() { watchDone <- r.Watch(watchCtx, userID, action) }()

	select {
	case werr := <-watchDone:
		if werr != nil {
			cancelOp()
			res := <-opDone
			if res.err == nil {
				closeOrphan(res.val)
			}
			return nil, werr
		}
		res := <-opDone
		if res.err != nil {
			return nil, res.err
		}
		if err := r.Check(userID, action); err != nil {
			closeOrphan(res.val)
			return nil, err
		}
		return res.val, nil
	case res := <-opDone:
		// Python awaits the watcher first when both finished together.
		select {
		case werr := <-watchDone:
			if werr != nil {
				if res.err == nil {
					closeOrphan(res.val)
				}
				return nil, werr
			}
		default:
		}
		if res.err != nil {
			return nil, res.err
		}
		if err := r.Check(userID, action); err != nil {
			closeOrphan(res.val)
			return nil, err
		}
		return res.val, nil
	}
}
