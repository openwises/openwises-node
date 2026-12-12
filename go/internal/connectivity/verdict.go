package connectivity

import "errors"

// Verdict is the closed set of trusted classifications produced by the
// Registry at enumerated return sites only (#28 F3-a, design R2.2/R3.1).
// It is assigned positionally where the decision is made and is never
// derived from an error chain, error text, a provider value or a panic
// value. The zero value is VerdictUnclassified.
type Verdict uint8

const (
	// VerdictUnclassified is anything not positively produced below.
	VerdictUnclassified Verdict = iota
	// VerdictDeny is a trusted local authority or consent denial.
	VerdictDeny
	// VerdictNonAuthority is a positively non-authority local fault.
	VerdictNonAuthority
)

// errCleanupPanicAfterDeny is the fixed sentinel returned when the
// cleanup of an already decided Deny panics. The recovered value is only
// compared with nil; it is never formatted, logged, wrapped or returned.
var errCleanupPanicAfterDeny = errors.New("registry cleanup failed after deny")

// cleanupAfterDeny runs one cleanup call of the inner authority branch of
// ReconcileClassified, after the Deny has been decided. A panic is
// converted into errCleanupPanicAfterDeny so the decided Deny survives.
// It is used only in that branch.
func cleanupAfterDeny(fn func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = errCleanupPanicAfterDeny
		}
	}()
	return fn()
}
