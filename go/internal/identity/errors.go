package identity

import "errors"

// ErrPermission is the Go analog of Python's PermissionError for this
// package (the message matches the scaffold convention used by
// internal/licensing).
var ErrPermission = errors.New("permission error")

// ProofError is the Go analog of desktop_dpop.ProofError: a ValueError
// whose string form is its machine-readable code. Thumbprint is set only
// for the "use_dpop_nonce" challenge, where the caller is expected to mint
// a fresh nonce for that device key.
type ProofError struct {
	Code       string
	Thumbprint string
}

func (e *ProofError) Error() string { return e.Code }

// NewProofError returns the default invalid-proof error
// (Python ProofError()).
func NewProofError() *ProofError { return &ProofError{Code: "invalid_dpop_proof"} }

// PairingError is the Go analog of desktop_protocol.PairingError: a
// ValueError carrying an OAuth-style error code and an HTTP status.
// Its string form is the code, as in Python.
type PairingError struct {
	Code   string
	Status int
}

func (e *PairingError) Error() string { return e.Code }

// NewPairingError mirrors PairingError(code, status).
func NewPairingError(code string, status int) *PairingError {
	return &PairingError{Code: code, Status: status}
}

func pairingError(code string, status int) *PairingError {
	return &PairingError{Code: code, Status: status}
}

func errInvalidGrant() *PairingError { return &PairingError{Code: "invalid_grant", Status: 400} }

func errInvalidRequest() *PairingError {
	return &PairingError{Code: "invalid_request", Status: 400}
}

func errInvalidToken() *PairingError { return &PairingError{Code: "invalid_token", Status: 401} }

func errDeviceRevoked() *PairingError {
	return &PairingError{Code: "device_revoked", Status: 401}
}
