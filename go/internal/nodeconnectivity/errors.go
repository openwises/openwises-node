// errors.go: connectivity error taxonomy.
//
// Python's openwises_connectivity raises two families: CredentialError
// (fixed message "instance_credentials_unavailable") for every credential,
// transport and connector guard failure, and PermissionError/ValueError
// for registry and validation failures. The Go port keeps them apart:
// ErrCredentials is the CredentialError analog (test with errors.Is);
// registry PermissionError maps to licensing.ErrPermission; plain
// validation failures (bad UUID, bad interval) are ordinary errors whose
// message names the rejected value, matching Python's ValueError sites.
package connectivity

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrCredentials is the Go analog of agent_credentials.CredentialError.
var ErrCredentials = errors.New("instance_credentials_unavailable")

// ErrTransportFailed: the request did not reach the platform (connection
// class failure twice in a row).
var ErrTransportFailed = fmt.Errorf("%w: transport failed", ErrCredentials)

// IsTransient reports whether err is a network blip or a platform hiccup
// (connection failure, unknown outcome, 5xx or 429) that a poll may
// simply retry; anything else is a definitive answer.
func IsTransient(err error) bool {
	if errors.Is(err, ErrTransportFailed) || IsConnClass(err) {
		return true
	}
	var ae *AmbiguousError
	if errors.As(err, &ae) {
		return true
	}
	var se *StatusError
	return errors.As(err, &se) && (se.Status >= 500 || se.Status == 429)
}

// ConnClassError marks a connection-class transport failure: the client
// is dropped and the request retried once, exactly like Python's
// (ConnectError, ConnectTimeout, ReadError, RemoteProtocolError) tuple.
// A lost RESPONSE (the ReadTimeout analog) must NOT be wrapped in this
// type: it is an ambiguous outcome that stays durably locked.
type ConnClassError struct {
	Op  string
	Err error
}

func (e *ConnClassError) Error() string {
	if e.Err != nil {
		return "connection failure during " + e.Op + ": " + e.Err.Error()
	}
	return "connection failure during " + e.Op
}

func (e *ConnClassError) Unwrap() error { return e.Err }

// AmbiguousError marks a TokenPath failure after the request bytes may
// have reached the center (#26 F1, contract R1.2 rule 5): the outcome
// is unknown, Request never retries it, and the record stays rotating.
// It is deliberately NOT a ConnClassError.
type AmbiguousError struct {
	Op  string
	Err error
}

func (e *AmbiguousError) Error() string {
	if e.Err != nil {
		return "ambiguous outcome during " + e.Op + ": " + e.Err.Error()
	}
	return "ambiguous outcome during " + e.Op
}

func (e *AmbiguousError) Unwrap() error { return e.Err }

// StatusError is a non-200 JSON response (#26 F1 S3). Its message is
// the pre-S3 "unexpected status" text and it still matches
// ErrCredentials; Code is the body's "error" string when the body is
// exactly {"error": <string>}, else "".
type StatusError struct {
	Status int
	Code   string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s: unexpected status %d", ErrCredentials.Error(), e.Status)
}

func (e *StatusError) Unwrap() error { return ErrCredentials }

// refusalCodePattern bounds what RefusalCode returns: the center's
// fixed refusal codes (network_consent_required, connector_pending,
// binding_mismatch, ...) are lowercase identifiers; anything else is
// not trusted as a code.
var refusalCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// RefusalCode returns the center's refusal code carried by err (a
// StatusError whose body was exactly {"error": code}), or "" when err
// carries none. The code is a fixed server string, never request data,
// so it is safe to log and to store in telemetry.
func RefusalCode(err error) string {
	var se *StatusError
	if errors.As(err, &se) && refusalCodePattern.MatchString(se.Code) {
		return se.Code
	}
	return ""
}

// IsConnClass reports whether err is (or wraps) a connection-class error.
func IsConnClass(err error) bool {
	var cc *ConnClassError
	return errors.As(err, &cc)
}

var canonicalUUIDPattern = regexp.MustCompile(
	`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// CanonicalUUID reports whether s is a lowercase hyphenated UUID in the
// exact form Python's str(uuid.UUID(s)) == s check accepts.
func CanonicalUUID(s string) bool { return canonicalUUIDPattern.MatchString(s) }

// StrictInt enforces Python's "type(v) is int" on a parsed JSON value:
// the literal must be a bare integer (no fraction, exponent or bool) that
// fits int64, mirroring the identity package's helper for this package's
// own ordered values.
func StrictInt(v any) (int64, bool) {
	// Go-native ints are ints (like Python ints); JSON floats are
	// rejected even when integral (Python rejects float type).
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case JSONNumber:
		if !integerLiteralPattern.MatchString(string(n)) {
			return 0, false
		}
		parsed, err := parseInt64(string(n))
		if err != nil {
			return 0, false
		}
		return parsed, true
	}
	return 0, false
}

var integerLiteralPattern = regexp.MustCompile(`^-?[0-9]+$`)

func parseInt64(s string) (int64, error) {
	var n int64
	var neg bool
	rest := s
	if strings.HasPrefix(rest, "-") {
		neg = true
		rest = rest[1:]
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid integer literal %q", s)
		}
		d := int64(c - '0')
		if n > (1<<63-1-d)/10 {
			return 0, fmt.Errorf("integer literal %q out of range", s)
		}
		n = n*10 + d
	}
	if neg {
		n = -n
	}
	return n, nil
}
