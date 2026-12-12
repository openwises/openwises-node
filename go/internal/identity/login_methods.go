// login_methods.go is a behavior-equivalent Go port of
// platform/app/openwises_identity/login_methods.py (8 lines): the shared
// identity invariants. Storage/session adapters remain site-specific.
package identity

import (
	"encoding/json"
	"errors"
	"fmt"
)

// RequireRemainingLoginMethod ports
// login_methods.require_remaining_login_method: the last usable login
// method cannot be removed.
func RequireRemainingLoginMethod(passwordAvailable bool, passkeyCount, oauthCount int64) error {
	if passkeyCount < 0 || oauthCount < 0 {
		return errors.New("Invalid login method count")
	}
	if !passwordAvailable && passkeyCount+oauthCount < 1 {
		return errors.New("请先添加另一种可用登录方式，再移除最后一种登录方式。")
	}
	return nil
}

// RequireRecentIdentityAuth ports
// login_methods.require_recent_identity_auth: identity-sensitive changes
// require a login no older than maximumAge seconds. The session is the
// adapter's session map; a missing auth_at counts as 0, exactly as in
// Python. Failures are ErrPermission (Python's PermissionError), except a
// non-numeric auth_at, which is a type error as in Python.
func RequireRecentIdentityAuth(session map[string]any, now, maximumAge int64) error {
	if !sessionUIDPresent(session) {
		return fmt.Errorf("%w: 请重新登录后修改登录方式。", ErrPermission)
	}
	authAt, err := sessionAuthAt(session)
	if err != nil {
		return err
	}
	if now-authAt >= maximumAge {
		return fmt.Errorf("%w: 请重新登录后修改登录方式。", ErrPermission)
	}
	return nil
}

// sessionUIDPresent mirrors Python's truthiness check on session["uid"].
func sessionUIDPresent(session map[string]any) bool {
	switch v := session["uid"].(type) {
	case nil:
		return false
	case string:
		return v != ""
	case bool:
		return v
	case int64:
		return v != 0
	case int:
		return v != 0
	case float64:
		return v != 0
	}
	return true
}

// sessionAuthAt mirrors Python's session.get("auth_at", 0) arithmetic:
// bools count as their integer value (bool is an int subclass in Python
// and this function performs no type check of its own); any other
// non-numeric type is a type error.
func sessionAuthAt(session map[string]any) (int64, error) {
	switch v := session["auth_at"].(type) {
	case nil:
		return 0, nil
	case int64:
		return v, nil
	case int:
		return int64(v), nil
	case bool:
		if v {
			return 1, nil
		}
		return 0, nil
	case float64:
		return int64(v), nil
	case json.Number:
		// A JSON-decoded session carries integers as json.Number; that
		// is Python's int for this purpose.
		if !integerSyntax.MatchString(v.String()) {
			break
		}
		if n, err := v.Int64(); err == nil {
			return n, nil
		}
	}
	return 0, fmt.Errorf("unsupported auth_at type %T", session["auth_at"])
}
