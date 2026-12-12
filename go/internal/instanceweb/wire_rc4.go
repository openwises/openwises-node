package instanceweb

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"sync"
)

// RC4 seams, all default OFF (nil): with none set, behaviour is RC3
// byte-for-byte.

// IdeCodexModels is Root's CodexModelAuthority.Models: the current
// server-selected model scope for the account (fresh strict usage
// observation). When set it replaces the kv-preference model in the
// /portal/ide/codex/prepare and ai/status paths; an error is
// connection_failed (fail closed).
type IdeCodexModels func(ctx context.Context, uid int64) (model string, permitted []string, responses bool, err error)

// AdminResetSession is the current admin session evidence handed to the
// privileged reset job (Root's PasswordResetSessionData).
type AdminResetSession struct {
	AdminID, AdminRevision int64
	Cookie, CSRF           string
}

// AdminResetAuthorizer is Root's PasswordResetRequestAuthorizer.
type AdminResetAuthorizer func(ctx context.Context, targetID int64, name, actor string) (AdminResetSession, error)

// AdminIDEReset replaces Host.AdminResetIDE: one authorized reset attempt
// for the target, with the request-bound authorizer.
type AdminIDEReset func(ctx context.Context, uid int64, username, actor string, authorize AdminResetAuthorizer) error

var (
	rc4Mu     sync.Mutex
	rc4Models = map[*App]IdeCodexModels{}
	rc4Reset  = map[*App]AdminIDEReset{}
)

// IdeSetCodexModels wires the model authority (nil: off).
func IdeSetCodexModels(a *App, f IdeCodexModels) {
	rc4Mu.Lock()
	defer rc4Mu.Unlock()
	if f == nil {
		delete(rc4Models, a)
		return
	}
	rc4Models[a] = f
}

func (a *App) ideCodexModels() IdeCodexModels {
	rc4Mu.Lock()
	defer rc4Mu.Unlock()
	return rc4Models[a]
}

// UsrSetAdminIDEReset wires the authenticated reset caller (nil: off, the
// usr host seam's AdminResetIDE is used as before).
func UsrSetAdminIDEReset(a *App, f AdminIDEReset) {
	rc4Mu.Lock()
	defer rc4Mu.Unlock()
	if f == nil {
		delete(rc4Reset, a)
		return
	}
	rc4Reset[a] = f
}

func (a *App) adminIDEReset() AdminIDEReset {
	rc4Mu.Lock()
	defer rc4Mu.Unlock()
	return rc4Reset[a]
}

var errResetNotAuthorized = errors.New("administrator session or request no longer valid")

// adminResetAuthorizer binds the authorizer to this request: on EVERY
// invocation it re-reads the admin session from the request cookie and
// re-validates it against the database (active admin, same name, current
// recovery revision, idle timeout, no forced password change), checks the
// submitted CSRF value against the session's CSRF, and checks the target
// and actor. Nothing is cached between invocations.
func (a *App) adminResetAuthorizer(r *http.Request, submittedCSRF string, wantUID int64, wantName string) AdminResetAuthorizer {
	return func(ctx context.Context, targetID int64, name, actor string) (AdminResetSession, error) {
		if ctx == nil || ctx.Err() != nil {
			return AdminResetSession{}, errResetNotAuthorized
		}
		s := a.admin(r) // fresh: cookie signature/age, DB row, revision, idle
		if s == nil || truthy(s.Value("must_change")) {
			return AdminResetSession{}, errResetNotAuthorized
		}
		csrf := s.Str("csrf")
		if csrf == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(submittedCSRF)) != 1 {
			return AdminResetSession{}, errResetNotAuthorized
		}
		if targetID != wantUID || name != wantName || actor != actorOf(s) {
			return AdminResetSession{}, errResetNotAuthorized
		}
		ck, err := r.Cookie(sessionCookie)
		if err != nil || ck.Value == "" {
			return AdminResetSession{}, errResetNotAuthorized
		}
		id, _ := toInt64(s.Value("admin_id"))
		rev, _ := toInt64(s.Value("admin_rev"))
		return AdminResetSession{AdminID: id, AdminRevision: rev, Cookie: ck.Value, CSRF: csrf}, nil
	}
}

// IdeCodexRuntimeOf returns the currently wired Codex runtime seam.
func IdeCodexRuntimeOf(a *App) IdeCodexRuntime { return a.ideDeps().codex }
