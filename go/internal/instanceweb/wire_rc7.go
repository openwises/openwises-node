package instanceweb

import (
	"context"
	"crypto/subtle"
	"net/http"
	"sync"
)

// RC7 seams for Root's protected jobs, all default OFF (nil): with none
// set, behaviour is RC6 byte-for-byte.

// OwnPasswordRequest is Root's OwnPasswordRequestData: the current portal
// session evidence plus the submitted fields, handed to the job.
type OwnPasswordRequest struct {
	UserID                                                                   int64
	Cookie, CSRF, PasswordRevision, AccountPassword, NewPassword, NewConfirm string
}

// OwnPasswordAuthorizer is Root's OwnPasswordRequestAuthorizer.
type OwnPasswordAuthorizer func(ctx context.Context, id int64, name string) (OwnPasswordRequest, error)

// IdeOwnPasswordJob replaces the in-process own-password setter for
// POST /portal/ide/password.
type IdeOwnPasswordJob func(ctx context.Context, uid int64, username, password string, authorize OwnPasswordAuthorizer) error

// ServiceJobRequest is Root's ServiceJobRequestData.
type ServiceJobRequest struct {
	AdminID, AdminRevision int64
	Cookie, CSRF, Action   string
}

// ServiceJobAuthorizer is Root's ServiceJobRequestAuthorizer.
type ServiceJobAuthorizer func(ctx context.Context, id int64, name, actor, action string) (ServiceJobRequest, error)

// AdminIDEService replaces Host.StartIDE / Host.StopIDE for the admin
// ide_start / ide_stop actions (action "start" or "stop").
type AdminIDEService func(ctx context.Context, uid int64, username, actor, action string, authorize ServiceJobAuthorizer) error

var (
	rc7Mu      sync.Mutex
	rc7OwnPW   = map[*App]IdeOwnPasswordJob{}
	rc7Service = map[*App]AdminIDEService{}
)

// IdeSetOwnPasswordJob wires the own-password job (nil: off).
func IdeSetOwnPasswordJob(a *App, f IdeOwnPasswordJob) {
	rc7Mu.Lock()
	defer rc7Mu.Unlock()
	if f == nil {
		delete(rc7OwnPW, a)
		return
	}
	rc7OwnPW[a] = f
}

func (a *App) ideOwnPasswordJob() IdeOwnPasswordJob {
	rc7Mu.Lock()
	defer rc7Mu.Unlock()
	return rc7OwnPW[a]
}

// UsrSetAdminIDEService wires the service job (nil: off).
func UsrSetAdminIDEService(a *App, f AdminIDEService) {
	rc7Mu.Lock()
	defer rc7Mu.Unlock()
	if f == nil {
		delete(rc7Service, a)
		return
	}
	rc7Service[a] = f
}

func (a *App) adminIDEService() AdminIDEService {
	rc7Mu.Lock()
	defer rc7Mu.Unlock()
	return rc7Service[a]
}

// currentAdmin re-validates, from the request cookie and the database, the
// admin session and the submitted CSRF value. Used by every admin job
// authorizer on every callback; nothing is cached.
func (a *App) currentAdmin(ctx context.Context, r *http.Request, submittedCSRF string) (*OMap, string, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, "", errResetNotAuthorized
	}
	s := a.admin(r) // cookie signature/age, DB row, name, revision, idle
	if s == nil || truthy(s.Value("must_change")) {
		return nil, "", errResetNotAuthorized
	}
	csrf := s.Str("csrf")
	if csrf == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(submittedCSRF)) != 1 {
		return nil, "", errResetNotAuthorized
	}
	ck, err := r.Cookie(sessionCookie)
	if err != nil || ck.Value == "" {
		return nil, "", errResetNotAuthorized
	}
	return s, ck.Value, nil
}

// adminServiceAuthorizer binds the service job to this request, target and
// action.
func (a *App) adminServiceAuthorizer(r *http.Request, submittedCSRF string, wantUID int64, wantName, wantAction string) ServiceJobAuthorizer {
	return func(ctx context.Context, targetID int64, name, actor, action string) (ServiceJobRequest, error) {
		s, cookie, err := a.currentAdmin(ctx, r, submittedCSRF)
		if err != nil {
			return ServiceJobRequest{}, err
		}
		if targetID != wantUID || name != wantName || actor != actorOf(s) || action != wantAction {
			return ServiceJobRequest{}, errResetNotAuthorized
		}
		id, _ := toInt64(s.Value("admin_id"))
		rev, _ := toInt64(s.Value("admin_rev"))
		return ServiceJobRequest{AdminID: id, AdminRevision: rev, Cookie: cookie, CSRF: s.Str("csrf"), Action: action}, nil
	}
}

// ownPasswordAuthorizer binds the own-password job to this request. On
// every callback it re-reads the portal session from the cookie and the
// user row (portalUser: signature/age, user present, not invited/deleted,
// password stamp current), refuses any status other than active, checks the
// submitted CSRF against the session and the account password against the
// CURRENT hash, and checks the target.
func (a *App) ownPasswordAuthorizer(r *http.Request, form usrForm) OwnPasswordAuthorizer {
	submittedCSRF := form.Str("csrf")
	account, pw, confirm := form.Str("account_password"), form.Str("new"), form.Str("new_confirm")
	return func(ctx context.Context, id int64, name string) (OwnPasswordRequest, error) {
		if ctx == nil || ctx.Err() != nil {
			return OwnPasswordRequest{}, errResetNotAuthorized
		}
		u, s, err := a.portalUser(r)
		if err != nil || u == nil || pyStr(u["status"]) != "active" {
			return OwnPasswordRequest{}, errResetNotAuthorized
		}
		csrf := s.Str("csrf")
		if csrf == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(submittedCSRF)) != 1 {
			return OwnPasswordRequest{}, errResetNotAuthorized
		}
		if usrInt(u["id"]) != id || pyStr(u["username"]) != name {
			return OwnPasswordRequest{}, errResetNotAuthorized
		}
		if !checkPassword(account, pyStr(u["password_hash"])) {
			return OwnPasswordRequest{}, errResetNotAuthorized
		}
		ck, err := r.Cookie(sessionCookie)
		if err != nil || ck.Value == "" {
			return OwnPasswordRequest{}, errResetNotAuthorized
		}
		return OwnPasswordRequest{UserID: id, Cookie: ck.Value, CSRF: csrf, PasswordRevision: s.Str("pw"),
			AccountPassword: account, NewPassword: pw, NewConfirm: confirm}, nil
	}
}
