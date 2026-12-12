//go:build linux

package instanceide

import (
	"context"
	"errors"
	"fmt"

	"openwises/platform/internal/ide"
	"openwises/platform/internal/instanceweb"
)

// RC7 wiring of Root's protected portal own-password job (0a27799) and
// admin IDE service job (2fd2262). Both OFF unless their option is set;
// with neither set, the instance web behaves exactly as RC6.

// RC7Options are the cmd/instance flags.
type RC7Options struct {
	OwnPasswordJob                        bool
	OwnPasswordJobPath, OwnPasswordJobSHA string
	OwnPasswordConfigPath                 string
	ServiceJob                            bool
	ServiceJobPath, ServiceJobSHA         string
	ServiceConfigPath                     string
}

// WireRC7 installs the enabled jobs after a startup check of the pinned
// binary and configuration (a refusal stops the service, never a partial
// setup).
func WireRC7(a *instanceweb.App, cfg Config, o RC7Options) error {
	svc := service(cfg)
	if o.OwnPasswordJob {
		mk := func(auth instanceweb.OwnPasswordAuthorizer) (*ide.OwnPasswordJobCaller, error) {
			return ide.NewOwnPasswordJobCaller(svc, cfg.DB, &ide.OwnPasswordJobCallerOptions{Enabled: true,
				JobPath: o.OwnPasswordJobPath, JobSHA256: o.OwnPasswordJobSHA, ConfigPath: o.OwnPasswordConfigPath,
				Authorize: func(c context.Context, id int64, name string) (ide.OwnPasswordRequestData, error) {
					d, err := auth(c, id, name)
					return ide.OwnPasswordRequestData{UserID: d.UserID, Cookie: d.Cookie, CSRF: d.CSRF,
						PasswordRevision: d.PasswordRevision, AccountPassword: d.AccountPassword,
						NewPassword: d.NewPassword, NewConfirm: d.NewConfirm}, err
				}})
		}
		if _, err := mk(func(context.Context, int64, string) (instanceweb.OwnPasswordRequest, error) {
			return instanceweb.OwnPasswordRequest{}, errors.New("startup check only")
		}); err != nil {
			return fmt.Errorf("ide own-password job: %w", err)
		}
		instanceweb.IdeSetOwnPasswordJob(a, func(ctx context.Context, uid int64, username, pw string, auth instanceweb.OwnPasswordAuthorizer) error {
			caller, err := mk(auth)
			if err != nil {
				return jobErr(err)
			}
			_, err = caller.SetOwnPassword(ctx, uid, username, pw)
			return jobErr(err)
		})
	}
	if o.ServiceJob {
		mk := func(auth instanceweb.ServiceJobAuthorizer) (*ide.ServiceJobCaller, error) {
			return ide.NewServiceJobCaller(svc, cfg.DB, &ide.ServiceJobCallerOptions{Enabled: true,
				JobPath: o.ServiceJobPath, JobSHA256: o.ServiceJobSHA, ConfigPath: o.ServiceConfigPath,
				Authorize: func(c context.Context, id int64, name, actor, action string) (ide.ServiceJobRequestData, error) {
					d, err := auth(c, id, name, actor, action)
					return ide.ServiceJobRequestData{AdminID: d.AdminID, AdminRevision: d.AdminRevision,
						Cookie: d.Cookie, CSRF: d.CSRF, Action: d.Action}, err
				}})
		}
		if _, err := mk(func(context.Context, int64, string, string, string) (instanceweb.ServiceJobRequest, error) {
			return instanceweb.ServiceJobRequest{}, errors.New("startup check only")
		}); err != nil {
			return fmt.Errorf("ide service job: %w", err)
		}
		instanceweb.UsrSetAdminIDEService(a, func(ctx context.Context, uid int64, username, actor, action string, auth instanceweb.ServiceJobAuthorizer) error {
			caller, err := mk(auth)
			if err != nil {
				return jobErr(err)
			}
			_, err = caller.Control(ctx, uid, username, actor, action)
			return jobErr(err)
		})
	}
	return nil
}

// jobErr maps the protected jobs' refusals to Python-visible texts. A
// session/CSRF/password that no longer validates asks to sign in again;
// the rest go through MapError like the other IDE paths, and the
// job-specific sentinels keep their own text.
func jobErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ide.ErrAdminResetAuthorization):
		return instanceweb.IdeErr("请重新登录管理员账号。")
	case errors.Is(err, ide.ErrPasswordReauthentication), errors.Is(err, ide.ErrOwnPasswordConfirmation),
		errors.Is(err, ide.ErrServiceJobUnknown), errors.Is(err, ide.ErrServiceJobDependency):
		return instanceweb.IdeErr(err.Error())
	}
	return MapError(err)
}
