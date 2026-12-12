// Package ide supplies the instance IDE lifecycle adapter. The instance HTTP
// owner must authenticate the acting administrator/account before calling it.
// No background updater is permitted to call StartExplicit.
package ide

import (
	"context"
	"errors"
	"regexp"
	"sync"
	"time"
)

var (
	ErrDisabled       = errors.New("服务器未启用网页 IDE（OPENWISES_IDE_ENABLED）")
	ErrMissingUser    = errors.New("用户不存在")
	ErrInactive       = errors.New("用户未处于有效激活状态，不能开通或启动网页 IDE。")
	ErrInvited        = errors.New("请先让用户通过邀请链接激活账号；激活后自动生成 API Key 并开通网页 IDE。")
	ErrSSH            = errors.New("用户没有服务器权限，不能开通或启动网页 IDE。")
	ErrGateway        = errors.New("用户缺少有效网关 Key，请先检查激活状态和网关配置。")
	ErrNotProvisioned = errors.New("工作台尚未开通，请联系管理员检查开通状态")
	ErrConfiguration  = errors.New("IDE 配置接线尚未就绪")
	ErrIdentity       = errors.New("IDE 用户身份不匹配")
)
var usernamePattern = regexp.MustCompile(`^[a-z0-9_]{3,20}$`)

func SystemUsername(name string) (string, error) {
	if !usernamePattern.MatchString(name) {
		return "", ErrIdentity
	}
	return "u_" + name, nil
}

type User struct {
	ID                           int64
	Username, Status             string
	ExpiresAt                    int64
	UserSSH, PlanSSH, GatewayKey bool
}
type Access struct {
	Port      int
	Temporary bool
}
type Repository interface {
	User(context.Context, int64) (User, error)
	IDE(context.Context, int64) (Access, error)
}

// Host executes only validated fixed systemd operations; it never installs or
// changes an OS account, writes credentials, or removes user files.
type Host interface {
	Service(context.Context, string, string) (string, error)
}

// Configurer performs the existing account-bound runtime configuration path.
// It must return an error when unavailable; no successful no-op fallback exists.
type Configurer interface {
	ConfigureExisting(context.Context, int64, string) error
}
type Status struct {
	Provisioned bool
	Port        int
	Temporary   bool
	Service     string
}
type Service struct {
	Repo       Repository
	Host       Host
	Configurer Configurer
	Enabled    bool
	Now        func() time.Time
	locks      sync.Map
}

func (s *Service) lock(id int64) func() {
	v, _ := s.locks.LoadOrStore(id, &sync.Mutex{})
	m := v.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}
func (s *Service) user(ctx context.Context, id int64) (User, error) {
	if id <= 0 || s.Repo == nil {
		return User{}, ErrMissingUser
	}
	u, e := s.Repo.User(ctx, id)
	if e != nil {
		return User{}, e
	}
	if u.ID != id {
		return User{}, ErrIdentity
	}
	if _, e = SystemUsername(u.Username); e != nil {
		return User{}, e
	}
	return u, nil
}
func (s *Service) eligible(u User) error {
	if !s.Enabled {
		return ErrDisabled
	}
	if u.Status == "invited" {
		return ErrInvited
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	if u.Status != "active" || u.ExpiresAt <= now.Unix() {
		return ErrInactive
	}
	if !u.UserSSH && !u.PlanSSH {
		return ErrSSH
	}
	if !u.GatewayKey {
		return ErrGateway
	}
	return nil
}
func validAccess(a Access) bool { return a.Port > 0 && a.Port <= 65535 }
func (s *Service) Status(ctx context.Context, id int64) (Status, error) {
	u, e := s.user(ctx, id)
	if e != nil {
		return Status{}, e
	}
	a, e := s.Repo.IDE(ctx, id)
	if errors.Is(e, ErrNotProvisioned) {
		return Status{Service: "not_provisioned"}, nil
	}
	if e != nil {
		return Status{}, e
	}
	if !validAccess(a) {
		return Status{}, ErrNotProvisioned
	}
	state := "unknown"
	if s.Host != nil {
		sys, _ := SystemUsername(u.Username)
		if v, err := s.Host.Service(ctx, "is-active", sys); err == nil {
			state = v
		}
	}
	return Status{Provisioned: true, Port: a.Port, Temporary: a.Temporary, Service: state}, nil
}

// StartExplicit is for an authenticated explicit user/admin action, never an
// update, reconnect, startup hook or restored Desktop window.
func (s *Service) StartExplicit(ctx context.Context, id int64) error {
	unlock := s.lock(id)
	defer unlock()
	u, e := s.user(ctx, id)
	if e != nil {
		return e
	}
	if e = s.eligible(u); e != nil {
		return e
	}
	a, e := s.Repo.IDE(ctx, id)
	if e != nil {
		return e
	}
	if !validAccess(a) {
		return ErrNotProvisioned
	}
	if s.Configurer == nil || s.Host == nil {
		return ErrConfiguration
	}
	if e = s.Configurer.ConfigureExisting(ctx, id, u.Username); e != nil {
		return e
	}
	// Re-read authoritative account/plan/key and binding after configuration.
	current, e := s.user(ctx, id)
	if e != nil {
		return e
	}
	if current.Username != u.Username {
		return ErrIdentity
	}
	if e = s.eligible(current); e != nil {
		return e
	}
	again, e := s.Repo.IDE(ctx, id)
	if e != nil {
		return e
	}
	if again.Port != a.Port || !validAccess(again) {
		return ErrIdentity
	}
	sys, _ := SystemUsername(u.Username)
	if _, e = s.Host.Service(ctx, "enable", sys); e != nil {
		return e
	}
	_, e = s.Host.Service(ctx, "start", sys)
	return e
}

// StopExplicit also disables boot activation, including for expired/suspended
// accounts. Both operations are attempted, so a stop failure cannot skip disable.
func (s *Service) StopExplicit(ctx context.Context, id int64) error {
	unlock := s.lock(id)
	defer unlock()
	u, e := s.user(ctx, id)
	if e != nil {
		return e
	}
	if s.Host == nil {
		return ErrConfiguration
	}
	sys, _ := SystemUsername(u.Username)
	_, stop := s.Host.Service(ctx, "stop", sys)
	_, disable := s.Host.Service(ctx, "disable", sys)
	return errors.Join(stop, disable)
}
