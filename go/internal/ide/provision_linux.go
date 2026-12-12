//go:build linux

package ide

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"openwises/platform/internal/runtimes"
)

var (
	ErrProvisionBusy         = errors.New("网页 IDE 正在开通，请稍后刷新页面再重试。")
	ErrProvisionPort         = errors.New("IDE 端口不可用，请管理员检查服务器配置。")
	ErrProvisionDependency   = errors.New("IDE 开通依赖尚未就绪；请管理员检查已有系统账号、服务和执行权限。")
	ErrProvisionPartial      = errors.New("IDE 开通尚未完成；部分私有配置可能已保存，请管理员检查后重试。")
	ErrProvisionUnknown      = errors.New("IDE 开通保存结果尚不明确；请管理员检查现有记录，勿自动重新分配密码。")
	ErrProvisionStartPending = errors.New("IDE 开通记录已保存，但服务启动失败；请使用显式启动操作恢复，勿重新开通。")
)

// Provisioner creates IDE access for an already-created OS account. It does
// not provision SSH accounts, install packages/units, alter sudo policy, or
// grant HTTP/account/model authority. All dependencies are service-owned.
type Provisioner struct {
	Service            *Service
	DB                 *sql.DB
	BasePort           int
	Bind, LockDir      string
	Home               func(string) (ManagedHome, error)
	Encrypt            func(string) ([]byte, error)
	Host               *Systemd
	Seed               *ProvisionSeedWorker
	ScheduleExtensions func(context.Context, int64, string) error
}
type Provisioned struct {
	port                                        int
	existing, prepared, stored, schedulePending bool
	password                                    string
}

func (r Provisioned) Port() int                      { return r.port }
func (r Provisioned) Existing() bool                 { return r.existing }
func (r Provisioned) Prepared() bool                 { return r.prepared }
func (r Provisioned) Stored() bool                   { return r.stored }
func (r Provisioned) ExtensionSchedulePending() bool { return r.schedulePending }

// TemporaryPassword is explicit sensitive access for the already-authorized
// caller only. Existing replay and every error result carry no plaintext.
func (r Provisioned) TemporaryPassword() string  { return r.password }
func (Provisioned) String() string               { return "IDEProvisioned(redacted)" }
func (r Provisioned) GoString() string           { return r.String() }
func (Provisioned) MarshalJSON() ([]byte, error) { return []byte(`{"type":"IDEProvisioned"}`), nil }

const temporaryAlphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"

func provisionPassword() (string, error) {
	for {
		var b strings.Builder
		for i := 0; i < 20; i++ {
			n, e := rand.Int(rand.Reader, big.NewInt(int64(len(temporaryAlphabet))))
			if e != nil {
				return "", ErrProvisionDependency
			}
			b.WriteByte(temporaryAlphabet[n.Int64()])
		}
		p := b.String()
		if validateOwnPassword(p) == nil {
			return p, nil
		}
	}
}
func provisionLock(directory string, id int64) (*os.File, error) {
	if id <= 0 || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, ErrProvisionDependency
	}
	if e := os.MkdirAll(directory, 0700); e != nil {
		return nil, ErrProvisionDependency
	}
	resolved, e := filepath.EvalSymlinks(directory)
	if e != nil || resolved != directory {
		return nil, ErrProvisionDependency
	}
	info, e := os.Lstat(directory)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrProvisionDependency
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return nil, ErrProvisionDependency
	}
	fd, e := syscall.Open(filepath.Join(directory, fmt.Sprintf("%d.lock", id)), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return nil, ErrProvisionDependency
	}
	f := os.NewFile(uintptr(fd), "ide-provision-lock")
	info, e = f.Stat()
	if e != nil {
		f.Close()
		return nil, ErrProvisionDependency
	}
	st, ok = info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || st.Nlink != 1 || int(st.Uid) != os.Geteuid() {
		f.Close()
		return nil, ErrProvisionDependency
	}
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		if e == syscall.EWOULDBLOCK || e == syscall.EAGAIN {
			return nil, ErrProvisionBusy
		}
		return nil, ErrProvisionDependency
	}
	return f, nil
}
func (p *Provisioner) Provision(ctx context.Context, id int64, actor string) (Provisioned, error) {
	if p == nil || p.Service == nil || p.DB == nil || !(&OwnPasswordSetter{Service: p.Service, DB: p.DB}).sameRepository() {
		return Provisioned{}, ErrConfiguration
	}
	if !p.Service.Enabled {
		return Provisioned{}, ErrDisabled
	}
	lock, e := provisionLock(p.LockDir, id)
	if e != nil {
		return Provisioned{}, e
	}
	defer lock.Close()
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	unlock := p.Service.lock(id)
	defer unlock()
	u, e := p.Service.user(ctx, id)
	if e != nil {
		return Provisioned{}, e
	}
	if e = p.Service.eligible(u); e != nil {
		return Provisioned{}, e
	}
	existing, e := p.Service.Repo.IDE(ctx, id)
	if e == nil {
		if !validAccess(existing) {
			return Provisioned{}, ErrNotProvisioned
		}
		return Provisioned{port: existing.Port, existing: true, stored: true}, nil
	}
	if !errors.Is(e, ErrNotProvisioned) {
		return Provisioned{}, ErrConfiguration
	}
	if p.Host == nil || p.Host.runner == nil || p.Service.Configurer == nil || p.Seed == nil || p.Encrypt == nil {
		return Provisioned{}, ErrProvisionDependency
	}
	addr, parseErr := netip.ParseAddr(p.Bind)
	if parseErr != nil || addr.Zone() != "" {
		return Provisioned{}, ErrConfiguration
	}
	if p.BasePort <= 0 || p.BasePort >= 65535 || id > int64(65535-p.BasePort) {
		return Provisioned{}, ErrProvisionPort
	}
	port := p.BasePort + int(id)
	var occupied int
	err := p.DB.QueryRowContext(ctx, `SELECT 1 FROM main.ide_access WHERE port=? LIMIT 1`, port).Scan(&occupied)
	if err == nil {
		return Provisioned{}, ErrProvisionPort
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Provisioned{}, ErrConfiguration
	}
	if actor == "" {
		actor = "system"
	}
	if len(actor) > 180 || !utf8.ValidString(actor) || strings.IndexFunc(actor, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return Provisioned{}, ErrConfiguration
	}
	sys, _ := SystemUsername(u.Username)
	lookup := p.Home
	if lookup == nil {
		lookup = LookupManagedHome
	}
	home, e := lookup(sys)
	if e != nil || home.UID == 0 {
		return Provisioned{}, ErrProvisionDependency
	}
	if e = ownPasswordPreflight(home); e != nil {
		return Provisioned{}, ErrProvisionDependency
	}
	if e = p.Host.preflightProvision(ctx, sys); e != nil {
		return Provisioned{}, e
	}
	if e = p.Seed.Preflight(sys, home); e != nil {
		return Provisioned{}, e
	}
	password, e := provisionPassword()
	if e != nil {
		return Provisioned{}, e
	}
	encrypted, e := p.Encrypt(password)
	if e != nil || len(encrypted) == 0 || bytes.Equal(encrypted, []byte(password)) {
		return Provisioned{}, ErrProvisionDependency
	}
	hashed, e := bcrypt.GenerateFromPassword([]byte(password), 12)
	if e != nil {
		return Provisioned{}, ErrProvisionDependency
	}
	//Account/OS binding may change while crypto or preparation runs.
	fresh, e := p.Service.user(ctx, id)
	if e != nil || fresh.Username != u.Username {
		return Provisioned{}, ErrIdentity
	}
	if e = p.Service.eligible(fresh); e != nil {
		return Provisioned{}, e
	}
	again, e := lookup(sys)
	if e != nil || again != home {
		return Provisioned{}, ErrIdentity
	}
	out := Provisioned{port: port, prepared: true}
	if _, e = runtimes.ApplyCodeServerConfig(runtimes.CodeServerConfigRequest{Root: home.Path, OwnerUID: home.UID, OwnerGID: home.GID, Bind: p.Bind, Port: port, Password: password}); e != nil {
		return out, fmt.Errorf("%w (code-server config: %v)", ErrProvisionPartial, e)
	}
	var lang sql.NullString
	if p.DB != nil {
		_ = p.DB.QueryRowContext(ctx, "SELECT lang FROM main.users WHERE id=?", id).Scan(&lang)
	}
	if e = provisionBootstrap(home, codeServerLocale(lang.String)); e != nil {
		return out, fmt.Errorf("%w (workspace bootstrap: %v)", ErrProvisionPartial, e)
	}
	if e = p.Service.Configurer.ConfigureExisting(ctx, id, u.Username); e != nil {
		return out, fmt.Errorf("%w (codex configure: %v)", ErrProvisionPartial, e)
	}
	if e = p.Seed.Seed(ctx, sys, home); e != nil {
		return out, fmt.Errorf("%w (extension seed: %v)", ErrProvisionPartial, e)
	}
	fresh, e = p.Service.user(ctx, id)
	if e != nil || fresh.Username != u.Username {
		return out, ErrIdentity
	}
	if e = p.Service.eligible(fresh); e != nil {
		return out, e
	}
	again, e = lookup(sys)
	if e != nil || again != home {
		return out, ErrIdentity
	}
	if e = p.saveProvision(ctx, u, home, port, string(hashed), encrypted, actor); e != nil {
		return out, e
	}
	out.stored = true
	fresh, e = p.Service.user(ctx, id)
	if e != nil || fresh.Username != u.Username {
		return out, ErrIdentity
	}
	if e = p.Service.eligible(fresh); e != nil {
		return out, e
	}
	if e = p.Host.activateProvision(ctx, sys); e != nil {
		return out, ErrProvisionStartPending
	}
	out.password = password
	if p.ScheduleExtensions == nil || p.ScheduleExtensions(ctx, id, u.Username) != nil {
		out.schedulePending = true
		p.DB.ExecContext(ctx, `INSERT INTO main.audit_log(actor,action,target,detail,created_at) VALUES(?,?,?,?,?)`, "system", "ide.extensions_schedule_failed", u.Username, "Deployment-owned default extension installer requires explicit scheduling", p.now())
	}
	return out, nil
}
func (p *Provisioner) now() int64 {
	if p.Service.Now != nil {
		return p.Service.Now().Unix()
	}
	return timeNowUnix()
}
func (p *Provisioner) saveProvision(ctx context.Context, u User, home ManagedHome, port int, hash string, encrypted []byte, actor string) error {
	c, e := p.DB.Conn(ctx)
	if e != nil {
		return ErrProvisionPartial
	}
	defer c.Close()
	if _, e = c.ExecContext(ctx, "BEGIN IMMEDIATE"); e != nil {
		return ErrProvisionPartial
	}
	committed := false
	defer func() {
		if !committed {
			if _, e := c.ExecContext(context.Background(), "ROLLBACK"); e != nil {
				provisionDiscard(c)
			}
		}
	}()
	var name, status, key string
	var expiry sql.NullInt64
	var ssh, plan bool
	e = c.QueryRowContext(ctx, `SELECT u.username,u.status,u.expires_at,COALESCE(u.ssh_access,0)!=0,COALESCE(p.ssh_access,0)!=0,COALESCE((SELECT key_id FROM main.gateway_keys k WHERE k.user_id=u.id AND key_id IS NOT NULL LIMIT 1),'') FROM main.users u LEFT JOIN main.plans p ON p.id=u.plan_id WHERE u.id=?`, u.ID).Scan(&name, &status, &expiry, &ssh, &plan, &key)
	if e != nil || name != u.Username {
		return ErrProvisionPartial
	}
	if e = p.Service.eligible(User{ID: u.ID, Username: name, Status: status, ExpiresAt: expiry.Int64, UserSSH: ssh, PlanSSH: plan, GatewayKey: strings.TrimSpace(key) != ""}); e != nil {
		return e
	}
	var count int
	if e = c.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.ide_access WHERE user_id=? OR port=?`, u.ID, port).Scan(&count); e != nil || count != 0 {
		return ErrProvisionPartial
	}
	now := p.now()
	if _, e = c.ExecContext(ctx, `INSERT INTO main.ide_access(user_id,port,secret_enc,pw_hash,temp,updated_at) VALUES(?,?,?,?,1,?)`, u.ID, port, encrypted, hash, now); e != nil {
		return ErrProvisionPartial
	}
	if _, e = c.ExecContext(ctx, `INSERT INTO main.audit_log(actor,action,target,detail,created_at) VALUES(?,?,?,?,?)`, actor, "ide.provision", u.Username, fmt.Sprintf("port=%d", port), now); e != nil {
		return ErrProvisionPartial
	}
	var storedPort, temporary int
	var storedHash string
	var storedCipher []byte
	var updated int64
	if e = c.QueryRowContext(ctx, `SELECT port,pw_hash,secret_enc,temp,updated_at FROM main.ide_access WHERE user_id=?`, u.ID).Scan(&storedPort, &storedHash, &storedCipher, &temporary, &updated); e != nil || storedPort != port || storedHash != hash || !bytes.Equal(storedCipher, encrypted) || temporary != 1 || updated != now {
		return ErrProvisionPartial
	}
	if _, e = c.ExecContext(ctx, "COMMIT"); e != nil {
		return ErrProvisionUnknown
	}
	committed = true
	return nil
}
