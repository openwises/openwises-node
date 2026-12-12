//go:build linux

// Package codexprocess acquires a fixed approved native app-server from an
// existing account's managed installation. It is not model/HTTP authorization,
// ownership-marker production or provider capability. Interactive startup may
// fill four absent preferences in the current OS user's existing private profile.
package codexprocess

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/codexnative"
)

const ExtensionVersion = "26.1007.21434"
const ApprovedNativeSHA256 = "73b73b048546993298234a295de01ef2424e7a8b29def9d0ecb1ca7cb77500d4"

var (
	ErrDisabled = errors.New("codexprocess: disabled")
	ErrAccount  = errors.New("codexprocess: current account is not eligible")
	ErrIdentity = errors.New("codexprocess: managed OS identity mismatch")
	ErrStorage  = errors.New("codexprocess: unsafe managed installation")
	ErrBinary   = errors.New("codexprocess: approved native integrity required")
	ErrProcess  = errors.New("codexprocess: native process failed")
	ErrReap     = errors.New("codexprocess: native process shutdown not confirmed")
)

type Options struct {
	Enabled bool
	Now     func() time.Time
}
type osAccount struct {
	home     string
	uid, gid uint32
}
type Factory struct {
	db      *sql.DB
	enabled bool
	now     func() time.Time
	lookup  func(string) (osAccount, error)
	digest  string
	grace   time.Duration
}

func New(db *sql.DB, opts *Options) (*Factory, error) {
	var o Options
	if opts != nil {
		o = *opts
	}
	if o.Enabled && db == nil {
		return nil, ErrAccount
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Factory{db: db, enabled: o.Enabled, now: o.Now, lookup: lookupAccount, digest: ApprovedNativeSHA256, grace: 3 * time.Second}, nil
}

var namePattern = regexp.MustCompile(`^[a-z0-9_]{3,20}$`)

func lookupAccount(name string) (osAccount, error) {
	u, e := user.Lookup(name)
	if e != nil {
		return osAccount{}, ErrIdentity
	}
	uid, e := strconv.ParseUint(u.Uid, 10, 32)
	if e != nil {
		return osAccount{}, ErrIdentity
	}
	gid, e := strconv.ParseUint(u.Gid, 10, 32)
	if e != nil {
		return osAccount{}, ErrIdentity
	}
	return osAccount{u.HomeDir, uint32(uid), uint32(gid)}, nil
}
func (f *Factory) account(ctx context.Context, id int64) (string, error) {
	if f.db == nil || id <= 0 {
		return "", ErrAccount
	}
	var name, status, group, key string
	var expiry sql.NullInt64
	var ownSSH, planSSH bool
	e := f.db.QueryRowContext(ctx, `SELECT u.username,u.status,u.ugroup,u.expires_at,COALESCE(u.ssh_access,0)!=0,COALESCE(p.ssh_access,0)!=0,COALESCE((SELECT key_id FROM main.gateway_keys k WHERE k.user_id=u.id AND key_id IS NOT NULL LIMIT 1),'') FROM main.users u LEFT JOIN main.plans p ON p.id=u.plan_id WHERE u.id=?`, id).Scan(&name, &status, &group, &expiry, &ownSSH, &planSSH, &key)
	if e != nil || !namePattern.MatchString(name) || status != "active" || expiry.Int64 <= f.now().Unix() || (!ownSSH && !planSSH) || strings.TrimSpace(key) == "" || (group != "codex" && group != "all") {
		return "", ErrAccount
	}
	return "u_" + name, nil
}

// Identity contains observed process/installation metadata, not an ownership
// verdict or token. There is deliberately no Verified/Ready/MarkerVerdict API.
type Identity struct {
	accountID        int64
	systemUser, home string
	uid, gid         uint32
	device, inode    uint64
}

func (i Identity) AccountID() int64   { return i.accountID }
func (i Identity) SystemUser() string { return i.systemUser }
func (i Identity) Home() string       { return i.home }
func (i Identity) Workspace() string {
	if i.home == "" {
		return ""
	}
	return filepath.Join(i.home, "workspace")
}
func (i Identity) UID() uint32                { return i.uid }
func (i Identity) GID() uint32                { return i.gid }
func (i Identity) BinaryDevice() uint64       { return i.device }
func (i Identity) BinaryInode() uint64        { return i.inode }
func (Identity) String() string               { return "CodexProcessIdentity(observed_metadata)" }
func (i Identity) GoString() string           { return i.String() }
func (Identity) MarshalJSON() ([]byte, error) { return []byte(`{"type":"CodexProcessIdentity"}`), nil }

// Start has only a server-selected account ID: no renderer/executable/home/
// credential/hash argument. It rechecks current SQL and actual OS binding after
// verifying the opened binary. The owner still supplies HTTP/session/model and
// effective-configuration authorization before using the configuration client.
func (f *Factory) Start(ctx context.Context, id int64) (*Process, error) {
	if f == nil || !f.enabled {
		return nil, ErrDisabled
	}
	if runtime.GOARCH != "amd64" {
		return nil, ErrBinary
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	name, e := f.account(ctx, id)
	if e != nil {
		return nil, e
	}
	account, e := f.lookup(name)
	if e != nil || account.uid == 0 {
		return nil, ErrIdentity
	}
	if !filepath.IsAbs(account.home) || filepath.Clean(account.home) != account.home {
		return nil, ErrStorage
	}
	resolved, e := filepath.EvalSymlinks(account.home)
	if e != nil || resolved != account.home {
		return nil, ErrStorage
	}
	root, e := openHome(account.home, account.uid)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	workspace, e := openWorkspace(root, account.uid)
	if e != nil {
		return nil, e
	}
	defer workspace.Close()
	private, e := openAt(root, []string{".codex"}, account.uid, true, true)
	if e != nil {
		return nil, e
	}
	_, authErr := osLstat(fmt.Sprintf("/proc/self/fd/%d/auth.json", private.Fd()))
	private.Close()
	if !isMissing(authErr) {
		return nil, ErrStorage
	}
	binary, device, inode, e := approvedBinary(ctx, root, account.uid, f.digest)
	if e != nil {
		return nil, e
	}
	defer binary.Close()
	fresh, e := f.account(ctx, id)
	if e != nil {
		return nil, e
	}
	again, e := f.lookup(name)
	if e != nil || fresh != name || again != account {
		return nil, ErrIdentity
	}
	// Re-read the named home before launching; already-open file descriptors pin
	// executable/cwd, but this is not a universal filesystem replacement sandbox.
	homeCheck, e := openHome(account.home, account.uid)
	if e != nil {
		return nil, e
	}
	same := sameObject(root, homeCheck)
	homeCheck.Close()
	if !same {
		return nil, ErrStorage
	}
	identity := Identity{id, name, account.home, account.uid, account.gid, device, inode}
	return startOwned(ctx, binary, workspace, identity, f.grace)
}

// StartClient actually starts the checked process and completes initialize on
// its real stdio. Failure closes/reaps it; no ownership/marker claim is returned.
func (f *Factory) StartClient(ctx context.Context, id int64) (*codexnative.Client, Identity, error) {
	process, e := f.Start(ctx, id)
	if e != nil {
		return nil, Identity{}, e
	}
	client, e := codexnative.New(process, &codexnative.Options{Enabled: true, Workspace: process.identity.Workspace()})
	if e != nil {
		process.Close()
		return nil, Identity{}, ErrProcess
	}
	if e = client.Initialize(ctx); e != nil {
		client.Close()
		return nil, Identity{}, ErrProcess
	}
	return client, process.identity, nil
}

// Keep compile-time ownership explicit: only Process is handed to the client.
var _ interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
} = (*Process)(nil)
