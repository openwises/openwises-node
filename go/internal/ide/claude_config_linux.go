//go:build linux

package ide

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os/user"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/gatewaybaseurl"
	"openwises/platform/internal/runtimes"
)

type ManagedHome struct {
	Path     string
	UID, GID int
}

// LookupManagedHome resolves only the existing OS account. It does not create
// accounts, repair permissions or inspect any credential files.
func LookupManagedHome(sysuser string) (ManagedHome, error) {
	if !strings.HasPrefix(sysuser, "u_") || !usernamePattern.MatchString(strings.TrimPrefix(sysuser, "u_")) {
		return ManagedHome{}, ErrIdentity
	}
	entry, e := user.Lookup(sysuser)
	if e != nil {
		return ManagedHome{}, ErrConfiguration
	}
	uid, e := strconv.Atoi(entry.Uid)
	if e != nil {
		return ManagedHome{}, ErrConfiguration
	}
	gid, e := strconv.Atoi(entry.Gid)
	if e != nil {
		return ManagedHome{}, ErrConfiguration
	}
	return ManagedHome{Path: entry.HomeDir, UID: uid, GID: gid}, nil
}

// ClaudeConfigurer binds the existing instance DB identity and encrypted own
// gateway key to an explicit private managed-server target. Decrypt is supplied
// by the instance's existing crypto owner, never by an HTTP request.
type ClaudeConfigurer struct {
	DB               *sql.DB
	GatewayPublicURL string
	Enabled          bool
	Now              func() time.Time
	Decrypt          func(string) (string, error)
	Home             func(string) (ManagedHome, error)
	// WorkspaceGatewayURL: in-machine moderation proxy address written into
	// the workspace's Claude profile instead of the public URL ("" = public).
	WorkspaceGatewayURL string
}

// profileBase is the gateway base the workspace profile points at.
func (c *ClaudeConfigurer) profileBase() (string, error) {
	return gatewaybaseurl.SeatBase(c.WorkspaceGatewayURL, c.GatewayPublicURL)
}

func (c *ClaudeConfigurer) ConfigureExisting(ctx context.Context, id int64, username string) error {
	if c == nil || c.DB == nil || c.Decrypt == nil || id <= 0 {
		return ErrConfiguration
	}
	u, e := (SQLRepository{DB: c.DB}).User(ctx, id)
	if e != nil {
		return e
	}
	if u.Username != username {
		return ErrIdentity
	}
	if e = (&Service{Enabled: c.Enabled, Now: c.Now}).eligible(u); e != nil {
		return e
	}
	var name, group, encrypted, keyID string
	e = c.DB.QueryRowContext(ctx, `SELECT u.username,u.ugroup,k.secret_enc,k.key_id FROM users u JOIN gateway_keys k ON k.user_id=u.id WHERE u.id=?`, id).Scan(&name, &group, &encrypted, &keyID)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrGateway
	}
	if e != nil {
		return ErrConfiguration
	}
	if name != username {
		return ErrIdentity
	}
	if group != "all" && group != "claude" {
		return ErrConfiguration
	}
	if strings.TrimSpace(keyID) == "" || encrypted == "" {
		return ErrGateway
	}
	base, e := c.profileBase()
	if e != nil {
		return ErrConfiguration
	}
	parsed, e := url.Parse(base)
	if e != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return ErrConfiguration
	}
	sys, e := SystemUsername(name)
	if e != nil {
		return e
	}
	lookup := c.Home
	if lookup == nil {
		lookup = LookupManagedHome
	}
	home, e := lookup(sys)
	if e != nil {
		return ErrConfiguration
	}
	// Resolve/validate all managed paths before decrypting the assigned key.
	if e = runtimes.PreflightManagedClaudeProfile(home.Path, home.UID, home.GID); e != nil {
		return ErrConfiguration
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	own, e := c.Decrypt(encrypted)
	if e != nil || strings.TrimSpace(own) == "" {
		return ErrGateway
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	_, e = runtimes.ApplyManagedClaudeProfile(runtimes.ManagedClaudeProfileRequest{Root: home.Path, OwnerUID: home.UID, OwnerGID: home.GID, OwnKey: own, BaseURL: base})
	if e != nil {
		return ErrConfiguration
	}
	return nil
}

// GroupConfigurer resolves the authoritative group from the existing DB and
// requires every applicable adapter before any write. Missing Codex wiring
// cannot silently report successful configuration of an "all" account.
type GroupConfigurer struct {
	DB            *sql.DB
	Claude, Codex Configurer
}

func (c *GroupConfigurer) ConfigureExisting(ctx context.Context, id int64, username string) error {
	if c == nil || c.DB == nil {
		return ErrConfiguration
	}
	var name, group string
	if e := c.DB.QueryRowContext(ctx, `SELECT username,ugroup FROM users WHERE id=?`, id).Scan(&name, &group); e != nil {
		return ErrConfiguration
	}
	if name != username {
		return ErrIdentity
	}
	var adapters []Configurer
	switch group {
	case "claude":
		adapters = []Configurer{c.Claude}
	case "codex":
		adapters = []Configurer{c.Codex}
	case "all":
		adapters = []Configurer{c.Claude, c.Codex}
	default:
		return ErrConfiguration
	}
	for _, adapter := range adapters {
		if adapter == nil {
			return ErrConfiguration
		}
	}
	for _, adapter := range adapters {
		if e := adapter.ConfigureExisting(ctx, id, name); e != nil {
			return e
		}
	}
	return nil
}
