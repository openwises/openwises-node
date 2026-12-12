//go:build linux

package ide

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/codexownership"
	"openwises/platform/internal/codexprocess"
	"openwises/platform/internal/runtimes"
)

// CodexModelScope is supplied by the existing instance model authority, never
// by request JSON. A missing resolver is a configuration error, not a grant.
type CodexModelScope struct {
	Model                     string
	PermittedModels           []string
	ProviderSupportsResponses bool
}

// CodexConfigurer binds a current instance account and its encrypted own key
// to the concrete checked native factory and actual Go launcher artifact.
// Constructing it starts nothing and discovers or generates no credentials.
type CodexConfigurer struct {
	DB                             *sql.DB
	Enabled                        bool
	Now                            func() time.Time
	GatewayPublicURL, PortalOrigin string
	Decrypt                        func(string) (string, error)
	Home                           func(string) (ManagedHome, error)
	Models                         func(context.Context, int64) (CodexModelScope, error)
	Codec                          *codexownership.ServiceMarkerCodec
	Factory                        *codexprocess.Factory
	Artifact                       codexprocess.LauncherArtifact
	// WorkspaceGatewayURL: in-machine moderation proxy address written into
	// the workspace's Codex config instead of the public URL ("" = public).
	WorkspaceGatewayURL string
}

func (*CodexConfigurer) String() string     { return "CodexConfigurer(redacted)" }
func (c *CodexConfigurer) GoString() string { return c.String() }
func (*CodexConfigurer) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"CodexConfigurer"}`), nil
}

type codexAccountBinding struct {
	user                    User
	group, encrypted, keyID string
}

func (c *CodexConfigurer) binding(ctx context.Context, id int64, name string) (codexAccountBinding, error) {
	u, e := (SQLRepository{DB: c.DB}).User(ctx, id)
	if e != nil {
		return codexAccountBinding{}, e
	}
	if u.Username != name {
		return codexAccountBinding{}, ErrIdentity
	}
	if e = (&Service{Enabled: c.Enabled, Now: c.Now}).eligible(u); e != nil {
		return codexAccountBinding{}, e
	}
	b := codexAccountBinding{user: u}
	var currentName string
	var encrypted, keyID sql.NullString
	e = c.DB.QueryRowContext(ctx, `SELECT u.username,u.ugroup,k.secret_enc,k.key_id FROM users u JOIN gateway_keys k ON k.user_id=u.id WHERE u.id=?`, id).Scan(&currentName, &b.group, &encrypted, &keyID)
	if errors.Is(e, sql.ErrNoRows) {
		return b, ErrGateway
	}
	if e != nil {
		return b, ErrConfiguration
	}
	if currentName != name {
		return b, ErrIdentity
	}
	if b.group != "codex" && b.group != "all" {
		return b, ErrConfiguration
	}
	if !encrypted.Valid || encrypted.String == "" || !keyID.Valid || strings.TrimSpace(keyID.String) == "" {
		return b, ErrGateway
	}
	b.encrypted, b.keyID = encrypted.String, keyID.String
	return b, nil
}

// ConfigureExisting is called by GroupConfigurer after explicit authenticated
// service intent. It does not authenticate HTTP, authorize models itself,
// start code-server, or claim inference/whole-instance migration completion.
func (c *CodexConfigurer) ConfigureExisting(ctx context.Context, id int64, username string) error {
	if c == nil || c.DB == nil || c.Decrypt == nil || c.Codec == nil || c.Factory == nil || c.Models == nil || id <= 0 {
		return fmt.Errorf("%w (not wired)", ErrConfiguration)
	}
	b, e := c.binding(ctx, id, username)
	if e != nil {
		return e
	}
	models, e := c.Models(ctx, id)
	if e != nil {
		return fmt.Errorf("%w (models: %v)", ErrConfiguration, e)
	}
	systemName, e := SystemUsername(username)
	if e != nil {
		return e
	}
	lookup := c.Home
	if lookup == nil {
		lookup = LookupManagedHome
	}
	home, e := lookup(systemName)
	if e != nil {
		return fmt.Errorf("%w (home: %v)", ErrConfiguration, e)
	}
	configuration := runtimes.CodexNativeConfigRequest{
		Context: codexownership.FileContext{Home: home.Path, Sysuser: systemName, OwnerID: strconv.FormatInt(id, 10), PortalOrigin: c.PortalOrigin, UID: home.UID, GID: home.GID},
		Codec:   c.Codec, Factory: c.Factory, GatewayPublicURL: c.GatewayPublicURL, WorkspaceGatewayURL: c.WorkspaceGatewayURL,
		Model: models.Model, PermittedModels: append([]string(nil), models.PermittedModels...), ProviderSupportsResponses: models.ProviderSupportsResponses,
	}
	// Files, existing ownership and model/provider planning are checked before
	// decrypting the account's key; no plaintext enters a refused target.
	if e = runtimes.PreflightManagedCodexProfile(configuration); e != nil {
		return fmt.Errorf("%w (preflight: %v)", ErrConfiguration, e)
	}
	if c.Artifact.Size() <= 0 {
		return fmt.Errorf("%w (launcher artifact empty)", ErrConfiguration)
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	fresh, e := c.binding(ctx, id, username)
	if e != nil {
		return e
	}
	if fresh != b {
		return ErrIdentity
	}
	own, e := c.Decrypt(b.encrypted)
	if e != nil || strings.TrimSpace(own) == "" {
		return ErrGateway
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	// The resolver/decryptor may involve I/O. Refuse a changed account/key
	// before entering the locked runtime transaction; never replay on failure.
	fresh, e = c.binding(ctx, id, username)
	if e != nil {
		return e
	}
	if fresh != b {
		return ErrIdentity
	}
	result, e := runtimes.ApplyManagedCodexProfile(ctx, runtimes.CodexManagedProfileRequest{Configuration: configuration, OwnKey: own, Artifact: c.Artifact})
	if e != nil || result.Status != "configured_only" || result.OutcomeUnknown {
		return fmt.Errorf("%w (apply: status=%s unknown=%v err=%v)", ErrConfiguration, result.Status, result.OutcomeUnknown, e)
	}
	return nil
}

var _ Configurer = (*CodexConfigurer)(nil)
