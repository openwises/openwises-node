//go:build linux

package ide

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/aiaccess"
	"openwises/platform/internal/gateway"
	"openwises/platform/internal/gatewaybaseurl"
	"openwises/platform/internal/idecodexsetup"
)

var ErrCodexModelUnavailable = errors.New("OpenWises Codex model authority is unavailable")

// CodexModelAuthorityOptions are trusted instance assembly settings, never
// request DATA. Existing private data/config directories and their live WAL
// database must belong to OwnerUID. No key or configuration is created.
type CodexModelAuthorityOptions struct {
	Enabled                                          bool
	DataDirectory, ConfigDirectory, GatewayPublicURL string
	OwnerUID                                         int
	Now                                              func() time.Time
}

// CodexModelAuthority resolves only the current encrypted server-selected
// model. It does not authorize HTTP, run native setup, or change any files.
// Stable DB lifetime is required: pathname/inode fencing does not attest an
// already stale open handle created before construction; rebuild after restore.
type CodexModelAuthority struct {
	db     *sql.DB
	client gateway.Client
	opts   CodexModelAuthorityOptions
	base   string
	state  *codexModelAuthorityPin
}

type codexModelAuthorityPin struct {
	mu  sync.Mutex
	pin os.FileInfo
}

func (CodexModelAuthority) String() string     { return "OpenWisesCodexModelAuthority(redacted)" }
func (v CodexModelAuthority) GoString() string { return v.String() }
func (CodexModelAuthority) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesCodexModelAuthority"}`), nil
}

// NewCodexModelAuthority performs no filesystem, DB, gateway or key I/O.
// A nil/disabled options value stays OFF, even with absent dependencies.
func NewCodexModelAuthority(db *sql.DB, client *gateway.Client, opts *CodexModelAuthorityOptions) (*CodexModelAuthority, error) {
	a := &CodexModelAuthority{db: db, state: &codexModelAuthorityPin{}}
	if opts == nil || !opts.Enabled {
		return a, nil
	}
	a.opts = *opts
	base, e := gatewaybaseurl.Normalize(opts.GatewayPublicURL, false)
	if e != nil || db == nil || client == nil || len(client.Cmd) == 0 || opts.OwnerUID < 0 || !provisionJobPath(opts.DataDirectory) || !provisionJobPath(opts.ConfigDirectory) {
		return nil, ErrCodexModelUnavailable
	}
	a.base = base
	a.client = *client
	a.client.Cmd = append([]string(nil), client.Cmd...)
	return a, nil
}

var codexAuthorityModel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$`)

type codexModelBinding struct {
	values    [12]any
	encrypted string
}

func (a *CodexModelAuthority) physical(ctx context.Context) error {
	_, info, e := jobDataDirectory(a.opts.DataDirectory, a.opts.OwnerUID)
	if e != nil {
		return ErrCodexModelUnavailable
	}
	a.state.mu.Lock()
	defer a.state.mu.Unlock()
	if a.state.pin != nil && !os.SameFile(a.state.pin, info) {
		return ErrCodexModelUnavailable
	}
	if e = provisionJobPhysical(ctx, a.db, a.opts.DataDirectory, a.opts.OwnerUID, info); e != nil {
		return ErrCodexModelUnavailable
	}
	if a.state.pin == nil {
		a.state.pin = info
	}
	return nil
}
func (a *CodexModelAuthority) binding(ctx context.Context, id int64) (codexModelBinding, error) {
	var b codexModelBinding
	rows, e := a.db.QueryContext(ctx, `SELECT u.id,u.username,u.status,u.expires_at,u.ugroup,u.plan_id,u.ssh_access,p.ssh_access,p.models,k.key_id,k.secret_enc,v.value FROM main.users u JOIN main.plans p ON p.id=u.plan_id JOIN main.gateway_keys k ON k.user_id=u.id JOIN main.kv_store v ON v.key='ide_codex_profile' WHERE u.id=?`, id)
	if e != nil {
		return b, ErrCodexModelUnavailable
	}
	p := make([]any, len(b.values))
	for i := range p {
		p[i] = &b.values[i]
	}
	ok := rows.Next() && rows.Scan(p...) == nil
	duplicate := rows.Next()
	re, ce := rows.Err(), rows.Close()
	if !ok || duplicate || re != nil || ce != nil {
		return codexModelBinding{}, ErrCodexModelUnavailable
	}
	for i, v := range b.values {
		switch x := v.(type) {
		case string:
			if !utf8.ValidString(x) {
				return codexModelBinding{}, ErrCodexModelUnavailable
			}
		case []byte:
			b.values[i] = append([]byte(nil), x...)
		}
	}
	uid, uok := b.values[0].(int64)
	name, nok := b.values[1].(string)
	status, sok := b.values[2].(string)
	expiry, eok := b.values[3].(int64)
	group, gok := b.values[4].(string)
	_, pok := b.values[5].(int64)
	us, usok := b.values[6].(int64)
	ps, psok := b.values[7].(int64)
	_, mok := b.values[8].(string)
	key, kok := b.values[9].(string)
	now := time.Now()
	if a.opts.Now != nil {
		now = a.opts.Now()
	}
	if !uok || uid != id || !nok || !sok || status != "active" || !eok || expiry <= now.Unix() || !gok || (group != "codex" && group != "all") || !pok || !usok || !psok || us == 0 && ps == 0 || !mok || !kok || strings.TrimSpace(key) == "" || strings.HasPrefix(key, "-") || strings.ContainsAny(key, "\x00\r\n") {
		return codexModelBinding{}, ErrCodexModelUnavailable
	}
	if _, e = SystemUsername(name); e != nil {
		return codexModelBinding{}, ErrCodexModelUnavailable
	}
	secret, ok := b.values[10].([]byte)
	if !ok || len(secret) == 0 {
		return codexModelBinding{}, ErrCodexModelUnavailable
	}
	switch v := b.values[11].(type) {
	case []byte:
		b.encrypted = string(v)
	case string:
		b.encrypted = v
	default:
		return codexModelBinding{}, ErrCodexModelUnavailable
	}
	if len(b.encrypted) == 0 || len(b.encrypted) > 65536 {
		return codexModelBinding{}, ErrCodexModelUnavailable
	}
	return b, nil
}
func (a *CodexModelAuthority) preference(b codexModelBinding) (string, error) {
	crypto, e := readProvisionJobCrypto(a.opts.ConfigDirectory, a.opts.OwnerUID)
	if e != nil {
		return "", ErrCodexModelUnavailable
	}
	raw, e := crypto.decrypt(b.encrypted)
	if e != nil || len(raw) > 65536 {
		return "", ErrCodexModelUnavailable
	}
	// Reuse the accepted source-derived decoder, including its declared D1
	// strict JSON domain (no nonfinite/surrogate/deep invalid input).
	prefs := idecodexsetup.Preferences(&raw, &a.base)
	model := prefs.Model
	if !prefs.Enabled || !prefs.ResponsesVerified || !codexAuthorityModel.MatchString(model) {
		return "", ErrCodexModelUnavailable
	}
	allowed, e := aiaccess.ModelAllowed(b.values[8], model)
	if e != nil || !allowed {
		return "", ErrCodexModelUnavailable
	}
	return model, nil
}

// Models obtains actual strict usage through the concrete gateway client.
// An explicit parsed "no limit" is valid; absent/malformed usage is not.
// The selected account/plan/key/profile and physical DB are rechecked after
// gateway I/O. This is a fresh bounded observation, not a future usage lease.
func (a *CodexModelAuthority) Models(ctx context.Context, id int64) (CodexModelScope, error) {
	if a == nil || !a.opts.Enabled {
		return CodexModelScope{}, ErrDisabled
	}
	if ctx == nil || ctx.Err() != nil || id <= 0 {
		return CodexModelScope{}, ErrCodexModelUnavailable
	}
	if e := a.physical(ctx); e != nil {
		return CodexModelScope{}, e
	}
	before, e := a.binding(ctx, id)
	if e != nil {
		return CodexModelScope{}, e
	}
	model, e := a.preference(before)
	if e != nil {
		return CodexModelScope{}, e
	}
	limits, e := a.client.Usage(before.values[9].(string), true)
	if e != nil {
		return CodexModelScope{}, ErrCodexModelUnavailable
	}
	for _, v := range limits {
		if v.Spent || v.TokensUsed < 0 || math.IsNaN(v.CostUsed) || math.IsInf(v.CostUsed, 0) || v.CostUsed < 0 || v.TokensCap != nil && (v.TokensUsed >= *v.TokensCap || *v.TokensCap <= 0) || v.CostCap != nil && (math.IsNaN(*v.CostCap) || math.IsInf(*v.CostCap, 0) || *v.CostCap <= 0 || v.CostUsed >= *v.CostCap) {
			return CodexModelScope{}, ErrCodexModelUnavailable
		}
	}
	if ctx.Err() != nil || a.physical(ctx) != nil {
		return CodexModelScope{}, ErrCodexModelUnavailable
	}
	after, e := a.binding(ctx, id)
	if e != nil || !reflect.DeepEqual(before, after) {
		return CodexModelScope{}, ErrCodexModelUnavailable
	}
	selected, e := a.preference(after)
	if e != nil || selected != model {
		return CodexModelScope{}, ErrCodexModelUnavailable
	}
	return CodexModelScope{Model: model, PermittedModels: []string{model}, ProviderSupportsResponses: true}, nil
}
