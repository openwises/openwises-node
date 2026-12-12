package instanceweb

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Seams of the users-and-lifecycle area (usr_*) to subsystems owned by
// other slices. Each has a narrow interface and an explicit default:
//
//   - usrGateway (gateway CLI, owner: gateway slice): unwired by default;
//     every call fails with a GatewayError ("gateway CLI is not wired"),
//     except Usage, which delegates to App.Gateway when that is set.
//   - usrHostOps (SSH accounts provision.* and web-IDE actions ide.* /
//     ide_codex.prepare, owner: Root): unwired by default; actions fail
//     with ProvisionError / IdeError "... unavailable" (the Python callers
//     record those as *_failed audit rows or show "操作失败"), ServiceState
//     reports "unknown" (Python's own fallback). ide.get_ide, ide.ide_url
//     and ide.eligibility_error are read-only DB ports in this package.
//   - usrHookRunner (hooks.run_hook): the default runs PLATFORM_HOOK_CMD
//     like Python (event JSON on stdin, PLATFORM_HOOK_TIMEOUT); tests
//     replace it and never execute a command.
//   - token hex (secrets.token_hex for invite/reset tokens): crypto/rand.
//
// Mail uses App.Mail (MailSender); payment-provider calls use payAPI with
// App.PayTransport.
//
// Dependencies live in a registry keyed by *App (app.go is shared) and are
// replaced with the UsrSet* functions.

// usrKeyRow is gateway.KeyRow.
type usrKeyRow struct{ ID, Name, State string }

// usrKeyUsage is gateway.KeyUsage.
type usrKeyUsage struct {
	Name, ID, State string
	TokensUsed      int64
	TokensCap       any // int64 or nil
	CostUsed        float64
	CostCap         any // float64 or nil
}

// usrGatewayKeys: gateway.list_keys / find_key / new_secret / add_key /
// remove_key. AddKey with secret "" means add_key(name) (a new value).
type usrGatewayKeys interface {
	ListKeys(ctx context.Context) ([]usrKeyRow, error)
	FindKey(ctx context.Context, name string) (*usrKeyRow, error)
	NewSecret(ctx context.Context) (string, error)
	AddKey(ctx context.Context, name, secret string) (keyID, value string, err error)
	RemoveKey(ctx context.Context, keyID string) error
}

// usrGatewayPolicy: gateway.set_limits after its validation prelude (args
// are validated gateway.Limit.args() lists, see usrSetLimits) and
// gateway.set_models.
type usrGatewayPolicy interface {
	SetLimits(ctx context.Context, keyID string, args [][]string) error
	SetModels(ctx context.Context, keyID string, patterns []string) error
}

// usrGatewayUsage: gateway.usage / key_usage_all.
type usrGatewayUsage interface {
	Usage(ctx context.Context, keyID string) ([]UsageRow, error)
	KeyUsageAll(ctx context.Context) ([]usrKeyUsage, error)
}

type usrGateway interface {
	usrGatewayKeys
	usrGatewayPolicy
	usrGatewayUsage
}

// usrHostOps: provision.* and the ide.* actions. ProvisionIDE's actor ""
// stands for the Python default ("system").
type usrHostOps interface {
	ProvisionUser(ctx context.Context, username, pubkey, secret string) error
	WriteGatewayEnv(ctx context.Context, username, secret string) error
	LockUser(ctx context.Context, username string) error
	UnlockUser(ctx context.Context, username, pubkey string) error
	DeleteSystemUser(ctx context.Context, username string) error
	ProvisionIDE(ctx context.Context, uid int64, username, actor string) (map[string]any, error)
	RemoveIDE(ctx context.Context, uid int64, username string) error
	StopIDE(ctx context.Context, username string) error
	StartIDE(ctx context.Context, username string) error
	ConfigureGateway(ctx context.Context, uid int64, username string) error
	AdminResetIDE(ctx context.Context, uid int64, username, actor string) (string, error)
	RevealTemp(ctx context.Context, uid int64) (string, error)
	ServiceState(ctx context.Context, sysuser string) string
	CodexPrepare(ctx context.Context, uid int64, username string, automatic bool) error
}

// usrHookRunner is hooks.run_hook: (ok, message) for one run.
type usrHookRunner func(ctx context.Context, body string) (bool, string)

type usrDeps struct {
	gateway  usrGateway
	host     usrHostOps
	hook     usrHookRunner
	tokenHex func(n int) string
}

var usrRegistry = struct {
	sync.Mutex
	m map[*App]*usrDeps
}{m: map[*App]*usrDeps{}}

func init() {
	appInits = append(appInits, func(a *App) { usrOf(a) })
}

// usrOf returns a's dependencies, creating the defaults on first use.
func usrOf(a *App) *usrDeps {
	usrRegistry.Lock()
	defer usrRegistry.Unlock()
	d := usrRegistry.m[a]
	if d == nil {
		d = &usrDeps{gateway: usrUnwiredGateway{a}, host: usrUnwiredHost{}, tokenHex: usrRandHex}
		d.hook = func(ctx context.Context, body string) (bool, string) { return a.usrExecHook(ctx, body) }
		usrRegistry.m[a] = d
	}
	return d
}

// UsrSetGateway wires the gateway CLI seam (nil restores the default).
func UsrSetGateway(a *App, g usrGateway) {
	d := usrOf(a)
	usrRegistry.Lock()
	defer usrRegistry.Unlock()
	if g == nil {
		g = usrUnwiredGateway{a}
	}
	d.gateway = g
}

// UsrSetHostOps wires the provision/IDE seam (nil restores the default).
func UsrSetHostOps(a *App, h usrHostOps) {
	d := usrOf(a)
	usrRegistry.Lock()
	defer usrRegistry.Unlock()
	if h == nil {
		h = usrUnwiredHost{}
	}
	d.host = h
}

// UsrSetHookRunner replaces hooks.run_hook (nil restores the command runner).
func UsrSetHookRunner(a *App, f usrHookRunner) {
	d := usrOf(a)
	usrRegistry.Lock()
	defer usrRegistry.Unlock()
	if f == nil {
		f = func(ctx context.Context, body string) (bool, string) { return a.usrExecHook(ctx, body) }
	}
	d.hook = f
}

// UsrSetTokenHex replaces secrets.token_hex (nil restores crypto/rand).
func UsrSetTokenHex(a *App, f func(n int) string) {
	d := usrOf(a)
	usrRegistry.Lock()
	defer usrRegistry.Unlock()
	if f == nil {
		f = usrRandHex
	}
	d.tokenHex = f
}

// UsrForget drops a's registry entry (call when an App is discarded).
func UsrForget(a *App) {
	usrRegistry.Lock()
	defer usrRegistry.Unlock()
	delete(usrRegistry.m, a)
}

func usrRandHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (a *App) usrGW() usrGateway {
	d := usrOf(a)
	usrRegistry.Lock()
	defer usrRegistry.Unlock()
	return d.gateway
}

func (a *App) usrHost() usrHostOps {
	d := usrOf(a)
	usrRegistry.Lock()
	defer usrRegistry.Unlock()
	return d.host
}

func (a *App) usrHook() usrHookRunner {
	d := usrOf(a)
	usrRegistry.Lock()
	defer usrRegistry.Unlock()
	return d.hook
}

func (a *App) usrTokenHex(n int) string {
	d := usrOf(a)
	usrRegistry.Lock()
	f := d.tokenHex
	usrRegistry.Unlock()
	return f(n)
}

// ---------- defaults ----------

func usrGatewayErr(msg string) *I18nError { return kindErr("GatewayError", msg) }

// usrIsGatewayErr reports gateway.GatewayError semantics.
func usrIsGatewayErr(err error) bool {
	var ie *I18nError
	if errors.As(err, &ie) {
		return ie.Kind == "GatewayError"
	}
	return errors.Is(err, ErrGatewayUnavailable)
}

var errUsrGatewayUnwired = usrGatewayErr("gateway CLI is not wired")

type usrUnwiredGateway struct{ a *App }

func (usrUnwiredGateway) ListKeys(context.Context) ([]usrKeyRow, error) {
	return nil, errUsrGatewayUnwired
}
func (usrUnwiredGateway) FindKey(context.Context, string) (*usrKeyRow, error) {
	return nil, errUsrGatewayUnwired
}
func (usrUnwiredGateway) NewSecret(context.Context) (string, error) { return "", errUsrGatewayUnwired }
func (usrUnwiredGateway) AddKey(context.Context, string, string) (string, string, error) {
	return "", "", errUsrGatewayUnwired
}
func (usrUnwiredGateway) RemoveKey(context.Context, string) error { return errUsrGatewayUnwired }
func (usrUnwiredGateway) SetLimits(context.Context, string, [][]string) error {
	return errUsrGatewayUnwired
}
func (usrUnwiredGateway) SetModels(context.Context, string, []string) error {
	return errUsrGatewayUnwired
}
func (g usrUnwiredGateway) Usage(ctx context.Context, keyID string) ([]UsageRow, error) {
	if g.a != nil && g.a.Gateway != nil {
		return g.a.Gateway.Usage(ctx, keyID)
	}
	return nil, errUsrGatewayUnwired
}
func (usrUnwiredGateway) KeyUsageAll(context.Context) ([]usrKeyUsage, error) {
	return nil, errUsrGatewayUnwired
}

type usrUnwiredHost struct{}

func usrProvisionUnavailable() error {
	return kindErr("ProvisionError", "system account provisioning is unavailable")
}
func usrIDEUnavailable() error { return kindErr("IdeError", "web IDE management is unavailable") }

func (usrUnwiredHost) ProvisionUser(context.Context, string, string, string) error {
	return usrProvisionUnavailable()
}
func (usrUnwiredHost) WriteGatewayEnv(context.Context, string, string) error {
	return usrProvisionUnavailable()
}
func (usrUnwiredHost) LockUser(context.Context, string) error { return usrProvisionUnavailable() }
func (usrUnwiredHost) UnlockUser(context.Context, string, string) error {
	return usrProvisionUnavailable()
}
func (usrUnwiredHost) DeleteSystemUser(context.Context, string) error {
	return usrProvisionUnavailable()
}
func (usrUnwiredHost) ProvisionIDE(context.Context, int64, string, string) (map[string]any, error) {
	return nil, usrIDEUnavailable()
}
func (usrUnwiredHost) RemoveIDE(context.Context, int64, string) error { return usrIDEUnavailable() }
func (usrUnwiredHost) StopIDE(context.Context, string) error          { return usrIDEUnavailable() }
func (usrUnwiredHost) StartIDE(context.Context, string) error         { return usrIDEUnavailable() }
func (usrUnwiredHost) ConfigureGateway(context.Context, int64, string) error {
	return usrIDEUnavailable()
}
func (usrUnwiredHost) AdminResetIDE(context.Context, int64, string, string) (string, error) {
	return "", usrIDEUnavailable()
}
func (usrUnwiredHost) RevealTemp(context.Context, int64) (string, error) {
	return "", usrIDEUnavailable()
}
func (usrUnwiredHost) ServiceState(context.Context, string) string { return "unknown" }
func (usrUnwiredHost) CodexPrepare(context.Context, int64, string, bool) error {
	return usrIDEUnavailable()
}

// ---------- settings the area reads (config.py) ----------

func (a *App) usrEnv(name, def string) string {
	v := ""
	if a.Settings.Env != nil {
		v = strings.TrimSpace(a.Settings.Env(name))
	}
	if v == "" {
		return def
	}
	return v
}

// usrInviteDays mirrors settings().invite_days.
func (a *App) usrInviteDays() int64 {
	n, err := strconv.ParseInt(a.usrEnv("PLATFORM_INVITE_DAYS", "7"), 10, 64)
	if err != nil {
		return 7
	}
	return n
}

// usrHookCmd mirrors settings().hook_cmd (shlex.split).
func (a *App) usrHookCmd() []string { return usrShlex(a.usrEnv("PLATFORM_HOOK_CMD", "")) }

func (a *App) usrHookRetries() int64 {
	n, err := strconv.ParseInt(a.usrEnv("PLATFORM_HOOK_RETRIES", "5"), 10, 64)
	if err != nil {
		return 5
	}
	return n
}

func (a *App) usrHookTimeout() float64 {
	f, err := strconv.ParseFloat(a.usrEnv("PLATFORM_HOOK_TIMEOUT", "30"), 64)
	if err != nil {
		return 30
	}
	return f
}

// usrShlex is a POSIX shlex.split (quotes and backslash escapes).
func usrShlex(s string) []string {
	var out []string
	var cur strings.Builder
	have := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'':
			have = true
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				cur.WriteString(s[i+1:])
				i = len(s)
			} else {
				cur.WriteString(s[i+1 : i+1+j])
				i += j + 1
			}
		case c == '"':
			have = true
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("\\\"$`\n", s[i+1]) >= 0 {
					i++
				}
				cur.WriteByte(s[i])
			}
		case c == '\\' && i+1 < len(s):
			have = true
			i++
			if s[i] != '\n' {
				cur.WriteByte(s[i])
			}
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			have = true
			cur.WriteByte(c)
		}
	}
	if have {
		out = append(out, cur.String())
	}
	return out
}

// usrExecHook mirrors hooks.run_hook with the real command.
func (a *App) usrExecHook(ctx context.Context, body string) (bool, string) {
	cmd := a.usrHookCmd()
	if len(cmd) == 0 {
		return false, "PLATFORM_HOOK_CMD is not set"
	}
	timeout := a.usrHookTimeout()
	cctx, cancel := context.WithTimeout(ctx, time.Duration(timeout*float64(time.Second)))
	defer cancel()
	c := exec.CommandContext(cctx, cmd[0], cmd[1:]...)
	c.Stdin = strings.NewReader(body)
	var stdout, stderr bytes.Buffer
	c.Stdout, c.Stderr = &stdout, &stderr
	err := c.Run()
	if cctx.Err() == context.DeadlineExceeded {
		return false, "hook timed out after " + strconv.FormatFloat(timeout, 'g', -1, 64) + "s"
	}
	var ee *exec.Error
	if errors.As(err, &ee) {
		return false, "hook command not found: " + cmd[0]
	}
	out := stderr.String()
	if out == "" {
		out = stdout.String()
	}
	out = strings.TrimSpace(out)
	if r := []rune(out); len(r) > 500 {
		out = string(r[len(r)-500:])
	}
	if err != nil {
		code := -1
		var xe *exec.ExitError
		if errors.As(err, &xe) {
			code = xe.ExitCode()
		}
		return false, fmt.Sprintf("exit %d: %s", code, out)
	}
	return true, out
}
