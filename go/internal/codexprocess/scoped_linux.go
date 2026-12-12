//go:build linux

package codexprocess

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"openwises/platform/internal/codexnative"
	"openwises/platform/internal/gatewaybaseurl"
)

const LauncherRelativePath = ".codex/openwises/launcher.py"    //existing ELF-capable compatibility path
const ScopedEnvironmentKey = "OPENWISES_CODEX_GATEWAY_API_KEY" //existing native provider contract
var ErrScoped = fmt.Errorf("codexprocess: scoped private provider context required")

type privateProvider struct {
	key, base string
	allowed   map[string]bool
}

func loadProvider(root *os.File, uid uint32) (privateProvider, error) {
	dir, e := openAt(root, []string{".codex", "openwises"}, uid, true, true)
	if e != nil {
		return privateProvider{}, e
	}
	dir.Close()
	f, e := openAt(root, []string{".codex", "openwises", "provider.json"}, uid, false, true)
	if e != nil {
		return privateProvider{}, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 1024*1024+1))
	if e != nil || len(raw) > 1024*1024 || !utf8.Valid(raw) {
		return privateProvider{}, ErrScoped
	}
	var v map[string]json.RawMessage
	if json.Unmarshal(raw, &v) != nil {
		return privateProvider{}, ErrScoped
	}
	var key, base string
	if json.Unmarshal(v["key"], &key) != nil || json.Unmarshal(v["base_url"], &base) != nil {
		return privateProvider{}, ErrScoped
	}
	if key == "" || len(key) > 4096 || strings.TrimSpace(key) != key || strings.IndexFunc(key, func(r rune) bool { return r < 33 || r == 127 }) >= 0 {
		return privateProvider{}, ErrScoped
	}
	u, e := url.Parse(base)
	// https public gateway, or the in-machine workspace gateway (plain http on
	// a loopback/private address, exactly as gatewaybaseurl.NormalizeWorkspace
	// writes it into workspace profiles).
	inMachine := false
	if e == nil && u.Scheme == "http" {
		w, we := gatewaybaseurl.NormalizeWorkspace(base)
		inMachine = we == nil && w == base
	}
	if e != nil || (u.Scheme != "https" && !inMachine) || u.Hostname() == "" || u.User != nil || u.Path != "/v1" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || strings.ContainsAny(base, "?#") {
		return privateProvider{}, ErrScoped
	}
	digest := sha256.Sum256([]byte(key))
	allowed := map[string]bool{hex.EncodeToString(digest[:]): true}
	if history, ok := v["managed_key_fingerprints"]; ok {
		var rows []string
		if string(history) == "null" || json.Unmarshal(history, &rows) != nil || len(rows) > 8 {
			return privateProvider{}, ErrScoped
		}
		for _, x := range rows {
			if len(x) != 64 {
				return privateProvider{}, ErrScoped
			}
			if _, e := hex.DecodeString(x); e != nil || strings.ToLower(x) != x {
				return privateProvider{}, ErrScoped
			}
			allowed[x] = true
		}
	}
	return privateProvider{key, base, allowed}, nil
}
func noPersonalAuth(root *os.File, uid uint32) error {
	d, e := openAt(root, []string{".codex"}, uid, true, true)
	if e != nil {
		return e
	}
	defer d.Close()
	_, e = os.Lstat(fmt.Sprintf("/proc/self/fd/%d/auth.json", d.Fd()))
	if !isMissing(e) {
		return ErrScoped
	}
	return nil
}
func scopedEnvironment(home string, provider privateProvider, existing []string) ([]string, error) {
	out := make([]string, 0, len(existing)+3)
	for _, pair := range existing {
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, ErrScoped
		}
		switch key {
		case "OPENAI_API_KEY", "CODEX_API_KEY", ScopedEnvironmentKey:
			if value != "" {
				d := sha256.Sum256([]byte(value))
				if !provider.allowed[hex.EncodeToString(d[:])] {
					return nil, ErrScoped
				}
			}
		case "OPENAI_BASE_URL":
			if value != "" && strings.TrimRight(value, "/") != provider.base {
				return nil, ErrScoped
			}
		case "HOME":
			if value != "" && value != home {
				return nil, ErrScoped
			}
		case "CODEX_HOME":
			if value != "" && value != filepath.Join(home, ".codex") {
				return nil, ErrScoped
			}
		default:
			out = append(out, pair)
		}
	}
	out = append(out, "HOME="+home, "CODEX_HOME="+filepath.Join(home, ".codex"), ScopedEnvironmentKey+"="+provider.key)
	return out, nil
}

var allowedLeadingOverrides = map[string]bool{"features.code_mode_host=true": true}

// modelPattern: letters, digits and ._:/- , 1-100 characters, not a flag.
var modelPattern = regexp.MustCompile(`^[A-Za-z0-9._:/][A-Za-z0-9._:/-]{0,99}$`)

// codexModel accepts Codex/OpenAI models plus any third-party gateway model
// (DeepSeek, Gemini, Qwen, GLM, Kimi, xAI, Mistral, etc.) while rejecting
// Claude-family models and malformed slash shapes. The node gateway still
// enforces the seat's plan and model permissions on every request.
func codexModel(model string) bool {
	if !modelPattern.MatchString(model) {
		return false
	}
	m := strings.ToLower(model)
	if strings.HasPrefix(m, "/") || strings.HasSuffix(m, "/") || strings.Contains(m, "//") {
		return false
	}
	if strings.HasPrefix(m, "claude/") || (strings.HasPrefix(m, "claude-") && len(m) > 7) || strings.HasPrefix(m, "openai/claude") {
		return false
	}
	if m == "codex/" || m == "openai/" {
		return false
	}
	return true
}

func scopedArguments(args []string, provider privateProvider) ([]string, error) {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-V" || args[0] == "--help" || args[0] == "-h") {
		return append([]string{}, args...), nil
	}
	// The IDE extension prepends exact, non-provider feature overrides before
	// the subcommand. Only these literal pairs are accepted; any other -c is
	// rejected so provider/auth settings cannot be overridden from argv.
	// Terminal use (owner 2026-11-14, Desktop and SSH): the interactive TUI
	// with no arguments, or one prompt (must contain a space, so it can never
	// be a subcommand such as login). No flag is accepted, so the provider,
	// auth and sandbox settings cannot be changed from argv.
	// Optional leading model choice (owner 2026-11-14, Desktop model picker):
	// exactly --model <id> or -m <id>; the gateway still enforces the plan.
	// Desktop model switch (0.2.17): `resume|fork [--last|<id>] --model <id>`
	// (the model after the subcommand) is the same request as the leading
	// form; move exactly one trailing --model/-m pair to the front.
	if len(args) >= 3 && (args[0] == "resume" || args[0] == "fork") {
		for i := 1; i+1 < len(args); i++ {
			if args[i] == "--model" || args[i] == "-m" {
				rest := append(append([]string{}, args[:i]...), args[i+2:]...)
				args = append([]string{args[i], args[i+1]}, rest...)
				break
			}
		}
	}
	if len(args) >= 2 && (args[0] == "--model" || args[0] == "-m") {
		if !modelPattern.MatchString(args[1]) || !codexModel(args[1]) {
			return nil, ErrScoped
		}
		// Desktop sends the gateway catalogue id (codex/<model> or
		// openai/<model>); native Codex needs the bare model name.
		model := args[1]
		for _, p := range []string{"codex/", "openai/"} {
			if strings.HasPrefix(strings.ToLower(model), p) && len(model) > len(p) {
				model = model[len(p):]
				break
			}
		}
		if t, ok := terminalArguments([]string{args[0], model}, args[2:]); ok {
			return t, nil
		}
		return nil, ErrScoped
	}
	if t, ok := terminalArguments(nil, args); ok {
		return t, nil
	}
	lead := 0
	for lead+1 < len(args) && args[lead] == "-c" && allowedLeadingOverrides[args[lead+1]] {
		lead += 2
	}
	if len(args) <= lead || args[lead] != "app-server" {
		return nil, ErrScoped
	}
	seen := map[string]bool{}
	for _, x := range args[lead+1:] {
		if (x != "--strict-config" && x != "--stdio" && x != "--analytics-default-enabled") || seen[x] {
			return nil, ErrScoped
		}
		seen[x] = true
	}
	return append(append([]string{}, args...), providerOverrides(provider)...), nil
}

// sessionPattern: a Codex session id for resume/fork (uuid-like).
var sessionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{7,63}$`)

// terminalArguments: the terminal forms (TUI, one prompt, resume/fork of a
// session) always run without the shared background server (owner
// 2026-11-20): the bundled native binary has no complete local package for
// the daemon. --no-daemon goes after resume/fork, else first. The only -c
// are the two retry settings (owner 2026-11-20: the node busy message must
// reach the user, not be retried away); the provider comes from config.toml.
func terminalArguments(model, rest []string) ([]string, bool) {
	out := []string{"-c", "model_providers.openwises.request_max_retries=0", "-c", "model_providers.openwises.stream_max_retries=0"}
	switch {
	case len(rest) == 0 || (len(rest) == 1 && strings.ContainsAny(rest[0], " \t") && !strings.HasPrefix(rest[0], "-")):
		out = append(append(append(out, "--no-daemon"), model...), rest...)
	case (rest[0] == "resume" || rest[0] == "fork") && len(rest) <= 2:
		if len(rest) == 2 && rest[1] != "--last" && !sessionPattern.MatchString(rest[1]) {
			return nil, false
		}
		out = append(append(append(out, rest[0], "--no-daemon"), model...), rest[1:]...)
	default:
		return nil, false
	}
	return out, true
}

// providerOverrides pins the OpenWises provider (no secret; only the name of
// the environment variable that carries the key).
func providerOverrides(provider privateProvider) []string {
	fields := []struct {
		name  string
		value any
	}{{"name", "OpenWises gateway"}, {"base_url", provider.base}, {"wire_api", "responses"}, {"requires_openai_auth", false}, {"env_key", ScopedEnvironmentKey}, {"supports_websockets", false}}
	// No retry fields here: the IDE read-back (idecodexplan ProviderOverlay)
	// allows only these six provider fields in the sessionFlags layer.
	var parts []string
	for _, f := range fields {
		k, _ := json.Marshal(f.name)
		v, _ := json.Marshal(f.value)
		parts = append(parts, string(k)+" = "+string(v))
	}
	return []string{"-c", `model_provider="openwises"`, "-c", "model_providers.openwises={" + strings.Join(parts, ", ") + "}"}
}

// ExecScopedCurrent is the dedicated Go launcher entry, not an HTTP/renderer
// API. It replaces this already-unprivileged process after real OS/private-file
// checks. No executable/home/key argument is accepted and no marker is minted.
func ExecScopedCurrent(args []string) error {
	uid := os.Geteuid()
	if uid == 0 {
		return ErrIdentity
	}
	entry, e := user.LookupId(strconv.Itoa(uid))
	if e != nil || !strings.HasPrefix(entry.Username, "u_") || !namePattern.MatchString(strings.TrimPrefix(entry.Username, "u_")) {
		return ErrIdentity
	}
	gid, e := strconv.ParseUint(entry.Gid, 10, 32)
	if e != nil || uint32(os.Getegid()) != uint32(gid) {
		return ErrIdentity
	}
	return execScoped(osAccount{entry.HomeDir, uint32(uid), uint32(gid)}, args, os.Environ(), ApprovedNativeSHA256)
}
func execScoped(account osAccount, args, env []string, digest string) error {
	if account.uid == 0 || uint32(os.Geteuid()) != account.uid || uint32(os.Getegid()) != account.gid {
		return ErrIdentity
	}
	resolved, e := filepath.EvalSymlinks(account.home)
	if e != nil || !filepath.IsAbs(account.home) || resolved != account.home {
		return ErrStorage
	}
	root, e := openHome(account.home, account.uid)
	if e != nil {
		return e
	}
	defer root.Close()
	if e = noPersonalAuth(root, account.uid); e != nil {
		return e
	}
	provider, e := loadProvider(root, account.uid)
	if e != nil {
		return e
	}
	environment, e := scopedEnvironment(account.home, provider, env)
	if e != nil {
		return e
	}
	arguments, e := scopedArguments(args, provider)
	if e != nil {
		return e
	}
	native, _, _, e := approvedBinary(context.Background(), root, account.uid, digest)
	if e != nil {
		return e
	}
	defer native.Close()
	if terminalInvocation(args) {
		configured, e := refreshTerminalDefaults(root, native, account)
		if e != nil {
			return e
		}
		// A legitimate service rotation may have preceded the preference lock.
		// Reload our own current credential context before the final TUI exec.
		provider, e = loadProvider(root, account.uid)
		if e != nil {
			return e
		}
		environment, e = scopedEnvironment(account.home, provider, env)
		if e != nil {
			return e
		}
		// node 1.0.39: no model chosen and the upstream refuses the
		// configured one -> the gateway's first accepted model.
		if derived, _, ok := defaultModelArguments(args, configured, provider); ok {
			arguments = derived
		}
	}
	fd := native.Fd()
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
	if errno != 0 {
		return ErrProcess
	}
	if _, _, errno = syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_SETFD, flags&^syscall.FD_CLOEXEC); errno != 0 {
		return ErrProcess
	}
	if syscall.Exec("/proc/self/fd/"+strconv.FormatUint(uint64(fd), 10), append([]string{"codex"}, arguments...), environment) != nil {
		return ErrProcess
	}
	return nil
}

// StartScopedClient executes the installed, exact service-selected Go launcher,
// not the direct native CLI. That launcher rechecks private provider context and
// native bytes before replacing itself with the scoped native process.
type scopedSession struct {
	factory  *Factory
	artifact LauncherArtifact
	launch   func(context.Context, *os.File, *os.File, Identity, time.Duration) (*Process, error)
}

func (f *Factory) StartScopedClient(ctx context.Context, id int64, artifact LauncherArtifact) (*codexnative.Client, Identity, error) {
	return (&scopedSession{factory: f, artifact: artifact, launch: startOwned}).start(ctx, id)
}
func (s *scopedSession) start(ctx context.Context, id int64) (*codexnative.Client, Identity, error) {
	f, artifact := s.factory, s.artifact
	if s.launch == nil {
		return nil, Identity{}, ErrProcess
	}

	if f == nil || !f.enabled {
		return nil, Identity{}, ErrDisabled
	}
	if artifact.Size() == 0 {
		return nil, Identity{}, ErrScoped
	}
	name, e := f.account(ctx, id)
	if e != nil {
		return nil, Identity{}, e
	}
	account, e := f.lookup(name)
	if e != nil || account.uid == 0 {
		return nil, Identity{}, ErrIdentity
	}
	root, e := openHome(account.home, account.uid)
	if e != nil {
		return nil, Identity{}, e
	}
	defer root.Close()
	if e = noPersonalAuth(root, account.uid); e != nil {
		return nil, Identity{}, e
	}
	if _, e = loadProvider(root, account.uid); e != nil {
		return nil, Identity{}, e
	}
	workspace, e := openWorkspace(root, account.uid)
	if e != nil {
		return nil, Identity{}, e
	}
	defer workspace.Close()
	native, device, inode, e := approvedBinary(ctx, root, account.uid, f.digest)
	if e != nil {
		return nil, Identity{}, e
	}
	native.Close()
	launcher, e := openAt(root, strings.Split(LauncherRelativePath, "/"), account.uid, false, true)
	if e != nil {
		return nil, Identity{}, e
	}
	defer launcher.Close()
	if e = artifact.matches(launcher); e != nil {
		return nil, Identity{}, e
	}
	fresh, e := f.account(ctx, id)
	if e != nil {
		return nil, Identity{}, e
	}
	again, e := f.lookup(name)
	if e != nil || fresh != name || again != account {
		return nil, Identity{}, ErrIdentity
	}
	identity := Identity{id, name, account.home, account.uid, account.gid, device, inode}
	process, e := s.launch(ctx, launcher, workspace, identity, f.grace)
	if e != nil {
		return nil, Identity{}, e
	}
	client, e := codexnative.New(process, &codexnative.Options{Enabled: true, Workspace: identity.Workspace()})
	if e != nil {
		process.Close()
		return nil, Identity{}, ErrProcess
	}
	if e = client.Initialize(ctx); e != nil {
		client.Close()
		return nil, Identity{}, ErrProcess
	}
	return client, identity, nil
}
