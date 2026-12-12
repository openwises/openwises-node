// Command openwises-agent is the customer-side agent binary: the Go
// port of platform's agent_cli.py (migration slice 5). It wires
// internal/agent + internal/connectivity into a single static binary:
//
//   - argv parsing mirroring agent_cli.py (command positional,
//     --config/--state-dir required, --apply for real execution;
//     without --apply every command except status is a no-side-effect
//     plan, exactly as in Python);
//   - signal wiring: SIGINT/SIGTERM close the stop channel and cancel
//     the context the agent loop waits on (the wiring slice 3 deferred
//     to this binary);
//   - --observe, the shadow-run mode: all state (credentials, journal,
//     telemetry) is redirected to a throwaway copy of the state dir,
//     the connector/reporter surface is stripped from a shadow copy of
//     the config, and a guarding RoundTripper blocks every request
//     that would create, consume or rotate authorization state
//     (enroll, any token grant, operator-grants/ack). Polls, heartbeats
//     and reads flow and are counted; the original state dir and config
//     are never written. See docs/go-m2-shadow-runbook.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"openwises/platform/internal/noderelease"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"openwises/platform/internal/agent"
	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

const usageText = `usage: openwises-agent <command> --config <path> --state-dir <dir> [--apply] [--observe] [--no-rotate]

commands (agent_cli.py parity):
  init begin recover complete tick run status
  connect   begin, print the owner confirmation link, wait until confirmed
  self-recover (one #26 self-recovery attempt; dry run unless the
                config sets "self_recovery": "on")

flags:
  --config <path>    pinned local config (required)
  --state-dir <dir>  credential/journal/telemetry directory (required)
  --apply            execute for real; without it, commands except
                     status only print a plan and touch nothing
  --observe          shadow mode for run/tick/begin/complete/status:
                     state is a discarded copy, connector + automatic
                     network reporting are stripped, and requests that
                     create, consume or rotate authorization state
                     (enroll, token grants, operator-grants/ack) are
                     blocked before they reach the network
  --no-rotate        never rotate the access token (default off): a
                     heartbeat that would need a rotation fails with
                     nothing written or sent, and the rotation
                     scheduler does nothing; for the first
                     heartbeat-only check of a cutover
`

var errHelp = errors.New("help requested")

var commandSet = map[string]bool{
	"init": true, "begin": true, "recover": true, "complete": true, "connect": true,
	"tick": true, "run": true, "status": true, "self-recover": true,
}

type options struct {
	command    string
	configPath string
	stateDir   string
	apply      bool
	observe    bool
	noRotate   bool
}

func parseArgs(args []string) (options, error) {
	var o options
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--apply":
			o.apply = true
		case a == "--observe":
			o.observe = true
		case a == "--no-rotate":
			o.noRotate = true
		case a == "--config" || a == "--state-dir":
			if i+1 >= len(args) {
				return o, fmt.Errorf("%s requires a value", a)
			}
			i++
			if a == "--config" {
				o.configPath = args[i]
			} else {
				o.stateDir = args[i]
			}
		case strings.HasPrefix(a, "--config="):
			o.configPath = strings.TrimPrefix(a, "--config=")
		case strings.HasPrefix(a, "--state-dir="):
			o.stateDir = strings.TrimPrefix(a, "--state-dir=")
		case a == "--help" || a == "-h":
			return o, errHelp
		case strings.HasPrefix(a, "-"):
			return o, fmt.Errorf("unknown flag %s", a)
		default:
			if o.command != "" {
				return o, fmt.Errorf("multiple commands given")
			}
			o.command = a
		}
	}
	if !commandSet[o.command] {
		return o, fmt.Errorf("unknown command %q", o.command)
	}
	if o.configPath == "" || o.stateDir == "" {
		return o, fmt.Errorf("--config and --state-dir are required")
	}
	return o, nil
}

// runDeps carries main's test seams. The zero value is production:
// real signal delivery, the CLI's default clock/rand/wait and the
// default HTTP transport.
type runDeps struct {
	signals      <-chan os.Signal
	roundTripper http.RoundTripper
	clock        func() float64
	rand         func() float64
	wait         agent.WaitFunc
}

func main() {
	os.Exit(runMain(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, runDeps{}))
}

func runMain(args []string, stdin io.Reader, stdout, stderr io.Writer, deps runDeps) int {
	if len(args) == 2 && args[0] == "release-verify" {
		return releaseVerify(args[1], stdout, stderr)
	}
	opts, err := parseArgs(args)
	if errors.Is(err, errHelp) {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "openwises-agent: %v\n%s", err, usageText)
		return 2
	}
	ctx, stop, cleanup := wireSignals(deps.signals, opts.command != "run")
	defer cleanup()
	cfg := agent.AgentCLIConfig{
		ConfigPath: opts.configPath, StateDir: opts.stateDir,
		Command: opts.command, Apply: opts.apply,
		Stdin: stdin, Stdout: stdout, Stop: stop, Ctx: ctx,
		Clock: deps.clock, Rand: deps.rand, Wait: deps.wait,
		RoundTripper: deps.roundTripper, NoRotate: opts.noRotate,
	}
	if opts.observe {
		return runObserve(cfg, opts, stderr)
	}
	return agent.RunAgentCLI(cfg)
}

// wireSignals returns a stop channel closed when the first
// SIGINT/SIGTERM arrives. Every command gets the wiring; only run
// actually waits on it. With cancelOnSignal the context is cancelled
// too. run passes false, as in Python agent_cli (the signal only sets
// the stop event): an in-flight heartbeat finishes within its
// transport timeout and the loop ends with exit 0 and its final
// status, instead of the cancelled tick turning a requested stop
// into instance_agent_unavailable.
func wireSignals(injected <-chan os.Signal, cancelOnSignal bool) (context.Context, <-chan struct{}, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	stop := make(chan struct{})
	sigCh := injected
	var notifyStop func()
	if sigCh == nil {
		ch := make(chan os.Signal, 2)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		sigCh = ch
		notifyStop = func() { signal.Stop(ch) }
	}
	go func() {
		select {
		case <-sigCh:
			close(stop)
			if cancelOnSignal {
				cancel()
			}
		case <-ctx.Done():
		}
	}()
	cleanup := func() {
		cancel()
		if notifyStop != nil {
			notifyStop()
		}
	}
	return ctx, stop, cleanup
}

// runObserve executes the CLI inside the shadow sandbox. In plan mode
// (no --apply, non-status command) the CLI touches nothing already,
// so observe only adds its note.
func runObserve(cfg agent.AgentCLIConfig, opts options, stderr io.Writer) int {
	if !opts.apply && opts.command != "status" {
		code := agent.RunAgentCLI(cfg)
		fmt.Fprintln(stderr, "openwises-agent observe: plan only; no requests made, no state touched")
		return code
	}
	shadowDir, cleanup, err := makeShadowState(opts.stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "openwises-agent: observe setup failed: %v\n", err)
		return 1
	}
	defer cleanup()
	shadowConfig, err := makeShadowConfig(opts.configPath, shadowDir)
	if err != nil {
		fmt.Fprintf(stderr, "openwises-agent: observe setup failed: %v\n", err)
		return 1
	}
	base := cfg.RoundTripper
	if base == nil {
		// The production client's transport (connectivity sharedClient):
		// no proxy from the environment, no transparent gzip. A shadow
		// check must take the same network path as the real agent.
		base = &http.Transport{Proxy: nil, DisableCompression: true}
	}
	guard := newObserveGuard(base)
	cfg.ConfigPath = shadowConfig
	cfg.StateDir = shadowDir
	cfg.RoundTripper = guard
	code := agent.RunAgentCLI(cfg)
	forwarded, blocked := guard.summary()
	fmt.Fprintf(stderr, "openwises-agent observe: forwarded %s; blocked %s; responses %s; shadow state discarded\n",
		formatCounts(forwarded), formatCounts(blocked), formatCounts(guard.responses()))
	return code
}

func formatCounts(counts map[string]int) string {
	if len(counts) == 0 {
		return "0 request(s)"
	}
	keys := make([]string, 0, len(counts))
	total := 0
	for k, v := range counts {
		keys = append(keys, k)
		total += v
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s x%d", k, counts[k]))
	}
	return fmt.Sprintf("%d request(s) [%s]", total, strings.Join(parts, ", "))
}

// makeShadowState creates the throwaway state dir: a copy of
// credentials.json (0600) when one exists, nothing else. The journal
// and telemetry databases are deliberately NOT copied - the shadow's
// verified-lease cache starts empty and dies with the copy.
func makeShadowState(realDir string) (string, func(), error) {
	shadow, err := os.MkdirTemp("", "openwises-agent-observe-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(shadow) }
	if err := os.Chmod(shadow, 0o700); err != nil {
		cleanup()
		return "", nil, err
	}
	src := filepath.Join(realDir, "credentials.json")
	if _, err := os.Lstat(src); err == nil {
		data, err := os.ReadFile(src)
		if err != nil {
			cleanup()
			return "", nil, err
		}
		dst := filepath.Join(shadow, "credentials.json")
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			cleanup()
			return "", nil, err
		}
	}
	return shadow, cleanup, nil
}

// makeShadowConfig writes the shadow config: the operator's config
// with the connector block removed and automatic network reporting
// disabled, so an observed heartbeat acceptance can never trigger a
// connector apply or a network report from the shadow.
func makeShadowConfig(realPath, shadowDir string) (string, error) {
	raw, err := os.ReadFile(realPath)
	if err != nil {
		return "", err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", fmt.Errorf("parse config: %w", err)
	}
	delete(doc, "connector")
	doc["automatic_network"] = false
	out, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	p := filepath.Join(shadowDir, "config.json")
	if err := os.WriteFile(p, out, 0o600); err != nil {
		return "", err
	}
	return p, nil
}

// observeGuard is the shadow-mode RoundTripper. It forwards reads and
// reports (the authorization-result poll, heartbeat, network report,
// connector fetch, operator-grants poll) and blocks - before anything
// reaches the network - the three classes that create, consume or
// rotate authorization state:
//
//	POST /instance/v1/enroll                 (creates an enrollment)
//	POST /instance/v1/token                   (code exchange AND
//	                                           refresh rotation)
//	POST /instance/v1/operator-grants/ack     (acknowledges a grant)
//
// A blocked request gets a synthetic 403 with a fixed error body; the
// caller's normal error path runs and any state it staged stays inside
// the discarded shadow copy. Counts only: paths and tallies, never
// bodies, headers or payload values.
type observeGuard struct {
	base http.RoundTripper

	mu        sync.Mutex
	forwarded map[string]int
	blocked   map[string]int
	// statuses tallies forwarded responses by class and HTTP status
	// ("POST /instance/v1/heartbeat 200"), so a shadow check shows why a
	// request failed (e.g. 415 or 401) without logging any body.
	statuses map[string]int
}

func newObserveGuard(base http.RoundTripper) *observeGuard {
	return &observeGuard{base: base,
		forwarded: map[string]int{}, blocked: map[string]int{}, statuses: map[string]int{}}
}

// observeClass classifies one request: a stable class key and whether
// shadow mode must block it.
func observeClass(req *http.Request) (string, bool) {
	if req.Method == http.MethodPost {
		switch req.URL.Path {
		case licensing.EnrollPath:
			return "enroll", true
		case licensing.TokenPath:
			return "token", true
		case connectivity.OperatorGrantAckPath:
			return "operator-grants/ack", true
		}
	}
	return req.Method + " " + req.URL.Path, false
}

func (g *observeGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	class, block := observeClass(req)
	g.mu.Lock()
	if block {
		g.blocked[class]++
	} else {
		g.forwarded[class]++
	}
	g.mu.Unlock()
	if block {
		body := `{"error":"observe_blocked"}`
		return &http.Response{
			Status:     "403 Forbidden",
			StatusCode: http.StatusForbidden,
			Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			Header:        http.Header{"Content-Type": []string{"application/json"}},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	}
	resp, err := g.base.RoundTrip(req)
	key := class + " error"
	if err == nil {
		key = fmt.Sprintf("%s %d", class, resp.StatusCode)
	}
	g.mu.Lock()
	g.statuses[key]++
	g.mu.Unlock()
	return resp, err
}

func (g *observeGuard) responses() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.statuses))
	for k, v := range g.statuses {
		out[k] = v
	}
	return out
}

func (g *observeGuard) summary() (forwarded, blocked map[string]int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.forwarded, g.blocked
}

// releaseVerify checks a downloaded node release feed (latest.json)
// against the pinned node release key (internal/noderelease) and prints
// "ok <version> <installer sha256>". The root updater (node.sh
// --auto-update) runs it with the installed release's agent, beside its
// own check with the key pinned in node.sh.
func releaseVerify(path string, stdout, stderr io.Writer) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(stderr, "openwises-agent: release-verify: cannot read the feed")
		return 1
	}
	r, err := noderelease.Verify(raw)
	if err != nil {
		fmt.Fprintln(stderr, "openwises-agent: release-verify: signature check failed")
		return 1
	}
	fmt.Fprintf(stdout, "ok %s %s\n", r.Version, r.InstallerSHA256)
	return 0
}
