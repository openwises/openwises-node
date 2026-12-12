// cli.go ports agent_cli.py: local_status and the agent CLI commands
// (init/begin/recover/complete/tick/run/status) with plan mode and the
// fixed error object. Signal wiring (SIGINT/SIGTERM → stop) belongs to
// the future cmd binary, which passes its stop channel in.
package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

// jsonPair is one ordered JSON object member.
type jsonPair struct {
	Key   string
	Value any
}

// writeJSONLine writes one JSON object with the caller's pair order
// (Python json.dumps preserves insertion order; Go maps sort keys).
// HTML escaping is disabled to match Python's output bytes.
func writeJSONLine(out io.Writer, pairs ...jsonPair) {
	var sb strings.Builder
	sb.WriteByte('{')
	for i, p := range pairs {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(marshalJSONValue(p.Key))
		sb.WriteByte(':')
		sb.WriteString(marshalJSONValue(p.Value))
	}
	sb.WriteString("}\n")
	io.WriteString(out, sb.String())
}

// rawJSON passes through verbatim (for pre-ordered nested objects).
type rawJSON string

func marshalJSONValue(v any) string {
	if raw, ok := v.(rawJSON); ok {
		return string(raw)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimRight(buf.String(), "\n")
}

func strptr(s string) *string { return &s }

// LocalStatus ports agent_cli.local_status. A nil LockReason/NextAction
// marshals as JSON null, matching Python's None; heartbeat fields are
// present only when heartbeat.sqlite exists.
type LocalStatus struct {
	State                 string
	Connected             bool
	LockReason            *string
	NextAction            *string
	NetworkSequence       int64
	AccessExpiresAt       *int64
	Recovery              bool
	HasHeartbeatFile      bool
	LastHeartbeatSequence *int64
	LastHeartbeatAt       *int64
	// SelfRecovery is present only when self-recovery.json exists
	// (#26; no Python counterpart, so absent in every Python-parity case).
	SelfRecovery *connectivity.SelfRecoveryView
	// RotationResolve is present only when rotation-resolve.json exists
	// (crash-safe rotation resolve; same shape as self_recovery).
	RotationResolve *connectivity.SelfRecoveryView
	// Network is present only when agent-telemetry.sqlite records a
	// reporter state (no Python counterpart): the reporter state, last
	// error category and the center's current refusal code, if any.
	Network *NetworkStatus
}

// StatusJSON renders a LocalStatus in Python's dict order.
func (s LocalStatus) StatusJSON() string {
	pairs := []jsonPair{
		{"state", s.State},
		{"connected", s.Connected},
		{"lock_reason", s.LockReason},
		{"next_action", s.NextAction},
	}
	if s.State != "uninitialized" {
		pairs = append(pairs,
			jsonPair{"network_sequence", s.NetworkSequence},
			jsonPair{"access_expires_at", s.AccessExpiresAt},
			jsonPair{"recovery", s.Recovery},
		)
		if n := s.Network; n != nil {
			pairs = append(pairs, jsonPair{"network", networkStatusJSON(n)})
		}
		if s.HasHeartbeatFile {
			pairs = append(pairs,
				jsonPair{"last_heartbeat_sequence", s.LastHeartbeatSequence},
				jsonPair{"last_heartbeat_at", s.LastHeartbeatAt},
			)
		}
		backoffJSON := func(v *connectivity.SelfRecoveryView) rawJSON {
			return rawJSON(
				"{" + marshalJSONValue("last") + ":" + marshalJSONValue(v.Last) +
					"," + marshalJSONValue("attempts") + ":" + marshalJSONValue(v.Attempts) +
					"," + marshalJSONValue("next_at") + ":" + marshalJSONValue(v.NextAt) +
					"," + marshalJSONValue("halted") + ":" + marshalJSONValue(v.Halted) + "}")
		}
		if v := s.SelfRecovery; v != nil {
			pairs = append(pairs, jsonPair{"self_recovery", backoffJSON(v)})
		}
		if v := s.RotationResolve; v != nil {
			pairs = append(pairs, jsonPair{"rotation_resolve", backoffJSON(v)})
		}
	}
	var sb strings.Builder
	sb.WriteByte('{')
	for i, p := range pairs {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(marshalJSONValue(p.Key))
		sb.WriteByte(':')
		sb.WriteString(marshalJSONValue(p.Value))
	}
	sb.WriteString("}")
	return sb.String()
}

// ComputeLocalStatus ports local_status. A credential read failure
// propagates (the CLI maps it to instance_agent_unavailable).
func ComputeLocalStatus(creds *connectivity.AgentCredentials, root string) (LocalStatus, error) {
	if _, err := os.Lstat(creds.Path); err != nil {
		if creds.NodeRemoved() {
			// Removed at the centre; node.sh takes a new install code.
			// 1.0.25: a legacy set-aside (marker code device_revoked)
			// that the self-heal may still restore says self_heal.
			next := "reinstall"
			if creds.SelfHealPending() {
				next = "self_heal"
			}
			return LocalStatus{
				State: "uninitialized", Connected: false,
				LockReason: strptr(connectivity.NodeRemovedCode), NextAction: strptr(next),
			}, nil
		}
		return LocalStatus{
			State: "uninitialized", Connected: false,
			LockReason: strptr("not_initialized"), NextAction: strptr("init"),
		}, nil
	}
	rec, err := creds.Read()
	if err != nil {
		return LocalStatus{}, err
	}
	phase, _ := rec.Str("phase")
	status := LocalStatus{State: phase, Connected: phase == "ready"}
	var lockReason *string
	switch phase {
	case "rotating":
		lockReason = strptr("token_rotation_ambiguous")
	case "exchanging":
		lockReason = strptr("token_exchange_ambiguous")
	case "pending":
		if _, ok := rec.Str("request_id"); !ok {
			lockReason = strptr("enrollment_ambiguous")
		}
	}
	rot, rotPresent, err := connectivity.RotationOf(rec)
	if err != nil {
		return LocalStatus{}, err
	}
	if phase == "rotating" && rotPresent {
		// #26 F1 S3: a rotation record drives the status; a legacy
		// rotating record without one keeps the amb_count mapping
		// (explicitly uncovered, contract R1.5).
		now := int64(creds.Clock())
		if rot.Failed != "" {
			status.LockReason = strptr("token_rotation_failed")
			status.NextAction = strptr("run_recover")
		} else if now < rot.Deadline && rot.MintAttempts < connectivity.RotationMintBudget {
			status.LockReason = lockReason
			status.NextAction = strptr("retry_window_open")
		} else {
			status.LockReason = lockReason
			status.NextAction = strptr("run_recover")
		}
	} else if lockReason != nil {
		status.LockReason = lockReason
		ambOK := false
		if n, ok := rec.Int("amb_count"); ok && n < 3 {
			ambOK = true
		}
		if ambOK {
			status.NextAction = strptr("retry_window_open")
		} else {
			status.NextAction = strptr("run_recover")
		}
	} else if phase == "pending" {
		status.NextAction = strptr("owner_confirmation_required")
	} else if phase == "new" {
		if recov, _ := rec.Get("recovery"); recov == true {
			status.NextAction = strptr("owner_confirmation_required")
		} else {
			status.NextAction = strptr("begin")
		}
	}
	if n, ok := rec.Int("network_sequence"); ok {
		status.NetworkSequence = n
	}
	if n, ok := rec.Int("access_expires_at"); ok {
		status.AccessExpiresAt = &n
	}
	if recov, _ := rec.Get("recovery"); recov == true {
		status.Recovery = true
	}
	if view, err := creds.SelfRecoveryStatus(); err == nil && view.Present {
		status.SelfRecovery = &view
	}
	if view, err := creds.RotationResolveStatus(); err == nil && view.Present {
		status.RotationResolve = &view
		if phase == "rotating" && !view.Halted && connectivity.IsInactiveCode(view.Last) {
			// The licence or device is not active; retried with the
			// capped backoff (1.0.25; was hourly).
			status.LockReason = strptr(connectivity.InactiveLockReason(view.Last))
			status.NextAction = strptr("retry_soon")
		}
	}
	status.Network = ReadNetworkStatus(filepath.Join(root, "agent-telemetry.sqlite"))
	journalPath := filepath.Join(root, "heartbeat.sqlite")
	if _, err := os.Stat(journalPath); err == nil {
		status.HasHeartbeatFile = true
		journal, err := licensing.NewStateJournal(journalPath)
		if err == nil {
			if state, err := journal.Load(creds.Binding); err == nil && state != nil {
				seq := state.Sequence
				at := state.LastSuccessAt
				status.LastHeartbeatSequence = &seq
				status.LastHeartbeatAt = &at
			}
		}
	}
	return status, nil
}

// AgentCLIConfig carries RunAgentCLI's inputs. Ctx, Clock, Rand, Wait
// and RoundTripper are test seams; production callers leave them zero
// and get context.Background, wall clock, math/rand jitter, a
// stop/timer wait and the default HTTP transport.
type AgentCLIConfig struct {
	ConfigPath   string
	StateDir     string
	Command      string
	Apply        bool
	Stdin        io.Reader
	Stdout       io.Writer
	Stop         <-chan struct{}
	Ctx          context.Context
	Clock        func() float64
	Rand         func() float64
	Wait         WaitFunc
	RoundTripper http.RoundTripper
	// RotationWait is the RotationScheduler's wait seam for "run"
	// (#26 F1 S3); nil means a real stop/ctx-aware timer.
	RotationWait WaitFunc
	// NoRotate (--no-rotate, default off) builds the transport with
	// DisableRotation: heartbeats, reports and connector reads run, a
	// due token rotation is refused before any write or request. For
	// the first heartbeat-only check of a cutover.
	NoRotate bool
	// Stderr receives the agent's log lines (refusal codes and
	// connector recovery); nil means os.Stderr.
	Stderr io.Writer
	// ConnectTimeout / ConnectPoll bound the "connect" command (zero:
	// DefaultConnectTimeout, every 3 s).
	ConnectTimeout time.Duration
	ConnectPoll    time.Duration
}

// DefaultConnectTimeout is how long "connect" waits for the owner.
const DefaultConnectTimeout = 15 * time.Minute

// RunAgentCLI ports agent_cli.main. Exit codes: 0 on success (plan
// mode included), 1 with the fixed error object on any failure.
func RunAgentCLI(cfg AgentCLIConfig) int {
	out := cfg.Stdout
	if out == nil {
		out = os.Stdout
	}
	ctx := cfg.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if !cfg.Apply && cfg.Command != "status" {
		writeJSONLine(out,
			jsonPair{"state", "plan"},
			jsonPair{"command", cfg.Command},
			jsonPair{"services_started", false})
		return 0
	}
	code, err := runAgentCLIInner(ctx, cfg)
	if err != nil {
		writeJSONLine(out, jsonPair{"error", "instance_agent_unavailable"})
		return 1
	}
	return code
}

func runAgentCLIInner(ctx context.Context, cfg AgentCLIConfig) (int, error) {
	out := cfg.Stdout
	if out == nil {
		out = os.Stdout
	}
	// owner rebind (1.0.19): a switch a crash interrupted is finished
	// before the config is read (owner_rebind.go)
	if cfg.Command == "run" || cfg.Command == "tick" {
		if err := ResumeOwnerRebind(cfg.StateDir, cfg.ConfigPath, func(f string, a ...any) {
			if cfg.Stderr != nil {
				fmt.Fprintf(cfg.Stderr, f+"\n", a...)
			} else {
				fmt.Fprintf(os.Stderr, f+"\n", a...)
			}
		}); err != nil {
			return 0, err
		}
	}
	config, err := connectivity.LoadConfigFile(cfg.ConfigPath, map[string]bool{
		"automatic_network": true, "node_zone": true, "connector": true,
		"interval_seconds": true, "rotation_reconcile": true,
		"self_recovery": true, "rotation_resolve": true, "offers_file": true, "orders_dir": true,
	})
	if err != nil {
		return 0, err
	}
	// #26 F1 explicit opt-in for rotation_id reconcile (bool only), as
	// agent_cli: absent means the legacy 3-field refresh.
	rotationReconcile := false
	if v, ok := config.Get("rotation_reconcile"); ok {
		b, isBool := v.(bool)
		if !isBool {
			return 0, fmt.Errorf("rotation_reconcile must be a bool")
		}
		rotationReconcile = b
	}
	// #26 self-recovery mode: "off" (default when absent), "dry_run"
	// (decide and report only) or "on".
	selfRecoveryMode := connectivity.SelfRecoveryOff
	if v, ok := config.Get("self_recovery"); ok {
		m, isStr := v.(string)
		if !isStr || !connectivity.ValidSelfRecoveryMode(m) {
			return 0, fmt.Errorf("self_recovery must be off, dry_run or on")
		}
		selfRecoveryMode = m
	}
	// Crash-safe rotation resolve: on unless the config says false.
	rotationResolve := true
	if v, ok := config.Get("rotation_resolve"); ok {
		b, isBool := v.(bool)
		if !isBool {
			return 0, fmt.Errorf("rotation_resolve must be a bool")
		}
		rotationResolve = b
	}
	origin, _ := config.Str("origin")
	siteID, _ := config.Str("site_id")
	binding, err := connectivity.BindingFromRecord(mustRecord(config, "binding"))
	if err != nil {
		return 0, err
	}
	creds, err := connectivity.NewAgentCredentials(
		filepath.Join(cfg.StateDir, "credentials.json"),
		origin, siteID, binding, cfg.Clock)
	if err != nil {
		return 0, err
	}
	if cfg.Command == "status" {
		status, err := ComputeLocalStatus(creds, cfg.StateDir)
		if err != nil {
			return 0, err
		}
		fmt.Fprintln(out, status.StatusJSON())
		return 0, nil
	}
	if cfg.Command == "init" {
		phase, err := creds.Initialize()
		if err != nil {
			return 0, err
		}
		writeJSONLine(out, jsonPair{"state", phase})
		return 0, nil
	}
	zone, _ := config.Str("node_zone")
	transport, err := connectivity.NewAgentTransport(creds, connectivity.TransportConfig{
		Enabled: true, ConnectorZone: zone, RoundTripper: cfg.RoundTripper,
		RotationReconcile: rotationReconcile, DisableRotation: cfg.NoRotate,
	})
	if err != nil {
		return 0, err
	}
	switch cfg.Command {
	case "connect":
		// One-command node installer: begin, print the owner
		// confirmation link, then poll until the owner confirmed and
		// the agent holds its tokens (or ConnectTimeout passes). The
		// existing connectivity.RunAuthorizationConnect flow; codes and
		// tokens are never printed.
		timeout := cfg.ConnectTimeout
		if timeout <= 0 {
			timeout = DefaultConnectTimeout
		}
		every := cfg.ConnectPoll
		if every <= 0 {
			every = 3 * time.Second
		}
		return connectivity.RunAuthorizationConnect(ctx, transport, &connectivity.AuthorizationDelivery{Transport: transport}, out, every, timeout), nil
	case "begin", "recover":
		if cfg.Command == "recover" {
			if err := creds.PrepareRecovery(); err != nil {
				return 0, err
			}
		}
		pending, err := transport.Begin(ctx)
		if err != nil {
			return 0, err
		}
		pairs := []jsonPair{
			{"request_id", pending.RequestID},
			{"state", pending.State},
		}
		if pending.Recovery {
			pairs = append(pairs, jsonPair{"recovery", true})
		}
		writeJSONLine(out, pairs...)
		return 0, nil
	case "complete":
		stdin := cfg.Stdin
		if stdin == nil {
			stdin = os.Stdin
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, 4097))
		if err != nil || len(raw) > 4096 {
			return 0, fmt.Errorf("complete input too large")
		}
		parsed, err := connectivity.ParseOrderedJSON(raw)
		if err != nil {
			return 0, err
		}
		value, ok := parsed.(*connectivity.Record)
		if !ok || len(value.Keys()) != 2 {
			return 0, fmt.Errorf("complete input shape required")
		}
		code, ok1 := value.Str("code")
		state, ok2 := value.Str("state")
		if !ok1 || !ok2 {
			return 0, fmt.Errorf("complete input fields required")
		}
		if err := transport.Complete(ctx, code, state); err != nil {
			return 0, err
		}
		writeJSONLine(out, jsonPair{"state", "connected"})
		return 0, nil
	}
	// tick / run share the trust/journal/telemetry/agent wiring.
	keysValue, ok := config.Get("receipt_keys")
	if !ok {
		return 0, fmt.Errorf("receipt_keys required")
	}
	keysRec, ok := keysValue.(*connectivity.Record)
	if !ok || len(keysRec.Keys()) < 1 || len(keysRec.Keys()) > 8 {
		return 0, fmt.Errorf("receipt_keys shape required")
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, kid := range keysRec.Keys() {
		keyValue, _ := keysRec.Get(kid)
		keyRec, ok := keyValue.(*connectivity.Record)
		if !ok || len(keyRec.Keys()) != 4 {
			return 0, fmt.Errorf("receipt key shape required")
		}
		kty, _ := keyRec.Str("kty")
		crv, _ := keyRec.Str("crv")
		if kty != "EC" || crv != "P-256" {
			return 0, fmt.Errorf("receipt key curve required")
		}
		pub, err := parseECPublicJWK(keyRec)
		if err != nil {
			return 0, err
		}
		keys[kid] = pub
	}
	trust, err := licensing.NewReceiptTrust(origin, keys)
	if err != nil {
		return 0, err
	}
	journal, err := licensing.NewStateJournal(filepath.Join(cfg.StateDir, "heartbeat.sqlite"))
	if err != nil {
		return 0, err
	}
	watermark := func() (connectivity.Watermark, error) {
		state, err := journal.Load(binding)
		if err != nil || state == nil {
			return connectivity.Watermark{}, err
		}
		return connectivity.Watermark{Sequence: state.Sequence, ReceiptID: state.ReceiptID}, nil
	}
	selfRecover := func(ctx context.Context) (connectivity.SelfRecoveryOutcome, error) {
		return transport.SelfRecover(ctx, selfRecoveryMode, watermark)
	}
	if cfg.Command == "self-recover" {
		// One operator-run attempt. With self_recovery off it only
		// reports what an attempt would do (dry run).
		mode := selfRecoveryMode
		if mode == connectivity.SelfRecoveryOff {
			mode = connectivity.SelfRecoveryDryRun
		}
		result, err := transport.SelfRecover(ctx, mode, watermark)
		if err != nil {
			return 0, err
		}
		writeJSONLine(out,
			jsonPair{"state", result.State}, jsonPair{"code", result.Code},
			jsonPair{"next_at", result.NextAt}, jsonPair{"mode", mode})
		return 0, nil
	}
	telemetry, err := NewTelemetry(filepath.Join(cfg.StateDir, "agent-telemetry.sqlite"), cfg.Clock)
	if err != nil {
		return 0, err
	}
	defer telemetry.Close()
	client, err := transport.HeartbeatClient(trust, journal)
	if err != nil {
		return 0, err
	}
	var reporter *connectivity.NetworkReporter
	var pollConnector *connectivity.ConnectorDelivery
	if auto, _ := config.Get("automatic_network"); auto == true {
		var connector *connectivity.ConnectorDelivery
		if connValue, present := config.Get("connector"); present {
			if !transport.HasZone {
				return 0, fmt.Errorf("connector requires a connector zone")
			}
			connRec, ok := connValue.(*connectivity.Record)
			if !ok {
				return 0, fmt.Errorf("connector shape required")
			}
			for _, k := range []string{"binary", "sha256", "version", "unit_dir"} {
				if !connRec.Has(k) {
					return 0, fmt.Errorf("connector key %s required", k)
				}
			}
			for _, k := range connRec.Keys() {
				switch k {
				case "binary", "sha256", "version", "unit_dir", "web_origin":
				default:
					return 0, fmt.Errorf("unknown connector key %s", k)
				}
			}
			binary, _ := connRec.Str("binary")
			sha, _ := connRec.Str("sha256")
			version, _ := connRec.Str("version")
			unitDir, _ := connRec.Str("unit_dir")
			manager := connectivity.NewConnectorService(unitDir, version, nil, true)
			var publicOrigin *connectivity.WebOriginService
			if webValue, present := connRec.Get("web_origin"); present {
				webRec, ok := webValue.(*connectivity.Record)
				if !ok || len(webRec.Keys()) != 2 {
					return 0, fmt.Errorf("web_origin shape required")
				}
				unit, _ := webRec.Str("unit")
				unitSHA, _ := webRec.Str("unit_sha256")
				publicOrigin = connectivity.NewWebOriginService(unitDir, version, unit, unitSHA, nil, true)
			}
			connector = &connectivity.ConnectorDelivery{
				Credentials: creds, Manager: manager, Binary: binary,
				SHA256: sha, Enabled: true, PublicOrigin: publicOrigin,
			}
		}
		reporter = connectivity.NewNetworkReporter(transport,
			connectivity.SystemAddresses{}.Addresses, connector, nil,
			connectivity.ConnectorRefreshSeconds, telemetry)
		logOut := cfg.Stderr
		if logOut == nil {
			logOut = os.Stderr
		}
		reporter.Logf = func(format string, args ...any) {
			fmt.Fprintf(logOut, format+"\n", args...)
		}
		if connector != nil {
			unitDir := connector.Manager.Directory()
			reporter.Health = &connectivity.CloudflaredHealth{
				Binary:    connector.Binary,
				TokenFile: creds.Path + ".connector-token",
				Unit:      connectivity.ConnectorUnitName(unitDir, binding.InstanceID),
				Journal:   connectivity.UserJournal,
			}
		}
		pollConnector = connector
	}
	// Issue #8: public seat plans, read from the instance web's
	// hand-off file and reported after verified heartbeats (absent key:
	// no offers reporting, unchanged behaviour).
	var offersReporter *OffersReporter
	if v, ok := config.Get("offers_file"); ok {
		path, isStr := v.(string)
		if !isStr || !filepath.IsAbs(path) {
			return 0, fmt.Errorf("offers_file must be an absolute path")
		}
		offersReporter = &OffersReporter{Path: path, Sender: transport, Clock: creds.Clock}
	}
	// Issue #39 phase B: paid platform seat orders, exchanged with the
	// instance web through its hand-off directory (absent key: no
	// order delivery, unchanged behaviour).
	var ordersSync *OrdersSync
	if v, ok := config.Get("orders_dir"); ok {
		path, isStr := v.(string)
		if !isStr || !filepath.IsAbs(path) {
			return 0, fmt.Errorf("orders_dir must be an absolute path")
		}
		ordersSync = &OrdersSync{Dir: path, Sender: transport, Clock: creds.Clock, Release: NodeReleaseSource(path),
			UpdateDir: filepath.Join(filepath.Dir(path), "node-update")}
		// owner rebind (1.0.19): a refresh answered for the new owner is
		// kept until the rebind arrives (pending_grant.go)
		creds.PendingGrant = true
		rebindLog := cfg.Stderr
		if rebindLog == nil {
			rebindLog = os.Stderr
		}
		ordersSync.Rebind = &OwnerRebinder{StateDir: cfg.StateDir, ConfigPath: cfg.ConfigPath, Binding: binding,
			Trust: trust, Journal: journal, Creds: creds, Clock: creds.Clock,
			Logf: func(f string, a ...any) { fmt.Fprintf(rebindLog, f+"\n", a...) }}
	}
	interval := 240.0
	if v, ok := config.Get("interval_seconds"); ok {
		parsed, ok := intervalValue(v)
		if !ok {
			return 0, fmt.Errorf("heartbeat interval must be 30-3600 seconds")
		}
		interval = parsed
	}
	randFunc := cfg.Rand
	if randFunc == nil {
		randFunc = rand.Float64
	}
	// wake lets an adopted rotation cut the default heartbeat wait short
	// (#26 F1 S3); an injected Wait is used as-is.
	wake := make(chan struct{}, 1)
	waitFunc := cfg.Wait
	if waitFunc == nil {
		waitFunc = func(stop <-chan struct{}, seconds float64) bool {
			select {
			case <-stop:
				return true
			case <-ctx.Done():
				return false
			case <-wake:
				return false
			case <-time.After(time.Duration(seconds * float64(time.Second))):
				return false
			}
		}
	}
	// Until the first connector runs (fresh bind, consent just given, a
	// 409 connector_pending), report again within 15-60 s, not 240 s.
	if reporter != nil && cfg.Wait == nil {
		normal := waitFunc
		waitFunc = func(stop <-chan struct{}, seconds float64) bool {
			if w := reporter.SettleWait(float64(time.Now().UnixNano()) / 1e9); w > 0 && w < seconds {
				seconds = w
			}
			return normal(stop, seconds)
		}
	}
	// 1.0.18: the web drops "exchange-now" in the hand-off directory when a
	// seat's key or workspace changed; the orders + node-config exchange
	// then runs within ~5 s instead of at the next heartbeat (240 s), so a
	// new OpenWises Desktop key is usable right away.
	if ordersSync != nil && cfg.Wait == nil {
		slice := waitFunc
		waitFunc = func(stop <-chan struct{}, seconds float64) bool {
			end := time.Now().Add(time.Duration(seconds * float64(time.Second)))
			for {
				left := time.Until(end).Seconds()
				if left <= 0 {
					return false
				}
				if left > ExchangeNowPollSeconds {
					left = ExchangeNowPollSeconds
				}
				if slice(stop, left) {
					return true
				}
				if ctx.Err() != nil {
					return false
				}
				if ordersSync.TakeExchangeNow() {
					_ = ordersSync.Sync(ctx)
				}
			}
		}
	}
	var onVerified OnVerifiedFunc
	if reporter != nil || offersReporter != nil || ordersSync != nil {
		onVerified = func(ctx context.Context, lease *licensing.Lease) error {
			var err error
			if reporter != nil {
				err = reporter.Report(ctx, lease.SignatureVerified)
			}
			if offersReporter != nil && lease.SignatureVerified {
				_ = offersReporter.Report(ctx)
			}
			if ordersSync != nil && lease.SignatureVerified {
				_ = ordersSync.Sync(ctx)
			}
			return err
		}
	}
	agentObj, err := NewLicenseHeartbeatAgent(
		func() (HeartbeatRefresher, error) { return client, nil },
		true, interval, onVerified, waitFunc, randFunc, telemetry)
	if err != nil {
		return 0, err
	}
	// 1.0.25: an accepted heartbeat drops the persisted resolve backoff.
	agentObj.SetOnAccepted(func() { _ = creds.ResetRotationResolve() })
	switch cfg.Command {
	case "tick":
		// #26 F1 S3: one due rotation step first; when it adopts, the
		// heartbeat tick below is the immediate confirming use.
		// A step error (e.g. no credential file yet) is not fatal here:
		// the heartbeat tick reports the credential state as before.
		tickScheduler := NewRotationScheduler(transport, nil, nil)
		tickScheduler.SetSelfRecovery(selfRecover)
		if rotationResolve {
			tickScheduler.SetRotationResolve(transport.ResolveRotation)
			tickScheduler.SetSelfHeal(transport.SelfHealRemoved)
		}
		_, _ = tickScheduler.Step(ctx)
		result, err := agentObj.Tick(ctx)
		if err != nil {
			return 0, err
		}
		pairs := []jsonPair{{"state", result.State}}
		if reporter != nil {
			pairs = append(pairs, jsonPair{"network", reporter.State})
		}
		if offersReporter != nil {
			pairs = append(pairs, jsonPair{"offers", offersReporter.CurrentState()})
		}
		if ordersSync != nil {
			pairs = append(pairs, jsonPair{"orders", ordersSync.CurrentState()})
		}
		pairs = append(pairs, jsonPair{"telemetry", telemetrySummaryJSON(telemetry.Summary())})
		writeJSONLine(out, pairs...)
		return 0, nil
	case "run":
		stop := cfg.Stop
		if stop == nil {
			never := make(chan struct{})
			stop = never
		}
		// #26 F1 S3: the RotationScheduler runs beside the heartbeat
		// loop with its own timing; an adoption only wakes the
		// heartbeat wait early (the immediate confirming heartbeat).
		// It never reads or changes the heartbeat failure streak.
		rotationStop := make(chan struct{})
		rotationDone := make(chan struct{})
		rotationWait := cfg.RotationWait
		if rotationWait == nil {
			rotationWait = func(stop <-chan struct{}, seconds float64) bool {
				select {
				case <-stop:
					return true
				case <-ctx.Done():
					return true
				case <-time.After(time.Duration(seconds * float64(time.Second))):
					return false
				}
			}
		}
		scheduler := NewRotationScheduler(transport, rotationWait, func(context.Context) {
			select {
			case wake <- struct{}{}:
			default:
			}
		})
		scheduler.SetSelfRecovery(selfRecover)
		if rotationResolve {
			scheduler.SetRotationResolve(transport.ResolveRotation)
			scheduler.SetSelfHeal(transport.SelfHealRemoved)
		}
		go func() {
			defer close(rotationDone)
			scheduler.Run(ctx, rotationStop)
		}()
		// #30 F5: the bounded rotating poll runs only when connector
		// delivery is configured (run mode only). Its derived ctx is
		// cancelled on stop so an in-flight Request ends; an Apply
		// already in its locked block completes before the join.
		pollStop := make(chan struct{})
		pollDone := make(chan struct{})
		pollCtx, pollCancel := context.WithCancel(ctx)
		if pollConnector != nil && transport.HasZone {
			poller := NewRotatingPoller(creds, transport, pollConnector, rotationWait, creds.Clock)
			go func() {
				defer close(pollDone)
				poller.Run(pollCtx, pollStop)
			}()
		} else {
			close(pollDone)
		}
		// Issue #8: the offers file poll (an admin plan change reaches
		// the centre within OffersPollSeconds); same stop discipline.
		offersStop := make(chan struct{})
		offersDone := make(chan struct{})
		if offersReporter != nil {
			go func() {
				defer close(offersDone)
				offersReporter.Run(pollCtx, offersStop, rotationWait)
			}()
		} else {
			close(offersDone)
		}
		// Issue #39 phase B: the paid seat order poll; same discipline.
		ordersStop := make(chan struct{})
		ordersDone := make(chan struct{})
		if ordersSync != nil {
			go func() {
				defer close(ordersDone)
				ordersSync.Run(pollCtx, ordersStop, rotationWait)
			}()
		} else {
			close(ordersDone)
		}
		// 2026-11-11: connector health watch (refetch + restart when the
		// tunnel stays unhealthy); same stop discipline.
		healthStop := make(chan struct{})
		healthDone := make(chan struct{})
		if reporter != nil && reporter.Health != nil {
			go func() {
				defer close(healthDone)
				for {
					if rotationWait(healthStop, connectivity.HealthCheckSeconds) || pollCtx.Err() != nil {
						return
					}
					reporter.CheckHealth(pollCtx)
				}
			}()
		} else {
			close(healthDone)
		}
		result, err := agentObj.Run(ctx, stop)
		close(healthStop)
		close(ordersStop)
		close(offersStop)
		close(pollStop)
		pollCancel()
		<-healthDone
		<-ordersDone
		<-offersDone
		<-pollDone
		close(rotationStop)
		<-rotationDone
		if err != nil {
			return 0, err
		}
		writeJSONLine(out,
			jsonPair{"state", result.State},
			jsonPair{"telemetry", telemetrySummaryJSON(telemetry.Summary())})
		return 0, nil
	}
	return 0, fmt.Errorf("unknown command %s", cfg.Command)
}

func mustRecord(config *connectivity.Record, key string) any {
	v, _ := config.Get(key)
	return v
}

// intervalValue reads interval_seconds from a config value. A value
// loaded from disk arrives as connectivity.JSONNumber (the ordered
// parser keeps number literals verbatim, the analog of Python's int /
// float from json.loads); programmatic callers may pass int64 or
// float64. Anything else fails, as Python's numeric comparison does.
// Found by the cmd/agent binary tests (migration slice 5): before
// this case existed, every real config carrying interval_seconds —
// both pilot configs set it — made tick/run fail outright.
func intervalValue(v any) (float64, bool) {
	switch n := v.(type) {
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case connectivity.JSONNumber:
		f, err := strconv.ParseFloat(string(n), 64)
		if err != nil {
			return 0, false
		}
		return f, true
	}
	return 0, false
}

// parseECPublicJWK is the PyJWK.from_dict equivalent for P-256 keys:
// exactly {kty, crv, x, y} is enforced by the caller; here the
// coordinates are decoded and checked onto the curve.
func parseECPublicJWK(key *connectivity.Record) (*ecdsa.PublicKey, error) {
	xB64, _ := key.Str("x")
	yB64, _ := key.Str("y")
	xBytes, err := base64.RawURLEncoding.DecodeString(xB64)
	if err != nil {
		return nil, err
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(yB64)
	if err != nil {
		return nil, err
	}
	if len(xBytes) != 32 || len(yBytes) != 32 {
		return nil, fmt.Errorf("p-256 coordinates must be 32 bytes")
	}
	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, fmt.Errorf("p-256 point not on curve")
	}
	return pub, nil
}

// telemetrySummaryJSON renders a TelemetrySummary as an ordered JSON
// object (dict order is unpinned in Python; this order is stable).
func telemetrySummaryJSON(s TelemetrySummary) rawJSON {
	pairs := []jsonPair{
		{"heartbeat_accepted", s.HeartbeatAccepted},
		{"heartbeat_failed", s.HeartbeatFailed},
		{"heartbeat_state", s.HeartbeatState},
		{"reporter_state", s.ReporterState},
		{"last_error_category", s.LastErrorCategory},
		{"last_ok_at", s.LastOkAt},
	}
	var sb strings.Builder
	sb.WriteByte('{')
	for i, p := range pairs {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(marshalJSONValue(p.Key))
		sb.WriteByte(':')
		sb.WriteString(marshalJSONValue(p.Value))
	}
	if r := s.Refusal; r != nil {
		sb.WriteString(`,"refusal":` + refusalJSON(r))
	}
	sb.WriteString(`,"steps_ms":{`)
	i := 0
	for k, v := range s.StepsMs {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(marshalJSONValue(k))
		sb.WriteByte(':')
		sb.WriteString(marshalJSONValue(v))
		i++
	}
	sb.WriteString("}}")
	return rawJSON(sb.String())
}

func refusalJSON(r *RefusalSummary) string {
	return "{" + marshalJSONValue("step") + ":" + marshalJSONValue(r.Step) +
		"," + marshalJSONValue("code") + ":" + marshalJSONValue(r.Code) +
		"," + marshalJSONValue("since") + ":" + marshalJSONValue(r.Since) + "}"
}

// networkStatusJSON is the `status` network object: reporter_state,
// last_error_category and refusal ({step, code, since} or null).
func networkStatusJSON(n *NetworkStatus) rawJSON {
	refusal := "null"
	if n.Refusal != nil {
		refusal = refusalJSON(n.Refusal)
	}
	return rawJSON("{" + marshalJSONValue("reporter_state") + ":" + marshalJSONValue(n.ReporterState) +
		"," + marshalJSONValue("last_error_category") + ":" + marshalJSONValue(n.LastErrorCategory) +
		"," + marshalJSONValue("last_ok_at") + ":" + marshalJSONValue(n.LastOkAt) +
		"," + marshalJSONValue("refusal") + ":" + refusal + "}")
}
