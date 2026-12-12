//go:build linux

package instanceweb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"openwises/platform/internal/ops"
)

// Caller bridge for Root's cmd/ops-account-worker (protocol
// openwises-ops-account-v1). The authenticated server process runs the
// FIXED pinned binary through the existing `sudo -n -- BINARY
// --openwises-data-dir DATA_DIR` (no shell), writes exactly one JSON
// request object, closes stdin and parses the single strict JSON response.
// The binary's sha256 is verified before every exec. Account effects are
// never retried automatically; an incomplete/unknown answer is reported as
// such. This adds no sudo rule: without an existing sudo -n permission for
// the pinned binary, sudo refuses and the call fails.

const opsWorkerProtocol = "openwises-ops-account-v1"

// OpsWorker is the pinned worker invocation.
type OpsWorker struct {
	Path    string // absolute path of the pinned binary
	SHA256  string // expected lowercase hex digest of the binary
	DataDir string // instance data directory (PLATFORM_DATA_DIR)
	// Launcher precedes Path; default {"/usr/bin/sudo", "-n", "--"}. Tests
	// set an empty launcher to run a fake worker directly.
	Launcher []string
	Timeout  time.Duration // default 100 s (the worker bounds itself to 90 s)
}

// OpsWorkerError is a worker refusal or failure (ProvisionError kind for
// the usr/IDE seams). Unknown marks an operation whose effect may have
// started: inspect before any retry.
type OpsWorkerError struct {
	Code    string
	Unknown bool
}

func (e *OpsWorkerError) Error() string {
	if e.Unknown {
		return "account operation result unknown (" + e.Code + "); inspect before retrying"
	}
	return "account operation refused: " + e.Code
}

type opsWorkerRequest struct {
	Protocol  string `json:"protocol"`
	Action    string `json:"action"`
	UserID    int64  `json:"user_id"`
	Username  string `json:"username"`
	PublicKey string `json:"public_key,omitempty"`
	Hygiene   any    `json:"hygiene,omitempty"`
	// gateway-env only (1.0.35): sent on stdin, never on argv or in logs
	GatewayKey string `json:"gateway_key,omitempty"`
	BaseURL    string `json:"base_url,omitempty"`
	// gateway-heal only (1.0.41)
	Probe bool `json:"probe,omitempty"`
}

type opsWorkerResponse struct {
	Protocol string          `json:"protocol"`
	OK       *bool           `json:"ok"`
	Error    string          `json:"error,omitempty"`
	Result   json.RawMessage `json:"result,omitempty"`
}

const opsWorkerMaxOutput = 1 << 20

func (w *OpsWorker) verify() error {
	if !strings.HasPrefix(w.Path, "/") {
		return &OpsWorkerError{Code: "worker_path_not_absolute"}
	}
	fi, err := os.Lstat(w.Path)
	if err != nil || !fi.Mode().IsRegular() {
		return &OpsWorkerError{Code: "worker_binary_unavailable"}
	}
	f, err := os.Open(w.Path)
	if err != nil {
		return &OpsWorkerError{Code: "worker_binary_unavailable"}
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return &OpsWorkerError{Code: "worker_binary_unavailable"}
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(w.SHA256))) != 1 {
		return &OpsWorkerError{Code: "worker_binary_sha256_mismatch"}
	}
	return nil
}

// Run performs one action and returns the worker's raw result object.
func (w *OpsWorker) Run(ctx context.Context, action string, userID int64, username, publicKey string) (json.RawMessage, error) {
	return w.run(ctx, opsWorkerRequest{Protocol: opsWorkerProtocol, Action: action, UserID: userID, Username: username, PublicKey: publicKey})
}

// RunGatewayEnv writes the managed gateway block of the seat's ~/.profile
// (the worker runs as root; the web cannot write another account's home).
func (w *OpsWorker) RunGatewayEnv(ctx context.Context, userID int64, username, baseURL, key string) (json.RawMessage, error) {
	return w.run(ctx, opsWorkerRequest{Protocol: opsWorkerProtocol, Action: "gateway-env", UserID: userID, Username: username, GatewayKey: key, BaseURL: baseURL})
}

// RunGatewayHeal checks one seat home against the node seat gateway address
// and heals ~/.profile (worker action gateway-heal, 1.0.41).
func (w *OpsWorker) RunGatewayHeal(ctx context.Context, userID int64, username, baseURL string, probe bool) (json.RawMessage, error) {
	return w.run(ctx, opsWorkerRequest{Protocol: opsWorkerProtocol, Action: "gateway-heal", UserID: userID, Username: username, BaseURL: baseURL, Probe: probe})
}

// RunHygiene runs one shared-workspace hygiene action (ws-scan, ws-clean ...)
// with the user's choices (nil for none).
func (w *OpsWorker) RunHygiene(ctx context.Context, action string, userID int64, username string, args any) (json.RawMessage, error) {
	return w.run(ctx, opsWorkerRequest{Protocol: opsWorkerProtocol, Action: action, UserID: userID, Username: username, Hygiene: args})
}

func (w *OpsWorker) run(ctx context.Context, req opsWorkerRequest) (json.RawMessage, error) {
	if w == nil || w.Path == "" || w.SHA256 == "" || w.DataDir == "" {
		return nil, &OpsWorkerError{Code: "worker_not_configured"}
	}
	if err := w.verify(); err != nil {
		return nil, err
	}
	frame, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = 100 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	launcher := w.Launcher
	if launcher == nil {
		launcher = []string{"/usr/bin/sudo", "-n", "--"}
	}
	argv := append(append(append([]string(nil), launcher...), w.Path), "--openwises-data-dir", w.DataDir)
	cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.Stdin = bytes.NewReader(frame) // EOF after the one frame closes stdin
	var out bytes.Buffer
	cmd.Stdout = &opsLimitWriter{w: &out, n: opsWorkerMaxOutput}
	cmd.Stderr = io.Discard
	runErr := cmd.Run()
	if cctx.Err() != nil {
		return nil, &OpsWorkerError{Code: "worker_timeout", Unknown: true}
	}
	resp, perr := parseOpsWorkerResponse(out.Bytes())
	if perr != nil {
		// No valid answer: the worker may or may not have acted.
		code := "worker_response_invalid"
		if runErr != nil && out.Len() == 0 {
			code = "worker_not_started"
			// sudo refusing (no permission) prints nothing on stdout.
			return nil, &OpsWorkerError{Code: code}
		}
		return nil, &OpsWorkerError{Code: code, Unknown: true}
	}
	if !*resp.OK {
		return resp.Result, &OpsWorkerError{Code: resp.Error,
			Unknown: resp.Error == "operation_incomplete_inspect_before_retry"}
	}
	if runErr != nil {
		return resp.Result, &OpsWorkerError{Code: "worker_exit_status_inconsistent", Unknown: true}
	}
	return resp.Result, nil
}

// parseOpsWorkerResponse accepts exactly one object with known fields,
// the expected protocol and a boolean ok; an error code iff not ok.
func parseOpsWorkerResponse(raw []byte) (opsWorkerResponse, error) {
	var r opsWorkerResponse
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return r, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return r, errors.New("trailing data")
	}
	if r.Protocol != opsWorkerProtocol || r.OK == nil {
		return r, errors.New("bad protocol or ok")
	}
	if *r.OK == (r.Error != "") {
		return r, errors.New("ok/error inconsistent")
	}
	return r, nil
}

type opsLimitWriter struct {
	w io.Writer
	n int
}

func (l *opsLimitWriter) Write(p []byte) (int, error) {
	if len(p) > l.n {
		return 0, errors.New("worker output too large")
	}
	l.n -= len(p)
	return l.w.Write(p)
}

// ---------- seam backends ----------

func (a *App) opsUserID(ctx context.Context, username string) (int64, error) {
	row, err := a.Store.Row(ctx, "SELECT id FROM users WHERE username=?", username)
	if err != nil {
		return 0, err
	}
	if row == nil {
		return 0, &OpsWorkerError{Code: "user_not_found"}
	}
	id, _ := toInt64(row["id"])
	return id, nil
}

func opsProvisionErr(err error) error {
	if err == nil {
		return nil
	}
	return kindErr("ProvisionError", err.Error())
}

// wireWorkerAccounts is ops.Enforcer.Accounts over the worker.
type wireWorkerAccounts struct{ w *OpsWorker }

func (x wireWorkerAccounts) LockUser(ctx context.Context, id int64, name string) error {
	_, err := x.w.Run(ctx, "lock", id, name, "")
	return err
}

// wireWorkerUsrHost overrides the account operations of the usr host seam
// (provision.lock_user / unlock_user / provision_user's account+key part).
type wireWorkerUsrHost struct {
	usrHostOps
	a *App
	w *OpsWorker
}

func (h wireWorkerUsrHost) do(ctx context.Context, action, username, key string) error {
	id, err := h.a.opsUserID(ctx, username)
	if err != nil {
		return opsProvisionErr(err)
	}
	_, err = h.w.Run(ctx, action, id, username, key)
	return opsProvisionErr(err)
}

func (h wireWorkerUsrHost) LockUser(ctx context.Context, username string) error {
	return h.do(ctx, "lock", username, "")
}

// DeleteSystemUser is the worker's "delete" action: only an expired
// main-site seat user past its 30-day retention (the worker re-checks;
// anything else is refused and the account stays).
func (h wireWorkerUsrHost) DeleteSystemUser(ctx context.Context, username string) error {
	return h.do(ctx, "delete", username, "")
}

func (h wireWorkerUsrHost) UnlockUser(ctx context.Context, username, _ string) error {
	// the worker restores the key recorded for the account
	return h.do(ctx, "unlock", username, "")
}

func (h wireWorkerUsrHost) ProvisionUser(ctx context.Context, username, pubkey, secret string) error {
	if err := h.do(ctx, "create", username, ""); err != nil {
		return err
	}
	if strings.TrimSpace(pubkey) != "" {
		if err := h.do(ctx, "install-public-key", username, pubkey); err != nil {
			return err
		}
	}
	// the private gateway shell profile (Desktop native chat reads it)
	return h.WriteGatewayEnv(ctx, username, secret)
}

// WriteGatewayEnv: provision.write_gateway_env through the root worker
// (1.0.35; the web's own writer needs root and failed closed, so u_mk_*
// seats never had the block). Key refresh (usrRotate) reaches it too.
func (h wireWorkerUsrHost) WriteGatewayEnv(ctx context.Context, username, secret string) error {
	id, err := h.a.opsUserID(ctx, username)
	if err != nil {
		return opsProvisionErr(err)
	}
	_, err = h.w.RunGatewayEnv(ctx, id, username, h.a.seatGatewayBase(), secret)
	return opsProvisionErr(err)
}

// wireWorkerIdeHost overrides provision.install_pubkey (/portal/ssh-key).
type wireWorkerIdeHost struct {
	IdeHost
	a *App
	w *OpsWorker
}

func (h wireWorkerIdeHost) InstallPubkey(ctx context.Context, username, pubkey string) error {
	id, err := h.a.opsUserID(ctx, username)
	if err != nil {
		return opsProvisionErr(err)
	}
	_, err = h.w.Run(ctx, "install-public-key", id, username, pubkey)
	return opsProvisionErr(err)
}

// WireOpsWorker installs the worker as the backend of the account
// operations: Enforcer.Accounts (when e is non-nil), the usr host seam
// (lock/unlock/create+key) and the IDE seam's install_pubkey.
func WireOpsWorker(a *App, w *OpsWorker, e *ops.Enforcer) error {
	if w == nil {
		return nil
	}
	if err := w.verify(); err != nil {
		return fmt.Errorf("ops worker: %w", err)
	}
	sharedWSWorkers.Store(a, w)
	go a.gatewayHealLoop(w.RunGatewayHeal)
	UsrSetHostOps(a, wireWorkerUsrHost{usrHostOps: a.usrHost(), a: a, w: w})
	IdeSetHost(a, wireWorkerIdeHost{IdeHost: a.ideDeps().host, a: a, w: w})
	if e != nil {
		e.Accounts = wireWorkerAccounts{w}
	}
	setWireMarkThenLock(a, true)
	return nil
}

// StartupPin passes through the wrapped host (owner 2026-11-14): without it
// the IDE-start startup sync saw no pin behind this wrapper and silently
// never queued the extensions job.
func (h wireWorkerIdeHost) StartupPin() string {
	if p, ok := h.IdeHost.(startupPinner); ok {
		return p.StartupPin()
	}
	return ""
}
