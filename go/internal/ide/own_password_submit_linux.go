//go:build linux

package ide

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"openwises/platform/internal/nodeidentity"
)

// RequestData contains genuine request-owned existing credentials and intent,
// never a permit. The protected worker independently verifies every binding.
// PasswordRevision is the canonical portal session's hash suffix, not admin_rev.
type OwnPasswordRequestData struct {
	UserID                                                                   int64
	Cookie, CSRF, PasswordRevision, AccountPassword, NewPassword, NewConfirm string
}

func (OwnPasswordRequestData) String() string     { return "OpenWisesOwnPasswordRequestData(redacted)" }
func (v OwnPasswordRequestData) GoString() string { return v.String() }
func (OwnPasswordRequestData) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesOwnPasswordRequestData"}`), nil
}

type OwnPasswordRequestAuthorizer func(context.Context, int64, string) (OwnPasswordRequestData, error)
type OwnPasswordJobCallerOptions struct {
	Enabled                        bool
	JobPath, JobSHA256, ConfigPath string
	Authorize                      OwnPasswordRequestAuthorizer
}
type OwnPasswordJobCaller struct {
	service             *Service
	db                  *sql.DB
	enabled             bool
	job, digest, config string
	authorize           OwnPasswordRequestAuthorizer
	uid                 func() int
	run                 func(context.Context, string, []string, []byte) ([]byte, int, bool, bool, bool)
}

func (OwnPasswordJobCaller) String() string     { return "OpenWisesOwnPasswordJobCaller(redacted)" }
func (v OwnPasswordJobCaller) GoString() string { return v.String() }
func (OwnPasswordJobCaller) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesOwnPasswordJobCaller"}`), nil
}
func NewOwnPasswordJobCaller(s *Service, db *sql.DB, o *OwnPasswordJobCallerOptions) (*OwnPasswordJobCaller, error) {
	p := &OwnPasswordJobCaller{service: s, db: db, uid: os.Geteuid, run: runOwnPasswordSubmit}
	if o == nil || !o.Enabled {
		return p, nil
	}
	if o.Authorize == nil {
		return nil, ErrPasswordReauthentication
	}
	if s == nil || db == nil || !(&OwnPasswordSetter{Service: s, DB: db}).sameRepository() || !provisionJobPath(o.ConfigPath) {
		return nil, ErrConfiguration
	}
	f, e := protectedExtensionProgram(o.JobPath, o.JobSHA256, "openwises/platform/cmd/ide-own-password-job")
	if e != nil {
		return nil, ErrConfiguration
	}
	if f.Close() != nil {
		return nil, ErrConfiguration
	}
	p.enabled = true
	p.job = o.JobPath
	p.digest = o.JobSHA256
	p.config = o.ConfigPath
	p.authorize = o.Authorize
	return p, nil
}
func (p *OwnPasswordJobCaller) binding(ctx context.Context, id int64) (adminResetBinding, error) {
	if p == nil || p.service == nil || !(&OwnPasswordSetter{Service: p.service, DB: p.db}).sameRepository() {
		return adminResetBinding{}, ErrConfiguration
	}
	return (&AdminPasswordResetter{Service: p.service, DB: p.db}).current(ctx, p.db, id)
}
func (p *OwnPasswordJobCaller) storage(ctx context.Context, owner int) (OwnPasswordJobConfiguration, os.FileInfo, error) {
	c, e := readOwnPasswordJobConfiguration(p.config, owner)
	if e != nil {
		return c, nil, e
	}
	_, info, e := jobDataDirectory(filepath.Dir(p.config), owner)
	if e != nil || provisionJobPhysical(ctx, p.db, filepath.Dir(p.config), owner, info) != nil || codexJobNoTemp(ctx, p.db) != nil {
		return c, nil, ErrConfiguration
	}
	return c, info, nil
}
func validOwnPasswordRequest(d OwnPasswordRequestData) bool {
	if d.UserID <= 0 || d.Cookie == "" || d.CSRF == "" || len(d.Cookie) > 12000 || len(d.CSRF) > 1024 || len(d.PasswordRevision) > 128 || len(d.AccountPassword) > 4096 {
		return false
	}
	for _, s := range []string{d.Cookie, d.CSRF, d.PasswordRevision, d.AccountPassword, d.NewPassword, d.NewConfirm} {
		if !utf8.ValidString(s) {
			return false
		}
	}
	return strings.IndexFunc(d.Cookie+d.CSRF+d.PasswordRevision, func(r rune) bool { return r < 32 || r == 127 }) < 0
}
func (p *OwnPasswordJobCaller) SetOwnPassword(ctx context.Context, id int64, name, password string) (out OwnPasswordJobResult, err error) {
	out.userID = id
	defer func() {
		err = ownPasswordJobStaticError(err)
		out.failure = ownPasswordJobFailure(err)
		if err == ErrPasswordOutcomeUnknown {
			out.unknown = true
		}
	}()
	if p == nil || !p.enabled || p.service == nil || !p.service.Enabled {
		return out, ErrDisabled
	}
	if p.authorize == nil {
		return out, ErrPasswordReauthentication
	}
	if ctx == nil || ctx.Err() != nil || id <= 0 || p.uid == nil || p.uid() <= 0 || p.run == nil {
		return out, ErrConfiguration
	}
	data, e := p.authorize(ctx, id, name)
	if e != nil || !validOwnPasswordRequest(data) || data.UserID != id || data.NewPassword != password {
		return out, ErrPasswordReauthentication
	}
	if data.NewConfirm != password {
		return out, ErrOwnPasswordConfirmation
	}
	if e = validateOwnPassword(password); e != nil {
		return out, e
	}
	before, e := p.binding(ctx, id)
	if e != nil || before.user.Username != name {
		return out, ErrIdentity
	}
	owner := p.uid()
	cfg, info, e := p.storage(ctx, owner)
	if e != nil {
		return out, e
	}
	if !cfg.Enabled {
		return out, ErrDisabled
	}
	f, e := protectedExtensionProgram(p.job, p.digest, "openwises/platform/cmd/ide-own-password-job")
	if e != nil {
		return out, ErrConfiguration
	}
	if f.Close() != nil {
		return out, ErrConfiguration
	}
	freshData, e := p.authorize(ctx, id, name)
	if e != nil || freshData != data {
		return out, ErrPasswordReauthentication
	}
	type packet struct {
		Cookie   string `json:"session_cookie"`
		CSRF     string `json:"csrf"`
		UserID   int64  `json:"user_id"`
		Revision string `json:"password_revision"`
		Account  string `json:"account_password"`
		Password string `json:"new_password"`
		Confirm  string `json:"new_confirm"`
	}
	auth, e := json.Marshal(packet{data.Cookie, data.CSRF, data.UserID, data.PasswordRevision, data.AccountPassword, data.NewPassword, data.NewConfirm})
	if e != nil || len(auth) > 16384 {
		return out, ErrConfiguration
	}
	defer clear(auth)
	runCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	raw, code, started, unknown, cleanup := p.run(runCtx, p.job, []string{"--server-config", p.config, "--user-id", strconv.FormatInt(id, 10), "--username", name}, auth)
	defer clear(raw)
	out.attempted = started
	out.unknown = unknown
	out.cleanup = cleanup
	if !started {
		return out, ErrConfiguration
	}
	if unknown || cleanup {
		return out, ErrPasswordOutcomeUnknown
	}
	decoded, e := decodeOwnPasswordReply(raw, code, id)
	if e != nil {
		return out, ErrPasswordOutcomeUnknown
	}
	out = decoded
	after, e := p.binding(runCtx, id)
	afterCfg, afterInfo, se := p.storage(runCtx, owner)
	if e != nil || se != nil || before.user != after.user || before.key != after.key || before.plan != after.plan || before.port != after.port || cfg != afterCfg || !os.SameFile(info, afterInfo) {
		return out, ErrPasswordOutcomeUnknown
	}
	freshData, e = p.authorize(runCtx, id, name)
	if e != nil || freshData != data || !p.service.Enabled {
		return out, ErrPasswordOutcomeUnknown
	}
	durable := func() bool {
		var cipherKind string
		return after.hash != before.hash && after.temporary == 0 && len(after.ciphertext) == 0 && bcrypt.CompareHashAndPassword([]byte(after.hash), []byte(password)) == nil && p.db.QueryRowContext(runCtx, `SELECT typeof(secret_enc) FROM main.ide_access WHERE user_id=?`, id).Scan(&cipherKind) == nil && cipherKind == "null"
	}
	if code != 0 {
		if out.stored && !durable() {
			return out, ErrPasswordOutcomeUnknown
		}
		return out, ownPasswordJobErrorCode(out.failure)
	}
	if !durable() {
		return out, ErrPasswordOutcomeUnknown
	}
	return out, nil
}
func ownPasswordJobErrorCode(code string) error {
	switch code {
	case "reauthentication":
		return ErrPasswordReauthentication
	case "confirmation":
		return ErrOwnPasswordConfirmation
	case "length":
		return ErrPasswordLength
	case "composition":
		return ErrPasswordComposition
	case "input":
		return ErrPasswordInput
	case "partial":
		return ErrPasswordPersistence
	case "restart_pending":
		return ErrPasswordRestartPending
	case "unknown":
		return ErrPasswordOutcomeUnknown
	default:
		return ErrConfiguration
	}
}

type ownPasswordReply struct {
	Protocol  string `json:"protocol"`
	UserID    int64  `json:"user_id"`
	Port      int    `json:"port"`
	Attempted bool   `json:"attempted"`
	Stored    bool   `json:"stored"`
	Restarted bool   `json:"restarted"`
	Unknown   bool   `json:"outcome_unknown"`
	Cleanup   bool   `json:"cleanup_pending"`
	Failure   string `json:"failure"`
	Error     string `json:"error,omitempty"`
}

func (ownPasswordReply) String() string     { return "OpenWisesOwnPasswordReply(redacted)" }
func (v ownPasswordReply) GoString() string { return v.String() }
func decodeOwnPasswordReply(raw []byte, code int, id int64) (out OwnPasswordJobResult, err error) {
	if len(raw) == 0 || len(raw) > 8192 || (code != 0 && code != 1) {
		return out, ErrConfiguration
	}
	v, e := identity.ParseStrictJSON(raw)
	m, ok := v.(map[string]any)
	if e != nil || !ok || len(m) < 9 || len(m) > 10 {
		return out, ErrConfiguration
	}
	for _, k := range []string{"protocol", "user_id", "port", "attempted", "stored", "restarted", "outcome_unknown", "cleanup_pending", "failure"} {
		if m[k] == nil {
			return out, ErrConfiguration
		}
	}
	for _, v := range m {
		if v == nil {
			return out, ErrConfiguration
		}
	}
	var r ownPasswordReply
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || r.Protocol != OwnPasswordJobProtocol || r.UserID != id || r.Port < 0 || r.Port > 65535 || r.Stored && !r.Attempted || r.Restarted && !r.Stored {
		return out, ErrConfiguration
	}
	if code == 0 {
		if r.Error != "" || r.Failure != "" || r.Unknown || r.Cleanup || !r.Attempted || !r.Stored || !r.Restarted || r.Port == 0 {
			return out, ErrConfiguration
		}
	} else {
		if r.Error != "own_password_job_incomplete" || r.Failure == "" {
			return out, ErrConfiguration
		}
		switch r.Failure {
		case "reauthentication", "confirmation", "length", "composition", "input", "partial", "restart_pending", "unknown", "unavailable":
		default:
			return out, ErrConfiguration
		}
		if r.Unknown && r.Failure != "unknown" || r.Failure == "unknown" && !r.Unknown || r.Cleanup && !r.Unknown || r.Failure == "restart_pending" && (!r.Stored || r.Restarted) {
			return out, ErrConfiguration
		}
	}
	return OwnPasswordJobResult{userID: id, port: r.Port, attempted: r.Attempted, stored: r.Stored, restarted: r.Restarted, unknown: r.Unknown, cleanup: r.Cleanup, failure: r.Failure}, nil
}

// Same accepted bounded private transport; only the fixed command and packet differ.
func runOwnPasswordSubmit(ctx context.Context, job string, args []string, auth []byte) ([]byte, int, bool, bool, bool) {
	r, w, e := os.Pipe()
	if e != nil {
		return nil, -1, false, false, false
	}
	defer r.Close()
	cmd := exec.Command("/usr/bin/sudo", append([]string{"-n", job}, args...)...)
	// Cmd may outlive an unknown/cancelled caller. Its input owns a copy;
	// clearing caller buffers must not race a still-pending stdin writer.
	ownedAuth := bytes.Clone(auth)
	cmd.Stdin = bytes.NewReader(ownedAuth)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	cmd.Stdout = w
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	if e = cmd.Start(); e != nil {
		clear(ownedAuth)
		w.Close()
		return nil, -1, false, false, false
	}
	w.Close()
	type readResult struct {
		b []byte
		e error
	}
	reads := make(chan readResult, 1)
	waits := make(chan error, 1)
	go func() { b, e := io.ReadAll(io.LimitReader(r, 8193)); reads <- readResult{b, e} }()
	go func() { e := cmd.Wait(); clear(ownedAuth); waits <- e }()
	var raw []byte
	readDone, waitDone := false, false
	code := -1
	stop := func() ([]byte, int, bool, bool, bool) {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		cmd.Process.Kill()
		r.Close()
		if !waitDone {
			select {
			case <-waits:
				waitDone = true
			case <-time.After(2 * time.Second):
			}
		}
		clear(raw)
		return nil, -1, true, true, true
	}
	for !readDone || !waitDone {
		select {
		case <-ctx.Done():
			return stop()
		case v := <-reads:
			readDone = true
			raw = v.b
			if v.e != nil || len(raw) > 8192 {
				return stop()
			}
		case e := <-waits:
			waitDone = true
			if e == nil {
				code = 0
			} else if exit, ok := e.(*exec.ExitError); ok {
				code = exit.ExitCode()
			} else {
				return stop()
			}
			if !readDone {
				r.SetReadDeadline(time.Now().Add(2 * time.Second))
			}
		}
	}
	return raw, code, true, false, false
}
