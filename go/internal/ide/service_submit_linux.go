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

	"openwises/platform/internal/nodeidentity"
)

// RequestData is actual request-owned existing session+CSRF+action DATA, not
// a permit. The protected command repeats cryptographic/current-admin checks.
type ServiceJobRequestData struct {
	AdminID, AdminRevision int64
	Cookie, CSRF, Action   string
}

func (ServiceJobRequestData) String() string     { return "OpenWisesServiceJobRequestData(redacted)" }
func (v ServiceJobRequestData) GoString() string { return v.String() }
func (ServiceJobRequestData) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesServiceJobRequestData"}`), nil
}

type ServiceJobRequestAuthorizer func(context.Context, int64, string, string, string) (ServiceJobRequestData, error)
type ServiceJobCallerOptions struct {
	Enabled                        bool
	JobPath, JobSHA256, ConfigPath string
	Authorize                      ServiceJobRequestAuthorizer
}
type ServiceJobCaller struct {
	service             *Service
	db                  *sql.DB
	enabled             bool
	job, digest, config string
	authorize           ServiceJobRequestAuthorizer
	uid                 func() int
	observer            *Systemd
	run                 func(context.Context, string, []string, []byte) ([]byte, int, bool, bool, bool)
}

func (ServiceJobCaller) String() string     { return "OpenWisesIDEServiceJobCaller(redacted)" }
func (v ServiceJobCaller) GoString() string { return v.String() }
func (ServiceJobCaller) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesIDEServiceJobCaller"}`), nil
}
func NewServiceJobCaller(s *Service, db *sql.DB, o *ServiceJobCallerOptions) (*ServiceJobCaller, error) {
	p := &ServiceJobCaller{service: s, db: db, uid: os.Geteuid, observer: NewSystemd(ExecRunner{}), run: runServiceSubmit}
	if o == nil || !o.Enabled {
		return p, nil
	}
	if o.Authorize == nil {
		return nil, ErrAdminResetAuthorization
	}
	if s == nil || db == nil || !(&OwnPasswordSetter{Service: s, DB: db}).sameRepository() || !provisionJobPath(o.ConfigPath) {
		return nil, ErrConfiguration
	}
	f, e := protectedExtensionProgram(o.JobPath, o.JobSHA256, "openwises/platform/cmd/ide-service-job")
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
func (p *ServiceJobCaller) storage(ctx context.Context, owner int) (ServiceJobConfiguration, os.FileInfo, error) {
	c, e := readServiceJobConfiguration(p.config, owner)
	if e != nil {
		return c, nil, e
	}
	_, info, e := jobDataDirectory(filepath.Dir(p.config), owner)
	if e != nil || provisionJobPhysical(ctx, p.db, filepath.Dir(p.config), owner, info) != nil || passwordResetJobNoTemp(ctx, p.db) != nil {
		return c, nil, ErrConfiguration
	}
	return c, info, nil
}
func validServiceJobRequest(d ServiceJobRequestData) bool {
	return d.AdminID > 0 && d.AdminRevision >= 0 && d.Cookie != "" && d.CSRF != "" && len(d.Cookie) <= 12000 && len(d.CSRF) <= 1024 && utf8.ValidString(d.Cookie) && utf8.ValidString(d.CSRF) && strings.IndexFunc(d.Cookie+d.CSRF, func(r rune) bool { return r < 32 || r == 127 }) < 0 && serviceJobAction(d.Action)
}

// Control performs one explicit start/stop. Receipt flags do not establish
// state: an independent fixed local systemd query must agree after an attempt.
// Stop ignores the underlying IDE Enabled/eligibility flag, but this dedicated
// job activation still defaults OFF. No auto compensation/retry is performed.
func (p *ServiceJobCaller) Control(ctx context.Context, id int64, name, actor, action string) (out ServiceJobResult, err error) {
	out.userID = id
	out.action = action
	out.state = "unknown"
	defer func() {
		err = serviceJobStaticError(err)
		out.failure = serviceJobErrorCode(err)
		if err == ErrServiceJobUnknown {
			out.unknown = true
		}
	}()
	if p == nil || !p.enabled {
		return out, ErrDisabled
	}
	if p.authorize == nil {
		return out, ErrAdminResetAuthorization
	}
	if ctx == nil || ctx.Err() != nil || p.service == nil || p.db == nil || !(&OwnPasswordSetter{Service: p.service, DB: p.db}).sameRepository() || id <= 0 || !serviceJobAction(action) || p.uid == nil || p.uid() <= 0 || p.run == nil || p.observer == nil || actor == "" || len(actor) > 180 || !utf8.ValidString(actor) || strings.IndexFunc(actor, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return out, ErrConfiguration
	}
	data, e := p.authorize(ctx, id, name, actor, action)
	if e != nil || !validServiceJobRequest(data) || data.Action != action {
		return out, ErrAdminResetAuthorization
	}
	before, e := serviceJobCurrent(ctx, p.db, id)
	if e != nil || before.user.Username != name {
		return out, ErrIdentity
	}
	if action == "start" {
		if e = p.service.eligible(before.user); e != nil {
			return out, e
		}
	}
	owner := p.uid()
	cfg, info, e := p.storage(ctx, owner)
	if e != nil {
		return out, e
	}
	if !cfg.Enabled {
		return out, ErrDisabled
	}
	if action == "start" && !cfg.IDEEnabled {
		return out, ErrDisabled
	}
	f, e := protectedExtensionProgram(p.job, p.digest, "openwises/platform/cmd/ide-service-job")
	if e != nil {
		return out, ErrConfiguration
	}
	if f.Close() != nil {
		return out, ErrConfiguration
	}
	freshData, e := p.authorize(ctx, id, name, actor, action)
	if e != nil || freshData != data {
		return out, ErrAdminResetAuthorization
	}
	type packet struct {
		Cookie   string `json:"session_cookie"`
		CSRF     string `json:"csrf"`
		AdminID  int64  `json:"admin_id"`
		Revision int64  `json:"admin_rev"`
		Action   string `json:"action"`
	}
	auth, e := json.Marshal(packet{data.Cookie, data.CSRF, data.AdminID, data.AdminRevision, data.Action})
	if e != nil || len(auth) > 16384 {
		return out, ErrConfiguration
	}
	defer clear(auth)
	runCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	raw, code, started, unknown, cleanup := p.run(runCtx, p.job, []string{"--server-config", p.config, "--user-id", strconv.FormatInt(id, 10), "--username", name, "--actor", actor, "--action", action}, auth)
	defer clear(raw)
	out.attempted = started
	out.unknown = unknown
	out.cleanup = cleanup
	if !started {
		return out, ErrConfiguration
	}
	if unknown || cleanup {
		return out, ErrServiceJobUnknown
	}
	decoded, e := decodeServiceJobReply(raw, code, id, action)
	if e != nil {
		return out, ErrServiceJobUnknown
	}
	out = decoded
	after, e := serviceJobCurrent(runCtx, p.db, id)
	afterCfg, afterInfo, se := p.storage(runCtx, owner)
	if e != nil || se != nil || after != before || afterCfg != cfg || !os.SameFile(info, afterInfo) {
		return out, ErrServiceJobUnknown
	}
	freshData, e = p.authorize(runCtx, id, name, actor, action)
	if e != nil || freshData != data {
		return out, ErrServiceJobUnknown
	}
	if action == "start" && !p.service.Enabled {
		return out, ErrServiceJobUnknown
	}
	if out.attempted {
		sys, _ := SystemUsername(name)
		reported := out.state
		state, e := p.observer.Service(runCtx, "is-active", sys)
		if e == nil && serviceJobState(state) {
			out.state = state
		} else {
			out.state = "unknown"
		}
		if e != nil || out.state != reported || out.state != serviceJobDesired(action) {
			return out, ErrServiceJobUnknown
		}
	}
	if code != 0 {
		return out, serviceJobErrorForCode(out.failure)
	}
	return out, nil
}
func serviceJobErrorForCode(code string) error {
	switch code {
	case "authorization":
		return ErrAdminResetAuthorization
	case "disabled":
		return ErrDisabled
	case "dependency":
		return ErrServiceJobDependency
	case "unknown":
		return ErrServiceJobUnknown
	default:
		return ErrConfiguration
	}
}

type serviceJobReply struct {
	Protocol  string `json:"protocol"`
	UserID    int64  `json:"user_id"`
	Action    string `json:"action"`
	Attempted bool   `json:"attempted"`
	State     string `json:"observed_state"`
	Unknown   bool   `json:"outcome_unknown"`
	Cleanup   bool   `json:"cleanup_pending"`
	Failure   string `json:"failure"`
	Error     string `json:"error,omitempty"`
}

func (serviceJobReply) String() string     { return "OpenWisesServiceJobReply(redacted)" }
func (v serviceJobReply) GoString() string { return v.String() }
func decodeServiceJobReply(raw []byte, code int, id int64, action string) (out ServiceJobResult, err error) {
	if len(raw) == 0 || len(raw) > 8192 || (code != 0 && code != 1) {
		return out, ErrConfiguration
	}
	v, e := identity.ParseStrictJSON(raw)
	m, ok := v.(map[string]any)
	if e != nil || !ok || len(m) < 8 || len(m) > 9 {
		return out, ErrConfiguration
	}
	for _, k := range []string{"protocol", "user_id", "action", "attempted", "observed_state", "outcome_unknown", "cleanup_pending", "failure"} {
		if m[k] == nil {
			return out, ErrConfiguration
		}
	}
	for _, v := range m {
		if v == nil {
			return out, ErrConfiguration
		}
	}
	var r serviceJobReply
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || r.Protocol != ServiceJobProtocol || r.UserID != id || r.Action != action || !serviceJobAction(action) || !serviceJobState(r.State) {
		return out, ErrConfiguration
	}
	if code == 0 {
		if r.Error != "" || r.Failure != "" || r.Unknown || r.Cleanup || !r.Attempted || r.State != serviceJobDesired(action) {
			return out, ErrConfiguration
		}
	} else {
		if r.Error != "service_job_incomplete" || r.Failure == "" {
			return out, ErrConfiguration
		}
		switch r.Failure {
		case "authorization", "disabled", "dependency", "unknown", "unavailable":
		default:
			return out, ErrConfiguration
		}
		if r.Unknown && r.Failure != "unknown" || r.Failure == "unknown" && !r.Unknown || r.Cleanup && !r.Unknown {
			return out, ErrConfiguration
		}
	}
	return ServiceJobResult{userID: id, action: action, state: r.State, failure: r.Failure, attempted: r.Attempted, unknown: r.Unknown, cleanup: r.Cleanup}, nil
}

// Uses the accepted owned private stdin/stdout/cancellation transport.
func runServiceSubmit(ctx context.Context, job string, args []string, auth []byte) ([]byte, int, bool, bool, bool) {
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
