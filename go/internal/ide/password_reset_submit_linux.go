//go:build linux

package ide

import (
	"bytes"
	"context"
	"crypto/subtle"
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

// SessionData is raw existing credential/CSRF DATA, never a permit. Only the
// genuine signed-session verifier inside the protected worker establishes auth.
// Default serialization/formatting cannot disclose it; only the internal pipe
// encoder below writes actual fields. No credentials appear in command argv.
type PasswordResetSessionData struct {
	AdminID, AdminRevision int64
	Cookie, CSRF           string
}

func (PasswordResetSessionData) String() string     { return "OpenWisesPasswordResetSessionData(redacted)" }
func (v PasswordResetSessionData) GoString() string { return v.String() }
func (PasswordResetSessionData) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesPasswordResetSessionData"}`), nil
}

// Authorize must revalidate the actual request's current admin session and
// explicit CSRF-checked reset intent, then return its existing cookie/CSRF.
// Existing Host(ctx,id,name,actor) has no such evidence; nil remains unavailable.
type PasswordResetRequestAuthorizer func(context.Context, int64, string, string) (PasswordResetSessionData, error)
type PasswordResetJobCallerOptions struct {
	Enabled                        bool
	JobPath, JobSHA256, ConfigPath string
	Authorize                      PasswordResetRequestAuthorizer
}
type PasswordResetJobCaller struct {
	service             *Service
	db                  *sql.DB
	enabled             bool
	job, digest, config string
	authorize           PasswordResetRequestAuthorizer
	uid                 func() int
	run                 func(context.Context, string, []string, []byte) ([]byte, int, bool, bool, bool)
}

func (PasswordResetJobCaller) String() string     { return "OpenWisesPasswordResetJobCaller(redacted)" }
func (v PasswordResetJobCaller) GoString() string { return v.String() }
func (PasswordResetJobCaller) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesPasswordResetJobCaller"}`), nil
}
func NewPasswordResetJobCaller(s *Service, db *sql.DB, o *PasswordResetJobCallerOptions) (*PasswordResetJobCaller, error) {
	p := &PasswordResetJobCaller{service: s, db: db, uid: os.Geteuid, run: runPasswordResetSubmit}
	if o == nil || !o.Enabled {
		return p, nil
	}
	if o.Authorize == nil {
		return nil, ErrAdminResetAuthorization
	}
	if s == nil || db == nil || !(&OwnPasswordSetter{Service: s, DB: db}).sameRepository() || !provisionJobPath(o.ConfigPath) {
		return nil, ErrConfiguration
	}
	f, e := protectedExtensionProgram(o.JobPath, o.JobSHA256, "openwises/platform/cmd/ide-password-reset-job")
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
func (p *PasswordResetJobCaller) binding(ctx context.Context, id int64) (adminResetBinding, error) {
	if p == nil || p.service == nil || !(&OwnPasswordSetter{Service: p.service, DB: p.db}).sameRepository() {
		return adminResetBinding{}, ErrConfiguration
	}
	return (&AdminPasswordResetter{Service: p.service, DB: p.db}).current(ctx, p.db, id)
}
func (p *PasswordResetJobCaller) storage(ctx context.Context, owner int) (PasswordResetJobConfiguration, os.FileInfo, error) {
	c, e := readPasswordResetJobConfiguration(p.config, owner)
	if e != nil {
		return c, nil, e
	}
	_, info, e := jobDataDirectory(filepath.Dir(p.config), owner)
	if e != nil {
		return c, nil, ErrConfiguration
	}
	if provisionJobPhysical(ctx, p.db, filepath.Dir(p.config), owner, info) != nil || passwordResetJobNoTemp(ctx, p.db) != nil {
		return c, nil, ErrConfiguration
	}
	return c, info, nil
}
func validResetSessionData(d PasswordResetSessionData) bool {
	return d.AdminID > 0 && d.AdminRevision >= 0 && d.Cookie != "" && d.CSRF != "" && len(d.Cookie) <= 12000 && len(d.CSRF) <= 1024 && utf8.ValidString(d.Cookie) && utf8.ValidString(d.CSRF) && strings.IndexFunc(d.Cookie+d.CSRF, func(r rune) bool { return r < 32 || r == 127 }) < 0
}

// Reset is exactly one synchronous, explicitly authorized attempt. Unknown
// outcomes are never replayed, retried or converted to a fresh reset.
func (p *PasswordResetJobCaller) Reset(ctx context.Context, id int64, name, actor string) (out PasswordResetJobResult, err error) {
	out.result.userID = id
	if p == nil || !p.enabled || p.service == nil || !p.service.Enabled {
		return out, ErrDisabled
	}
	if p.authorize == nil {
		return out, ErrAdminResetAuthorization
	}
	if ctx == nil || ctx.Err() != nil || p.uid == nil || p.uid() <= 0 || p.run == nil || id <= 0 || strings.TrimSpace(actor) == "" || len(actor) > 180 || !utf8.ValidString(actor) || strings.IndexFunc(actor, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return out, ErrConfiguration
	}
	// This is actual request-owned authorization, not actor lookup or approval.
	session, e := p.authorize(ctx, id, name, actor)
	if e != nil || !validResetSessionData(session) {
		return out, ErrAdminResetAuthorization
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
	f, e := protectedExtensionProgram(p.job, p.digest, "openwises/platform/cmd/ide-password-reset-job")
	if e != nil {
		return out, ErrConfiguration
	}
	if f.Close() != nil {
		return out, ErrConfiguration
	}
	// Intent/expiry may change during descriptor/storage checks.
	current, e := p.authorize(ctx, id, name, actor)
	if e != nil || current != session {
		return out, ErrAdminResetAuthorization
	}
	type packet struct {
		Cookie        string `json:"session_cookie"`
		CSRF          string `json:"csrf"`
		AdminID       int64  `json:"admin_id"`
		AdminRevision int64  `json:"admin_rev"`
	}
	auth, e := json.Marshal(packet{session.Cookie, session.CSRF, session.AdminID, session.AdminRevision})
	if e != nil || len(auth) > 16384 {
		return out, ErrAdminResetAuthorization
	}
	defer clear(auth)
	runCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	raw, code, started, unknown, cleanup := p.run(runCtx, p.job, []string{"--server-config", p.config, "--user-id", strconv.FormatInt(id, 10), "--username", name, "--actor", actor}, auth)
	defer clear(raw)
	out.result.attempted = started
	out.result.unknown = unknown
	out.cleanup = cleanup
	if !started {
		return out, ErrConfiguration
	}
	if unknown || cleanup {
		return out, ErrAdminResetUnknown
	}
	decoded, e := decodePasswordResetReply(raw, code, id)
	if e != nil {
		out.result.unknown = true
		return out, ErrAdminResetUnknown
	}
	out = decoded
	defer func() {
		if err != nil {
			out.result.password = ""
		}
	}()
	fresh, e := p.binding(runCtx, id)
	after, now, se := p.storage(runCtx, owner)
	// Password fields may legitimately change; the target/account/port/key/plan
	// must remain identical, independent of the command's claimed result flags.
	if e != nil || se != nil || fresh.user != before.user || fresh.key != before.key || fresh.plan != before.plan || fresh.port != before.port || after != cfg || !os.SameFile(info, now) {
		out.result.unknown = true
		return out, ErrAdminResetUnknown
	}
	current, e = p.authorize(runCtx, id, name, actor)
	if e != nil || current != session || !p.service.Enabled {
		out.result.unknown = true
		return out, ErrAdminResetUnknown
	}
	if code != 0 {
		if out.result.unknown || out.cleanup {
			return out, ErrAdminResetUnknown
		}
		if out.result.stored {
			if fresh.temporary != 1 || fresh.hash == before.hash || len(fresh.ciphertext) == 0 {
				out.result.unknown = true
				return out, ErrAdminResetUnknown
			}
			return out, ErrAdminResetStartPending
		}
		if out.result.changed {
			return out, ErrAdminResetPartial
		}
		return out, ErrConfiguration
	}
	if fresh.temporary != 1 || fresh.hash == before.hash || bytes.Equal(fresh.ciphertext, before.ciphertext) || len(fresh.ciphertext) == 0 || bcrypt.CompareHashAndPassword([]byte(fresh.hash), []byte(out.result.password)) != nil {
		out.result.unknown = true
		return out, ErrAdminResetUnknown
	}
	key, e := readProvisionJobCrypto(cfg.ConfigDirectory, owner)
	if e != nil {
		out.result.unknown = true
		return out, ErrAdminResetUnknown
	}
	plain, e := key.decrypt(string(fresh.ciphertext))
	if e != nil || subtle.ConstantTimeCompare([]byte(plain), []byte(out.result.password)) != 1 {
		out.result.unknown = true
		return out, ErrAdminResetUnknown
	}
	return out, nil
}

type passwordResetReply struct {
	Protocol  string `json:"protocol"`
	UserID    int64  `json:"user_id"`
	Port      int    `json:"port"`
	Attempted bool   `json:"attempted"`
	Changed   bool   `json:"config_changed"`
	Stored    bool   `json:"stored"`
	Restarted bool   `json:"restarted"`
	Unknown   bool   `json:"outcome_unknown"`
	Cleanup   bool   `json:"cleanup_pending"`
	Error     string `json:"error,omitempty"`
	Password  string `json:"password,omitempty"`
}

func (passwordResetReply) String() string     { return "OpenWisesPasswordResetReply(redacted)" }
func (v passwordResetReply) GoString() string { return v.String() }
func decodePasswordResetReply(raw []byte, code int, id int64) (out PasswordResetJobResult, err error) {
	if len(raw) == 0 || len(raw) > 8192 || (code != 0 && code != 1) {
		return out, ErrConfiguration
	}
	v, e := identity.ParseStrictJSON(raw)
	m, ok := v.(map[string]any)
	if e != nil || !ok || len(m) < 9 || len(m) > 11 {
		return out, ErrConfiguration
	}
	for _, k := range []string{"protocol", "user_id", "port", "attempted", "config_changed", "stored", "restarted", "outcome_unknown", "cleanup_pending"} {
		if m[k] == nil {
			return out, ErrConfiguration
		}
	}
	for _, v := range m {
		if v == nil {
			return out, ErrConfiguration
		}
	}
	var r passwordResetReply
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || r.Protocol != PasswordResetJobProtocol || r.UserID != id || r.Port < 0 || r.Port > 65535 || (r.Stored || r.Changed) && !r.Attempted || r.Restarted && !r.Stored {
		return out, ErrConfiguration
	}
	if code == 0 {
		if r.Error != "" || r.Unknown || r.Cleanup || !r.Attempted || !r.Stored || !r.Restarted || r.Port == 0 || validateOwnPassword(r.Password) != nil {
			return out, ErrConfiguration
		}
	} else if r.Error != "reset_job_incomplete" || r.Password != "" {
		return out, ErrConfiguration
	}
	out.result = AdminPasswordResetResult{userID: id, port: r.Port, attempted: r.Attempted, changed: r.Changed, stored: r.Stored, restarted: r.Restarted, unknown: r.Unknown, password: r.Password}
	out.cleanup = r.Cleanup
	return out, nil
}

// Fixed sudo/private pipe lifecycle is reused from the accepted provision
// transport; only the existing-session JSON stdin is added, never secret argv.
func runPasswordResetSubmit(ctx context.Context, job string, args []string, auth []byte) ([]byte, int, bool, bool, bool) {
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
