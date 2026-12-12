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

// ProvisionJobCaller invokes only the protected project job. HTTP ownership,
// authentication and explicit user intent remain the service entry's job.
// Construction grants nothing, creates no configuration and starts no process.
type ProvisionJobCallerOptions struct {
	Enabled                        bool
	JobPath, JobSHA256, ConfigPath string
}
type ProvisionJobCaller struct {
	service             *Service
	db                  *sql.DB
	enabled             bool
	job, digest, config string
	uid                 func() int
	run                 func(context.Context, string, []string) ([]byte, int, bool, bool, bool)
}

func (*ProvisionJobCaller) String() string     { return "OpenWisesProvisionJobCaller(redacted)" }
func (p *ProvisionJobCaller) GoString() string { return p.String() }
func (*ProvisionJobCaller) MarshalJSON() ([]byte, error) {
	return []byte(`{"type":"OpenWisesProvisionJobCaller"}`), nil
}
func NewProvisionJobCaller(s *Service, db *sql.DB, o *ProvisionJobCallerOptions) (*ProvisionJobCaller, error) {
	p := &ProvisionJobCaller{service: s, db: db, uid: os.Geteuid, run: runProvisionSubmit}
	if o == nil || !o.Enabled {
		return p, nil
	}
	if s == nil || db == nil || !(&OwnPasswordSetter{Service: s, DB: db}).sameRepository() || !provisionJobPath(o.ConfigPath) {
		return nil, ErrProvisionJob
	}
	f, e := protectedExtensionProgram(o.JobPath, o.JobSHA256, "openwises/platform/cmd/ide-provision-job")
	if e != nil {
		return nil, ErrProvisionJob
	}
	if f.Close() != nil {
		return nil, ErrProvisionJob
	}
	p.enabled = true
	p.job = o.JobPath
	p.digest = o.JobSHA256
	p.config = o.ConfigPath
	return p, nil
}

type provisionSubmitBinding struct {
	user       User
	key, group string
	plan       sql.NullInt64
}

func (p *ProvisionJobCaller) binding(ctx context.Context, id int64) (provisionSubmitBinding, error) {
	var b provisionSubmitBinding
	if p == nil || p.service == nil || p.db == nil || !(&OwnPasswordSetter{Service: p.service, DB: p.db}).sameRepository() {
		return b, ErrProvisionJob
	}
	var expiry sql.NullInt64
	e := p.db.QueryRowContext(ctx, `SELECT u.id,u.username,u.status,u.expires_at,COALESCE(u.ssh_access,0)!=0,COALESCE(p.ssh_access,0)!=0,k.key_id,u.ugroup,u.plan_id FROM main.users u LEFT JOIN main.plans p ON p.id=u.plan_id JOIN main.gateway_keys k ON k.user_id=u.id WHERE u.id=?`, id).Scan(&b.user.ID, &b.user.Username, &b.user.Status, &expiry, &b.user.UserSSH, &b.user.PlanSSH, &b.key, &b.group, &b.plan)
	if e != nil || b.user.ID != id || strings.TrimSpace(b.key) == "" {
		return provisionSubmitBinding{}, ErrProvisionJob
	}
	if _, e = SystemUsername(b.user.Username); e != nil {
		return provisionSubmitBinding{}, ErrProvisionJob
	}
	b.user.ExpiresAt = expiry.Int64
	b.user.GatewayKey = true
	if e = p.service.eligible(b.user); e != nil {
		return provisionSubmitBinding{}, e
	}
	return b, nil
}
func (p *ProvisionJobCaller) storage(ctx context.Context, owner int) (ProvisionJobConfiguration, os.FileInfo, error) {
	cfg, e := readProvisionJobConfiguration(p.config, owner)
	if e != nil {
		return cfg, nil, ErrProvisionJob
	}
	path, info, e := jobDataDirectory(filepath.Dir(p.config), owner)
	if e != nil {
		return cfg, nil, ErrProvisionJob
	}
	rows, e := p.db.QueryContext(ctx, "PRAGMA database_list")
	if e != nil {
		return cfg, nil, ErrProvisionJob
	}
	found, valid := false, true
	for rows.Next() {
		var seq int
		var name, file string
		if rows.Scan(&seq, &name, &file) != nil {
			valid = false
			break
		}
		if name == "main" {
			found = file == path
		} else if name != "temp" {
			valid = false
		}
	}
	re, ce := rows.Err(), rows.Close()
	if !found || !valid || re != nil || ce != nil {
		return cfg, nil, ErrProvisionJob
	}
	return cfg, info, nil
}

// Provision is one synchronous attempt. Every incomplete/unknown result is
// returned to the authorized caller; this API never retries, rotates or queues.
func (p *ProvisionJobCaller) Provision(ctx context.Context, id int64, actor string) (out ProvisionJobResult, err error) {
	out.userID = id
	if p == nil || !p.enabled {
		return out, ErrDisabled
	}
	if id <= 0 || p.uid == nil || p.uid() <= 0 || p.run == nil || actor == "" || strings.TrimSpace(actor) == "" || len(actor) > 180 || !utf8.ValidString(actor) || strings.IndexFunc(actor, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return out, ErrProvisionJob
	}
	owner := p.uid()
	before, e := p.binding(ctx, id)
	if e != nil {
		return out, e
	}
	cfg, info, e := p.storage(ctx, owner)
	if e != nil {
		return out, e
	}
	if !cfg.Enabled {
		return out, ErrDisabled
	}
	f, e := protectedExtensionProgram(p.job, p.digest, "openwises/platform/cmd/ide-provision-job")
	if e != nil {
		return out, ErrProvisionJob
	}
	if f.Close() != nil {
		return out, ErrProvisionJob
	}
	if e = ctx.Err(); e != nil {
		return out, e
	}
	c, cancel := context.WithTimeout(ctx, 1210*time.Second)
	defer cancel()
	raw, code, started, unknown, cleanup := p.run(c, p.job, []string{"--server-config", p.config, "--user-id", strconv.FormatInt(id, 10), "--actor", actor})
	defer clear(raw)
	out.attempted = started
	out.unknown = unknown
	out.cleanup = cleanup
	if !started || unknown || cleanup {
		return out, ErrProvisionJob
	}
	decoded, e := decodeProvisionSubmit(raw, code, id)
	if e != nil {
		out.unknown = true
		return out, ErrProvisionJob
	}
	out.provisioned = decoded.provisioned
	out.unknown = decoded.unknown
	out.cleanup = decoded.cleanup
	fresh, e := p.binding(c, id)
	afterCfg, afterInfo, se := p.storage(c, owner)
	if e != nil || se != nil || fresh != before || afterCfg != cfg || !os.SameFile(info, afterInfo) {
		out.provisioned.password = ""
		out.unknown = true
		return out, ErrProvisionJob
	}
	if code != 0 {
		out.provisioned.password = ""
		if out.unknown {
			return out, ErrProvisionUnknown
		}
		if out.cleanup {
			return out, ErrProvisionJob
		}
		if out.provisioned.stored {
			return out, ErrProvisionStartPending
		}
		return out, ErrProvisionJob
	}
	return out, nil
}

type provisionSubmitReply struct {
	Protocol  string `json:"protocol"`
	UserID    int64  `json:"user_id"`
	Attempted bool   `json:"attempted"`
	Unknown   bool   `json:"outcome_unknown"`
	Cleanup   bool   `json:"cleanup_pending"`
	Port      int    `json:"port"`
	Existing  bool   `json:"existing"`
	Prepared  bool   `json:"prepared"`
	Stored    bool   `json:"stored"`
	Pending   bool   `json:"extension_schedule_pending"`
	Error     string `json:"error,omitempty"`
	Password  string `json:"temporary_password,omitempty"`
}

func (provisionSubmitReply) String() string     { return "OpenWisesProvisionSubmitReply(redacted)" }
func (v provisionSubmitReply) GoString() string { return v.String() }
func decodeProvisionSubmit(raw []byte, code int, id int64) (out ProvisionJobResult, err error) {
	if len(raw) == 0 || len(raw) > 8192 || (code != 0 && code != 1) {
		return out, ErrProvisionJob
	}
	v, e := identity.ParseStrictJSON(raw)
	m, ok := v.(map[string]any)
	if e != nil || !ok || len(m) < 10 || len(m) > 12 {
		return out, ErrProvisionJob
	}
	for _, k := range []string{"protocol", "user_id", "attempted", "outcome_unknown", "cleanup_pending", "port", "existing", "prepared", "stored", "extension_schedule_pending"} {
		if m[k] == nil {
			return out, ErrProvisionJob
		}
	}
	for _, v := range m {
		if v == nil {
			return out, ErrProvisionJob
		}
	}
	var r provisionSubmitReply
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || r.Protocol != provisionJobProtocol || r.Port < 0 || r.Port > 65535 {
		return out, ErrProvisionJob
	}
	if r.UserID != id && !(code == 1 && r.UserID == 0 && !r.Attempted && !r.Stored && !r.Prepared) {
		return out, ErrProvisionJob
	}
	if code == 0 {
		if r.Error != "" || r.Unknown || r.Cleanup || !r.Stored || r.Port == 0 {
			return out, ErrProvisionJob
		}
		if r.Existing {
			if r.Password != "" || r.Prepared {
				return out, ErrProvisionJob
			}
		} else if !r.Attempted || !r.Prepared || validateOwnPassword(r.Password) != nil {
			return out, ErrProvisionJob
		}
	} else if r.Error != "provision_job_incomplete" || r.Password != "" {
		return out, ErrProvisionJob
	}
	out = ProvisionJobResult{userID: id, attempted: r.Attempted, unknown: r.Unknown, cleanup: r.Cleanup, provisioned: Provisioned{port: r.Port, existing: r.Existing, prepared: r.Prepared, stored: r.Stored, schedulePending: r.Pending, password: r.Password}}
	return out, nil
}

// Actual stdout is a caller-owned private pipe. Stderr is discarded and no
// environment credentials or SUDO_UID are injected. A privileged descendant
// might resist caller signals; cancellation is then explicitly cleanup-pending,
// not a claim that root children were reaped or that saved state was rolled back.
func runProvisionSubmit(ctx context.Context, job string, args []string) ([]byte, int, bool, bool, bool) {
	r, w, e := os.Pipe()
	if e != nil {
		return nil, -1, false, false, false
	}
	defer r.Close()
	cmd := exec.Command("/usr/bin/sudo", append([]string{"-n", job}, args...)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	cmd.Stdout = w
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	if e = cmd.Start(); e != nil {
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
	go func() { waits <- cmd.Wait() }()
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
