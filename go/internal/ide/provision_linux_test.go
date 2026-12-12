//go:build linux

package ide

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
	"openwises/platform/internal/runtimes"
)

type provisionConfigurer func(context.Context, int64, string) error

func (f provisionConfigurer) ConfigureExisting(c context.Context, id int64, n string) error {
	return f(c, id, n)
}

type provisionRunner struct {
	t           *testing.T
	db          *sql.DB
	calls       []string
	failRestart bool
}

func (r *provisionRunner) Run(_ context.Context, program string, args ...string) ([]byte, error) {
	r.t.Helper()
	r.calls = append(r.calls, program+" "+strings.Join(args, " "))
	if program == "/usr/bin/systemctl" && strings.Join(args, " ") == "show --property=LoadState --value code-server@u_alice.service" {
		return []byte("loaded\n"), nil
	}
	if program != "/usr/bin/sudo" || len(args) != 4 || args[0] != "-n" || args[1] != "/usr/bin/systemctl" || args[3] != "code-server@u_alice.service" || (args[2] != "enable" && args[2] != "restart") {
		r.t.Fatal("not fixed provisioning argv")
	}
	var row, audit int
	if e := r.db.QueryRow("SELECT COUNT(*) FROM ide_access").Scan(&row); e != nil {
		r.t.Fatal(e)
	}
	if e := r.db.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action='ide.provision'").Scan(&audit); e != nil {
		r.t.Fatal(e)
	}
	if row != 1 || audit != 1 {
		r.t.Fatal("activation before durable row+audit")
	}
	if args[2] == "restart" && r.failRestart {
		return nil, errors.New("synthetic private runner detail")
	}
	return nil, nil
}

type provisionEnv struct {
	p                             *Provisioner
	db                            *sql.DB
	home                          ManagedHome
	runner                        *provisionRunner
	configured, seeded, encrypted int
	plain                         string
}

func provisionFixture(t *testing.T) *provisionEnv {
	t.Helper()
	d := t.TempDir()
	db, e := sql.Open("sqlite", filepath.Join(d, "instance.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	_, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER,ssh_access INTEGER,plan_id INTEGER);CREATE TABLE plans(id INTEGER PRIMARY KEY,ssh_access INTEGER);CREATE TABLE gateway_keys(user_id INTEGER,key_id TEXT);CREATE TABLE ide_access(user_id INTEGER PRIMARY KEY,port INTEGER NOT NULL,pw_hash TEXT NOT NULL,secret_enc BLOB,temp INTEGER NOT NULL,updated_at INTEGER NOT NULL);CREATE TABLE audit_log(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL,detail TEXT NOT NULL,created_at INTEGER NOT NULL);INSERT INTO users VALUES(1,'alice','active',200,0,1);INSERT INTO plans VALUES(1,1);INSERT INTO gateway_keys VALUES(1,'synthetic-public-id');`)
	if e != nil {
		t.Fatal(e)
	}
	//No OS account is created. A temporary directory models the existing target
	//owner; only the private test executor is recorded, never the real worker.
	root := filepath.Join(d, "home")
	if e = os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid = 65533
		gid = 65533
		if e = os.Chown(root, uid, gid); e != nil {
			t.Fatal(e)
		}
	}
	env := &provisionEnv{db: db, home: ManagedHome{root, uid, gid}}
	env.runner = &provisionRunner{t: t, db: db}
	artifact := filepath.Join(d, "actual-ide-provision-worker")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin/go"), "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", artifact, "./cmd/ide-provision-worker")
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOMAXPROCS=2")
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("actual worker build: %v %s", e, b)
	}
	if e = os.Chmod(artifact, 0755); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(artifact)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	f, e := os.Open(artifact)
	if e != nil {
		t.Fatal(e)
	}
	worker, e := LoadProvisionSeedWorker(f, hex.EncodeToString(sum[:]))
	f.Close()
	if e != nil {
		t.Fatal("actual pinned project worker rejected", e)
	}
	t.Cleanup(func() { worker.Close() })
	worker.lookup = func(sys string) (ManagedHome, error) {
		if sys != "u_alice" {
			return ManagedHome{}, ErrIdentity
		}
		return env.home, nil
	}
	worker.run = func(_ context.Context, _ *os.File, sys string, h ManagedHome) error {
		if sys != "u_alice" || h != env.home {
			t.Fatal("seed owner mismatch")
		}
		env.seeded++
		return nil
	}
	service := &Service{Repo: SQLRepository{DB: db}, Enabled: true, Now: func() time.Time { return time.Unix(100, 0) }}
	service.Configurer = provisionConfigurer(func(_ context.Context, id int64, name string) error {
		if id != 1 || name != "alice" {
			t.Fatal("config identity mismatch")
		}
		env.configured++
		return nil
	})
	env.p = &Provisioner{Service: service, DB: db, BasePort: 19000, Bind: "127.0.0.1", LockDir: filepath.Join(d, "locks"), Home: worker.lookup, Host: NewSystemd(env.runner), Seed: worker, Encrypt: func(password string) ([]byte, error) {
		env.encrypted++
		env.plain = password
		return []byte("synthetic-opaque-cipher"), nil
	}}
	return env
}
func provisionCount(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if e := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}
func TestProvisionUsableWorkflowAndReplay(t *testing.T) {
	e := provisionFixture(t)
	ctx := context.Background()
	//Existing user settings are caller-owned content, not overwritten defaults.
	parent, err := provisionDir(mustProvisionRoot(t, e.home.Path), []string{".local", "share", "code-server", "User"}, e.home)
	if err != nil {
		t.Fatal(err)
	}
	parent.Close()
	settings := filepath.Join(e.home.Path, ".local/share/code-server/User/settings.json")
	if err = os.WriteFile(settings, []byte("{\"unknown\":1.00}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chown(settings, e.home.UID, e.home.GID); err != nil {
		t.Fatal(err)
	}
	result, err := e.p.Provision(ctx, 1, "admin:synthetic")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Stored() || result.Existing() || result.Port() != 19001 || !result.ExtensionSchedulePending() || result.TemporaryPassword() != e.plain || len(e.plain) != 20 || e.configured != 1 || e.seeded != 1 {
		t.Fatal("incomplete actual workflow")
	}
	var hash, typ string
	var cipher []byte
	var temp int
	if err = e.db.QueryRow("SELECT pw_hash,typeof(secret_enc),secret_enc,temp FROM ide_access").Scan(&hash, &typ, &cipher, &temp); err != nil {
		t.Fatal(err)
	}
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil || cost != 12 || bcrypt.CompareHashAndPassword([]byte(hash), []byte(e.plain)) != nil || typ != "blob" || string(cipher) != "synthetic-opaque-cipher" || temp != 1 {
		t.Fatal("wrong hash/cipher/temp")
	}
	raw, err := os.ReadFile(filepath.Join(e.home.Path, runtimes.CodeServerConfigPath))
	if err != nil || strings.Contains(string(raw), e.plain) || !strings.Contains(string(raw), "\nauth: none\n") {
		t.Fatal("missing real fixed YAML (auth: none, no password)")
	}
	raw, err = os.ReadFile(settings)
	if err != nil || string(raw) != "{\"unknown\":1.00}" {
		t.Fatal("caller settings changed")
	}
	for _, s := range []string{fmt.Sprintf("%v %+v %#v", result, result, result), fmt.Sprintf("%v %+v %#v", &result, &result, &result)} {
		if strings.Contains(s, e.plain) {
			t.Fatal("format leaked password")
		}
	}
	raw, err = json.Marshal(result)
	if err != nil || strings.Contains(string(raw), e.plain) {
		t.Fatal("JSON leaked password")
	}
	calls := len(e.runner.calls)
	e.p.Host = nil
	e.p.Seed = nil
	e.p.Encrypt = nil
	e.p.Service.Configurer = nil
	again, err := e.p.Provision(ctx, 1, "ignored")
	if err != nil || !again.Existing() || again.TemporaryPassword() != "" || len(e.runner.calls) != calls || e.encrypted != 1 {
		t.Fatal("replay rotated or restarted")
	}
}
func mustProvisionRoot(t *testing.T, path string) *os.File {
	t.Helper()
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { f.Close() })
	return f
}
func TestProvisionBoundedFailures(t *testing.T) {
	for _, name := range []string{"disabled", "expired", "missingSeed", "symlink", "port", "auditAbort", "revokedDuringConfig", "restartPending"} {
		t.Run(name, func(t *testing.T) {
			e := provisionFixture(t)
			switch name {
			case "disabled":
				e.p.Service.Enabled = false
			case "expired":
				ownPasswordExec(t, e.db, "UPDATE users SET expires_at=100")
			case "missingSeed":
				e.p.Seed = nil
			case "symlink":
				if err := os.Symlink(t.TempDir(), filepath.Join(e.home.Path, ".config")); err != nil {
					t.Fatal(err)
				}
			case "port":
				e.p.BasePort = 65535
			case "auditAbort":
				ownPasswordExec(t, e.db, `CREATE TRIGGER audit_fail BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'synthetic');END`)
			case "revokedDuringConfig":
				e.p.Service.Configurer = provisionConfigurer(func(context.Context, int64, string) error {
					ownPasswordExec(t, e.db, "UPDATE users SET status='suspended'")
					return nil
				})
			case "restartPending":
				e.runner.failRestart = true
			}
			result, err := e.p.Provision(context.Background(), 1, "system")
			if err == nil || result.TemporaryPassword() != "" {
				t.Fatal("failure exposed success/password")
			}
			if name == "restartPending" {
				if !errors.Is(err, ErrProvisionStartPending) || !result.Stored() || provisionCount(t, e.db, "ide_access") != 1 {
					t.Fatal("saved password not retained")
				}
				before := len(e.runner.calls)
				again, err := e.p.Provision(context.Background(), 1, "system")
				if err != nil || !again.Existing() || len(e.runner.calls) != before {
					t.Fatal("failure replay auto restarted")
				}
			} else {
				if provisionCount(t, e.db, "ide_access") != 0 {
					t.Fatal("unexpected partial SQL row")
				}
				for _, call := range e.runner.calls {
					if strings.HasPrefix(call, "/usr/bin/sudo") {
						t.Fatal("activation after rejection")
					}
				}
			}
			if name == "auditAbort" && provisionCount(t, e.db, "audit_log") != 0 {
				t.Fatal("failed audit did not rollback")
			}
		})
	}
}
func TestProvisionCrossWorkerLockAndArtifact(t *testing.T) {
	e := provisionFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	e.p.Service.Configurer = provisionConfigurer(func(context.Context, int64, string) error { close(entered); <-release; return nil })
	done := make(chan error, 1)
	go func() { _, err := e.p.Provision(context.Background(), 1, "system"); done <- err }()
	<-entered
	second := *e.p
	second.Service = &Service{Repo: SQLRepository{DB: e.db}, Enabled: true, Now: e.p.Service.Now, Configurer: e.p.Service.Configurer}
	if _, err := second.Provision(context.Background(), 1, "system"); !errors.Is(err, ErrProvisionBusy) {
		close(release)
		<-done
		t.Fatal("second process lock not refused")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if provisionCount(t, e.db, "ide_access") != 1 {
		t.Fatal("duplicate row")
	}
	if _, err := LoadProvisionSeedWorker(nil, strings.Repeat("0", 64)); !errors.Is(err, ErrProvisionDependency) {
		t.Fatal("nil worker accepted")
	}
	file, err := os.CreateTemp(t.TempDir(), "not-project")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	file.WriteString("not an executable")
	file.Chmod(0755)
	if _, err = LoadProvisionSeedWorker(file, strings.Repeat("0", 64)); !errors.Is(err, ErrProvisionDependency) {
		t.Fatal("unverified worker accepted")
	}
	if os.Geteuid() == 0 {
		if err := RunProvisionSeedWorker(context.Background()); !errors.Is(err, ErrProvisionDependency) {
			t.Fatal("root seed accepted")
		}
	}
	var stat syscall.Stat_t
	if err = syscall.Stat(e.home.Path, &stat); err != nil || int(stat.Uid) != e.home.UID {
		t.Fatal("home ownership changed")
	}
}
