//go:build linux

package ide

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
	"openwises/platform/internal/ideextensions"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func extensionOwnedFixture(t *testing.T) (*ExtensionWorker, *sql.DB, *int) {
	t.Helper()
	db, e := sql.Open("sqlite", filepath.Join(t.TempDir(), "instance.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	_, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER,ssh_access INTEGER,plan_id INTEGER);CREATE TABLE plans(id INTEGER PRIMARY KEY,ssh_access INTEGER);CREATE TABLE gateway_keys(user_id INTEGER,key_id TEXT);CREATE TABLE ide_access(user_id INTEGER PRIMARY KEY,port INTEGER,temp INTEGER);INSERT INTO users VALUES(1,'alice','active',200,1,NULL);INSERT INTO gateway_keys VALUES(1,'synthetic-live-id');INSERT INTO ide_access VALUES(1,19001,0);`)
	if e != nil {
		t.Fatal(e)
	}
	home := t.TempDir()
	if e = os.Chmod(home, 0700); e != nil {
		t.Fatal(e)
	}
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 65533, 65533
	}
	if e = os.Chown(home, uid, gid); e != nil {
		t.Fatal(e)
	}
	artifact := filepath.Join(t.TempDir(), "actual-ide-extensions-worker")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin/go"), "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", artifact, "./cmd/ide-extensions-worker")
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOMAXPROCS=2")
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("actual project worker build failed: %v %s", e, b)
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
	service := &Service{Repo: SQLRepository{DB: db}, Enabled: true, Now: func() time.Time { return time.Unix(100, 0) }}
	w, e := NewExtensionWorker(service, db, &ExtensionWorkerOptions{Enabled: true, WorkerFile: f, WorkerSHA256: hex.EncodeToString(sum[:]), CodeServerSHA256: strings.Repeat("0", 64)})
	f.Close()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { w.Close() })
	calls := new(int)
	w.lookup = func(sys string) (ManagedHome, error) {
		if sys != "u_alice" {
			t.Fatal("wrong actual target")
		}
		return ManagedHome{home, uid, gid}, nil
	}
	w.run = func(ctx context.Context, worker, codex, startup *os.File, h ManagedHome, r extensionRequest) (ideextensions.InstallResult, error) {
		if r.Username != "alice" || r.UserID != 1 || r.Protocol != "openwises-ide-extensions-v1" || h.Path != home || h.UID != uid {
			t.Fatal("incorrect server/OS binding")
		}
		flags, e := unix.FcntlInt(worker.Fd(), unix.F_GETFL, 0)
		if e != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
			t.Fatal("writable privileged worker descriptor")
		}
		if codex != nil || startup != nil {
			t.Fatal("missing artifact fabricated")
		}
		*calls++
		return ideextensions.InstallResult{Protocol: r.Protocol, Installed: []string{"MS-CEINTL.vscode-language-pack-zh-hans", "openai.chatgpt", "Anthropic.claude-code", ideextensions.StartupLegacyID}, Complete: true}, nil
	}
	return w, db, calls
}
func TestExtensionOwnedAdapterBindingAndFD(t *testing.T) {
	w, db, calls := extensionOwnedFixture(t)
	result, e := w.Install(context.Background(), 1)
	if e != nil || !result.Attempted || result.OutcomeUnknown || !result.Installation.Complete || *calls != 1 {
		t.Fatal("recorded owned worker path failed", e, result)
	}
	var n int
	if e = db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n); e != nil || n != 1 {
		t.Fatal("caller database pool closed")
	}
	//A writable handle to a real compiled project binary must NEVER cross UID.
	rw, e := os.OpenFile(w.worker.Name(), os.O_RDWR, 0)
	if e == nil {
		rw.Close()
		t.Fatal("internal descriptor label should not be a filesystem alias")
	}
	fdPath := "/proc/self/fd/"
	_ = fdPath
	caller, e := os.OpenFile("/proc/self/fd/"+itoaExtension(int(w.worker.Fd())), os.O_RDWR, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer caller.Close()
	if _, e = NewExtensionWorker(w.service, db, &ExtensionWorkerOptions{Enabled: true, WorkerFile: caller, WorkerSHA256: hashExtension(t, w.worker), CodeServerSHA256: strings.Repeat("0", 64)}); e != ErrExtensionsWorker {
		t.Fatal("writable root binary FD accepted")
	}
}
func itoaExtension(v int) string { return strconv.Itoa(v) }
func hashExtension(t *testing.T, f *os.File) string {
	t.Helper()
	info, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	raw := make([]byte, info.Size())
	if _, e = f.ReadAt(raw, 0); e != nil {
		t.Fatal(e)
	}
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}
func TestExtensionOwnedGatesAndClose(t *testing.T) {
	for _, kind := range []string{"off", "serviceDisabled", "revoked", "missingIDE", "rootTarget", "lateRevoke", "closeCancel"} {
		t.Run(kind, func(t *testing.T) {
			w, db, calls := extensionOwnedFixture(t)
			switch kind {
			case "off":
				w.enabled = false
			case "serviceDisabled":
				w.service.Enabled = false
			case "revoked":
				db.Exec("UPDATE users SET status='suspended'")
			case "missingIDE":
				db.Exec("DELETE FROM ide_access")
			case "rootTarget":
				base := w.lookup
				w.lookup = func(s string) (ManagedHome, error) { v, e := base(s); v.UID = 0; return v, e }
			case "lateRevoke":
				base := w.run
				w.run = func(c context.Context, f, a, b *os.File, h ManagedHome, r extensionRequest) (ideextensions.InstallResult, error) {
					result, e := base(c, f, a, b, h, r)
					if _, err := db.Exec("UPDATE users SET status='suspended'"); err != nil {
						t.Fatal(err)
					}
					return result, e
				}
			}
			if kind == "closeCancel" {
				entered := make(chan struct{})
				w.run = func(c context.Context, _, _, _ *os.File, _ ManagedHome, _ extensionRequest) (ideextensions.InstallResult, error) {
					close(entered)
					<-c.Done()
					return ideextensions.InstallResult{}, c.Err()
				}
				done := make(chan error, 1)
				go func() { _, e := w.Install(context.Background(), 1); done <- e }()
				<-entered
				if e := w.Close(); e != nil {
					t.Fatal("Close did not wait owned cancellation", e)
				}
				if e := <-done; e != ErrExtensionsWorker {
					t.Fatal("canceled work became success")
				}
				if e := w.Close(); e != nil {
					t.Fatal("repeat close lost result")
				}
				return
			}
			result, e := w.Install(context.Background(), 1)
			if e == nil {
				t.Fatal("negative gate accepted")
			}
			if kind == "lateRevoke" {
				if !result.Attempted || !result.OutcomeUnknown || *calls != 1 {
					t.Fatal("late SQL revocation ignored")
				}
			} else if result.Attempted || *calls != 0 {
				t.Fatal("rejected request spawned worker")
			}
		})
	}
}

func TestExtensionOwnedMainQualification(t *testing.T) {
	w, db, calls := extensionOwnedFixture(t)
	if _, e := db.Exec(`UPDATE main.users SET status='suspended';CREATE TEMP TABLE users AS SELECT * FROM main.users;UPDATE temp.users SET status='active'`); e != nil {
		t.Fatal(e)
	}
	result, e := w.Install(context.Background(), 1)
	if e == nil || result.Attempted || *calls != 0 {
		t.Fatal("MAIN disabled user was replaced by pooled TEMP qualification", result)
	}
}
