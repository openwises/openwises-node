//go:build linux

package ide

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
	"openwises/platform/internal/ideextensions"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func extensionJobBuild(t *testing.T, command string) (string, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned synthetic artifact fixture unavailable; no job executed")
	}
	dir, e := os.MkdirTemp("", "openwises-job-artifact-")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	temp := filepath.Join(dir, "unpublished")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin/go"), "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", temp, "./cmd/"+command)
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOMAXPROCS=2")
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("actual project artifact build: %v %s", e, b)
	}
	raw, e := os.ReadFile(temp)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	sha := hex.EncodeToString(sum[:])
	path := filepath.Join(dir, "openwises-"+command+"-"+sha)
	if e = os.Rename(temp, path); e != nil {
		t.Fatal(e)
	}
	return path, sha
}

type extensionJobEnv struct {
	dir, path, root string
	owner           int
	cfg             ExtensionJobConfiguration
	db              *sql.DB
	deps            extensionJobDependencies
	calls           int
}

func extensionJobConfigFile(t *testing.T, dir string, owner int, c ExtensionJobConfiguration) string {
	t.Helper()
	c.Protocol = extensionJobProtocol
	raw, e := json.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	path := filepath.Join(dir, extensionJobConfigPrefix+hex.EncodeToString(sum[:])+".json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(path, owner, owner); e != nil {
		t.Fatal(e)
	}
	return path
}
func extensionJobFixture(t *testing.T) *extensionJobEnv {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires real root-owned temporary metadata; no privileged action")
	}
	owner := 65533
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite", filepath.Join(dir, "platform.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	_, e = db.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER,ssh_access INTEGER,plan_id INTEGER);CREATE TABLE plans(id INTEGER PRIMARY KEY,ssh_access INTEGER);CREATE TABLE gateway_keys(user_id INTEGER,key_id TEXT);CREATE TABLE ide_access(user_id INTEGER PRIMARY KEY,port INTEGER,temp INTEGER);INSERT INTO users VALUES(1,'alice','active',4102444800,1,NULL);INSERT INTO gateway_keys VALUES(1,'synthetic-live-id');INSERT INTO ide_access VALUES(1,19001,0);`)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(filepath.Join(dir, "platform.db"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(filepath.Join(dir, "platform.db"), owner, owner); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(dir, owner, owner); e != nil {
		t.Fatal(e)
	}
	worker, sha := extensionJobBuild(t, "ide-extensions-worker")
	env := &extensionJobEnv{dir: dir, owner: owner, db: db, root: t.TempDir(), cfg: ExtensionJobConfiguration{Protocol: extensionJobProtocol, Enabled: true, WorkerPath: worker, WorkerSHA256: sha, CodeServerSHA256: strings.Repeat("a", 64)}}
	if e = os.Chmod(env.root, 0700); e != nil {
		t.Fatal(e)
	}
	env.path = extensionJobConfigFile(t, dir, owner, env.cfg)
	env.deps = extensionJobDependencies{rootDir: env.root, euid: os.Geteuid, owner: func() (int, error) { return owner, nil }, install: func(_ context.Context, w *ExtensionWorker, id int64) (ExtensionWorkerResult, error) {
		env.calls++
		if id != 1 || w.db == nil || w.service == nil {
			t.Fatal("job did not assemble concrete accepted worker")
		}
		if _, e := w.db.Exec("UPDATE users SET status='suspended'"); e == nil {
			t.Fatal("job database is writable")
		}
		return ExtensionWorkerResult{Attempted: true, Installation: ideextensions.InstallResult{Protocol: "openwises-ide-extensions-v1", Complete: true}}, nil
	}}
	return env
}
func TestExtensionJobPrivateBindingAndOwnedStartup(t *testing.T) {
	e := extensionJobFixture(t)
	cache := filepath.Join(e.dir, "ide-extension-cache")
	if err := os.Mkdir(cache, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(cache, e.owner, e.owner); err != nil {
		t.Fatal(err)
	}
	vsix, err := ideextensions.BuildVSIX("claude_startup", "../../../platform/app/ide_startup")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(vsix.Archive)
	e.cfg.StartupSHA256 = hex.EncodeToString(sum[:])
	startup := filepath.Join(cache, extensionStartupCacheName)
	if err = os.WriteFile(startup, vsix.Archive, 0400); err != nil {
		t.Fatal(err)
	}
	if err = os.Chown(startup, e.owner, e.owner); err != nil {
		t.Fatal(err)
	}
	e.path = extensionJobConfigFile(t, e.dir, e.owner, e.cfg)
	base := e.deps.install
	e.deps.install = func(c context.Context, w *ExtensionWorker, id int64) (ExtensionWorkerResult, error) {
		if w.startup == nil {
			t.Fatal("service-owned startup not concretely restaged")
		}
		info, err := w.startup.Stat()
		if err != nil {
			t.Fatal(err)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			t.Fatal("startup cache was not actually Root-owned")
		}
		flags, flagErr := unix.FcntlInt(w.startup.Fd(), unix.F_GETFL, 0)
		if flagErr != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
			t.Fatal("startup descriptor is writable")
		}
		return base(c, w, id)
	}
	result, err := runExtensionJob(context.Background(), e.path, 1, e.deps)
	if err != nil || !result.Attempted || !result.StartupStageAvailable || result.CodexStageAvailable || result.CleanupPending || e.calls != 1 {
		t.Fatal("real private job assembly failed", err, result)
	}
	entries, err := os.ReadDir(e.root)
	if err != nil || len(entries) != 1 || !strings.HasSuffix(entries[0].Name(), ".lock") {
		t.Fatal("owned stage cleanup incomplete", err)
	}
}
func TestExtensionJobRefusalsAndRealLock(t *testing.T) {
	for _, kind := range []string{"disabled", "foreignOwner", "nonroot", "badSudoOwner", "configSymlink", "hashMismatch", "revoked", "busy", "dbMode"} {
		t.Run(kind, func(t *testing.T) {
			e := extensionJobFixture(t)
			switch kind {
			case "disabled":
				e.cfg.Enabled = false
				e.path = extensionJobConfigFile(t, e.dir, e.owner, e.cfg)
			case "foreignOwner":
				if err := os.Chown(e.path, 0, 0); err != nil {
					t.Fatal(err)
				}
			case "nonroot":
				e.deps.euid = func() int { return 1000 }
			case "badSudoOwner":
				e.deps.owner = func() (int, error) { return 1000, nil }
			case "configSymlink":
				path := e.path + ".link"
				if err := os.Symlink(e.path, path); err != nil {
					t.Fatal(err)
				}
				e.path = path
			case "hashMismatch":
				if err := os.WriteFile(e.path, []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "revoked":
				if _, err := e.db.Exec("UPDATE users SET status='suspended'"); err != nil {
					t.Fatal(err)
				}
			case "dbMode":
				if err := os.Chmod(filepath.Join(e.dir, "platform.db"), 0644); err != nil {
					t.Fatal(err)
				}
			case "busy":
				_, info, err := jobDataDirectory(e.dir, e.owner)
				if err != nil {
					t.Fatal(err)
				}
				lock, err := extensionJobLock(e.root, info, 1)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
			}
			result, err := runExtensionJob(context.Background(), e.path, 1, e.deps)
			if err == nil || result.Attempted || e.calls != 0 {
				t.Fatal("bad context ran job", err, result)
			}
		})
	}
}
func TestExtensionJobRootCacheActualCopyAndMetadata(t *testing.T) {
	e := extensionJobFixture(t)
	cache := filepath.Join(e.dir, "ide-extension-cache")
	if err := os.Mkdir(cache, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(cache, e.owner, e.owner); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(cache, ideextensions.ApprovedCodexVSIXName)
	raw := []byte("synthetic public artifact, not approved vendor bytes")
	if err := os.WriteFile(source, raw, 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(source, e.owner, e.owner); err != nil {
		t.Fatal(err)
	}
	rootCache := t.TempDir()
	if err := os.Chmod(rootCache, 0700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	target, err := copyExtensionRootCache(source, rootCache, e.owner, hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0400 {
		t.Fatal("root cache mode")
	}
	var st unix.Stat_t
	if err = unix.Stat(target, &st); err != nil || st.Uid != 0 {
		t.Fatal("not actual Root-owned producer")
	}
	if _, err = ideextensions.StageApprovedCodexVSIX(rootCache, t.TempDir()); err == nil {
		t.Fatal("synthetic bytes awarded genuine approved stage")
	}
	rawCfg, _ := json.Marshal(e.cfg)
	duplicate := strings.Replace(string(rawCfg), `"enabled":true`, `"enabled":true,"enabled":true`, 1)
	if _, err = decodeExtensionJob([]byte(duplicate)); err == nil {
		t.Fatal("duplicate config accepted")
	}
	if _, err = decodeExtensionJob(bytes.Replace(rawCfg, []byte(`"enabled":true`), []byte(`"enabled":null`), 1)); err == nil {
		t.Fatal("null flag accepted")
	}
}
