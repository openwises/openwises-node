//go:build linux

package ide

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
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
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"openwises/platform/internal/ideextensions"
)

type provisionJobEnv struct {
	dir, configDir, config string
	db                     *sql.DB
	cfg                    ProvisionJobConfiguration
	deps                   provisionJobDependencies
	home                   ManagedHome
	key                    []byte
	runner                 *provisionRunner
	worker, seed           int
}

func provisionJobTestWrite(t *testing.T, p string, b []byte, uid int) {
	t.Helper()
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(p, uid, -1); e != nil {
		t.Fatal(e)
	}
}
func (e *provisionJobEnv) manifest(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(raw)
	e.config = filepath.Join(e.dir, provisionJobConfigPrefix+hex.EncodeToString(s[:])+".json")
	provisionJobTestWrite(t, e.config, raw, e.home.UID)
}
func provisionJobTestProgram(t *testing.T, dir, cmd string) (string, string) {
	t.Helper()
	p := filepath.Join(dir, "build-"+cmd)
	c := exec.Command(filepath.Join(runtime.GOROOT(), "bin/go"), "build", "-p=1", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", p, "./cmd/"+cmd)
	c.Dir = "../.."
	c.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOMAXPROCS=2")
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("actual project build %s: %v %s", cmd, err, b)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	h := hex.EncodeToString(s[:])
	out := filepath.Join(dir, cmd+"-"+h)
	if err = os.Rename(p, out); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(out, 0755); err != nil {
		t.Fatal(err)
	}
	return out, h
}
func provisionJobFixture(t *testing.T, programs bool) *provisionJobEnv {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("temporary cross-UID filesystem fixture requires root; no privilege requested")
	}
	root := t.TempDir()
	uid := 65533
	dir := filepath.Join(root, "data")
	cfgdir := filepath.Join(root, "config")
	home := filepath.Join(root, "home")
	for _, p := range []string{dir, cfgdir, home} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(p, uid, uid); e != nil {
			t.Fatal(e)
		}
	}
	db, e := sql.Open("sqlite", filepath.Join(dir, "platform.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	_, e = db.Exec(`PRAGMA journal_mode=WAL;CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,status TEXT,expires_at INTEGER,ssh_access INTEGER,plan_id INTEGER,ugroup TEXT);CREATE TABLE plans(id INTEGER PRIMARY KEY,ssh_access INTEGER);CREATE TABLE gateway_keys(user_id INTEGER,key_id TEXT,secret_enc BLOB);CREATE TABLE ide_access(user_id INTEGER PRIMARY KEY,port INTEGER NOT NULL,pw_hash TEXT NOT NULL,secret_enc BLOB,temp INTEGER NOT NULL,updated_at INTEGER NOT NULL);CREATE TABLE audit_log(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL,detail TEXT NOT NULL,created_at INTEGER NOT NULL);INSERT INTO users VALUES(1,'alice','active',200,1,NULL,'claude')`)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(filepath.Join(dir, "platform.db"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(filepath.Join(dir, "platform.db"), uid, uid); e != nil {
		t.Fatal(e)
	}
	key := bytes.Repeat([]byte{0x51}, 32)
	provisionJobTestWrite(t, filepath.Join(cfgdir, "master.key"), key, uid)
	bl, e := aes.NewCipher(key)
	if e != nil {
		t.Fatal(e)
	}
	a, e := cipher.NewGCM(bl)
	if e != nil {
		t.Fatal(e)
	}
	nonce := bytes.Repeat([]byte{0x17}, 12)
	encrypted := a.Seal(append([]byte(nil), nonce...), nonce, []byte("synthetic-private-own-key"), []byte("gateway-key"))
	if _, e = db.Exec(`INSERT INTO main.gateway_keys VALUES(1,'synthetic-live-id',?)`, encrypted); e != nil {
		t.Fatal(e)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		p := filepath.Join(dir, "platform.db"+suffix)
		if e = os.Chmod(p, 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.Chown(p, uid, uid); e != nil {
			t.Fatal(e)
		}
	}
	env := &provisionJobEnv{dir: dir, configDir: cfgdir, db: db, home: ManagedHome{home, uid, uid}, key: key}
	env.runner = &provisionRunner{t: t, db: db}
	env.cfg = ProvisionJobConfiguration{Protocol: provisionJobProtocol, Enabled: true, ConfigDirectory: cfgdir, GatewayPublicURL: "https://gateway.example.com", PortalOrigin: "https://portal.example.com", Bind: "127.0.0.1", BasePort: 19000, SeedPath: "/missing/seed", SeedSHA256: strings.Repeat("1", 64), WorkerPath: "/missing/worker", WorkerSHA256: strings.Repeat("2", 64), CodeServerSHA256: strings.Repeat("0", 64)}
	if programs {
		// Only compile actual project ELF artifacts. The actual executors below
		// are privately recorded; no CLI/process installation is executed.
		d, e := os.MkdirTemp("/tmp", "TestProvisionJobArtifacts-")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.Chmod(d, 0755); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if e := os.RemoveAll(d); e != nil {
				t.Error(e)
			}
		})
		env.cfg.SeedPath, env.cfg.SeedSHA256 = provisionJobTestProgram(t, d, "ide-provision-worker")
		env.cfg.WorkerPath, env.cfg.WorkerSHA256 = provisionJobTestProgram(t, d, "ide-extensions-worker")
	}
	env.deps = provisionJobDependencies{root: filepath.Join(root, "root-jobs"), euid: func() int { return 0 }, owner: func() (int, error) { return uid, nil }, now: func() time.Time { return time.Unix(100, 0) }, runner: env.runner, lookup: func(n string) (ManagedHome, error) {
		if n != "u_alice" {
			return ManagedHome{}, ErrIdentity
		}
		return env.home, nil
	}, provision: func(ctx context.Context, p *Provisioner, id int64, actor string) (Provisioned, error) {
		return p.Provision(ctx, id, actor)
	}}
	env.manifest(t)
	return env
}

func TestProvisionJobRealAssemblyAndPrivateCrypto(t *testing.T) {
	e := provisionJobFixture(t, true)
	e.deps.provision = func(ctx context.Context, p *Provisioner, id int64, actor string) (Provisioned, error) {
		wrapper, ok := p.Service.Configurer.(*BootstrapConfigurer)
		if !ok {
			t.Fatal("missing concrete bootstrap wrapper")
		}
		group, ok := wrapper.Next.(*GroupConfigurer)
		if !ok || group.Codex != nil {
			t.Fatal("fake/missing group assembly")
		}
		if _, ok := group.Claude.(*ClaudeConfigurer); !ok {
			t.Fatal("concrete current-account Claude writer missing")
		}
		wrapper.Bootstrap.worker.run = func(_ context.Context, worker, codex, startup *os.File, h ManagedHome, r extensionRequest) (ideextensions.InstallResult, error) {
			e.worker++
			if worker == nil || h != e.home || r.UserID != 1 || r.Username != "alice" {
				t.Fatal("bad actual worker binding")
			}
			// No actual approved VSIX fixture exists here. This records only the
			// composition boundary, NOT staged/native installation success.
			return ideextensions.InstallResult{Protocol: r.Protocol, Complete: true}, nil
		}
		p.Seed.run = func(_ context.Context, f *os.File, sys string, h ManagedHome) error {
			e.seed++
			if f == nil || sys != "u_alice" || h != e.home {
				t.Fatal("seed identity")
			}
			return nil
		}
		return p.Provision(ctx, id, actor)
	}
	out, err := runProvisionJob(context.Background(), e.config, 1, "user:1", e.deps)
	if err != nil || !out.Attempted() || out.OutcomeUnknown() || !out.Provisioned().Stored() || out.Provisioned().Port() != 19001 || e.worker != 1 || e.seed != 1 {
		t.Fatal("real provision assembly failed", out, err, e.worker, e.seed)
	}
	plain := out.Provisioned().TemporaryPassword()
	if validateOwnPassword(plain) != nil || !out.Provisioned().ExtensionSchedulePending() {
		t.Fatal("temporary password/scheduling semantics")
	}
	var hash string
	var encrypted []byte
	var temporary int
	if err = e.db.QueryRow(`SELECT pw_hash,secret_enc,temp FROM main.ide_access WHERE user_id=1`).Scan(&hash, &encrypted, &temporary); err != nil || temporary != 1 || bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) != nil {
		t.Fatal("real durable hash", err)
	}
	crypto, err := readProvisionJobCrypto(e.configDir, e.home.UID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := crypto.decrypt(string(encrypted))
	if err != nil || got != plain || bytes.Contains(encrypted, []byte(plain)) {
		t.Fatal("source AES-GCM persistence", err)
	}
	settings, err := os.ReadFile(filepath.Join(e.home.Path, ".claude", "settings.json"))
	if err != nil || !bytes.Contains(settings, []byte("synthetic-private-own-key")) {
		t.Fatal("real bound Claude private write missing", err)
	}
	for _, s := range []string{fmt.Sprintf("%+v", out), fmt.Sprintf("%#v", out), string(mustProvisionJobJSON(t, out))} {
		if strings.Contains(s, plain) || strings.Contains(s, "synthetic-private-own-key") {
			t.Fatal("implicit secret output")
		}
	}
	// Existing replay requires neither re-keying nor dependency reads/execution.
	if err = os.Remove(filepath.Join(e.configDir, "master.key")); err != nil {
		t.Fatal(err)
	}
	e.deps.provision = func(c context.Context, p *Provisioner, id int64, actor string) (Provisioned, error) {
		if p.Service.Configurer != nil || p.Encrypt != nil {
			t.Fatal("existing row assembled writers")
		}
		return p.Provision(c, id, actor)
	}
	replay, err := runProvisionJob(context.Background(), e.config, 1, "user:1", e.deps)
	if err != nil || replay.Attempted() || !replay.Provisioned().Existing() || replay.Provisioned().TemporaryPassword() != "" || e.worker != 1 {
		t.Fatal("existing replay rotated/reconfigured", replay, err)
	}
}
func mustProvisionJobJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestProvisionJobRefusesBeforeAuthorityAndEffects(t *testing.T) {
	e := provisionJobFixture(t, false)
	for _, kind := range []string{"nonroot", "ownerMissing", "disabled", "codex", "all", "suspended", "wrongActor", "manifestMutation", "masterSymlink"} {
		t.Run(kind, func(t *testing.T) {
			bootstrapExec(t, e.db, `UPDATE main.users SET status='active',ugroup='claude'`)
			e.cfg.Enabled = true
			e.manifest(t)
			deps := e.deps
			cfg := e.cfg
			path := e.config
			switch kind {
			case "nonroot":
				deps.euid = func() int { return 1000 }
			case "ownerMissing":
				deps.owner = func() (int, error) { return 0, ErrProvisionJobPermission }
			case "disabled":
				cfg.Enabled = false
				e.cfg = cfg
				e.manifest(t)
				path = e.config
				e.cfg.Enabled = true
			case "codex", "all":
				bootstrapExec(t, e.db, `UPDATE main.users SET ugroup='`+kind+`'`)
				if err := os.Rename(e.configDir, e.configDir+".held"); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := os.Rename(e.configDir+".held", e.configDir); err != nil {
						t.Error(err)
					}
				}()
			case "suspended":
				bootstrapExec(t, e.db, `UPDATE main.users SET status='suspended'`)
			case "manifestMutation":
				path = filepath.Join(e.dir, provisionJobConfigPrefix+strings.Repeat("0", 64)+".json")
				provisionJobTestWrite(t, path, mustProvisionJobJSON(t, cfg), e.home.UID)
			case "masterSymlink":
				if err := os.Rename(filepath.Join(e.configDir, "master.key"), filepath.Join(e.configDir, "saved")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("saved", filepath.Join(e.configDir, "master.key")); err != nil {
					t.Fatal(err)
				}
				defer func() {
					os.Remove(filepath.Join(e.configDir, "master.key"))
					os.Rename(filepath.Join(e.configDir, "saved"), filepath.Join(e.configDir, "master.key"))
				}()
			}
			actor := "user:1"
			if kind == "wrongActor" {
				actor = "bad\nactor"
			}
			out, err := runProvisionJob(context.Background(), path, 1, actor, deps)
			if err == nil || out.Attempted() || out.Provisioned().Stored() {
				t.Fatal("refusal became effect", out, err)
			}
			// codex/all are provisionable now (Codex is configured at start);
			// here they are refused only because the key directory is missing.
			if (kind == "codex" || kind == "all") && errors.Is(err, ErrProvisionJobNativeAuthority) {
				t.Fatal("group refused instead of the missing key", err)
			}
			if provisionCount(t, e.db, "ide_access") != 0 || len(e.runner.calls) != 0 {
				t.Fatal("pre-authority side effect")
			}
		})
	}
}

func TestProvisionJobManifestCryptoAndPhysicalFences(t *testing.T) {
	e := provisionJobFixture(t, false)
	raw := mustProvisionJobJSON(t, e.cfg)
	for _, bad := range [][]byte{append(raw, []byte(` {}`)...), bytes.Replace(raw, []byte(`"enabled":true`), []byte(`"enabled":true,"enabled":false`), 1), bytes.Replace(raw, []byte(`"base_port":19000`), []byte(`"base_port":19000.0`), 1), bytes.Replace(raw, []byte(`"enabled":true`), []byte(`"enabled":null`), 1), bytes.Replace(raw, []byte(`"seed_sha256"`), []byte(`"unknown_field"`), 1)} {
		if _, err := decodeProvisionJob(bad); err == nil {
			t.Fatal("malformed manifest accepted")
		}
	}
	crypto, err := readProvisionJobCrypto(e.configDir, e.home.UID)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := crypto.encrypt("synthetic-roundtrip")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := crypto.decrypt(string(ciphertext)); err != nil || got != "synthetic-roundtrip" {
		t.Fatal("AES-GCM source roundtrip", err)
	}
	ciphertext[len(ciphertext)-1] ^= 1
	if got, err := crypto.decrypt(string(ciphertext)); err == nil || got != "" {
		t.Fatal("tampered cipher accepted")
	}
	db, before, err := openProvisionJobDB(context.Background(), e.dir, e.home.UID)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = os.Rename(filepath.Join(e.dir, "platform.db"), filepath.Join(e.dir, "old.db")); err != nil {
		t.Fatal(err)
	}
	provisionJobTestWrite(t, filepath.Join(e.dir, "platform.db"), []byte("replacement, not a database"), e.home.UID)
	if err = provisionJobPhysical(context.Background(), db, e.dir, e.home.UID, before); err == nil {
		t.Fatal("observed physical DB replacement accepted")
	}
}
