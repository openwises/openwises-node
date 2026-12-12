//go:build linux

package ide

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"openwises/platform/internal/codexprocess"
	"openwises/platform/internal/gateway"
	"openwises/platform/internal/ideextensions"
)

type codexJobRecordingGateway struct {
	t      *testing.T
	calls  int
	output string
}

func (x *codexJobRecordingGateway) Exec(args []string, in *string, timeout time.Duration) (gateway.Result, error) {
	x.t.Helper()
	x.calls++
	if !reflect.DeepEqual(args, []string{"owned-openwises-gateway", "gateway-key", "limit", "synthetic-live-id", "list"}) || in != nil || timeout != 30*time.Second {
		x.t.Fatal("fixed actual Client operation changed")
	}
	return gateway.Result{Stdout: x.output}, nil
}

type codexCompositionEnv struct {
	*modelAuthorityEnv
	opts      *CodexJobOptions
	deps      codexJobDependencies
	gateway   *codexJobRecordingGateway
	bootstrap *ExtensionBootstrap
	service   *Service
}

func codexCompositionFixture(t *testing.T, artifact codexprocess.LauncherArtifact) *codexCompositionEnv {
	t.Helper()
	e := newModelAuthorityEnv(t)
	s := &Service{Repo: SQLRepository{DB: e.db}, Enabled: true, Now: func() time.Time { return time.Unix(100, 0) }}
	path, pin := provisionJobTestProgram(t, e.dir, "ide-extensions-worker")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, err := NewExtensionBootstrap(s, e.db, &ExtensionWorkerOptions{Enabled: true, WorkerFile: f, WorkerSHA256: pin, CodeServerSHA256: strings.Repeat("0", 64)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := b.Close(); err != nil {
			t.Error(err)
		}
	})
	b.worker.lookup = func(name string) (ManagedHome, error) {
		if name != "u_alice" {
			return ManagedHome{}, ErrIdentity
		}
		return e.home, nil
	}
	// A private inert ELF byte fixture: never executed. The real production
	// executor must use a deployment-selected actual gateway CLI and manifest pin.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "inert-gateway-ELF")
	dst, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0500)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(dst, h), src)
	ce, de := src.Close(), dst.Close()
	if err != nil || ce != nil || de != nil {
		t.Fatal("ELF fixture copy", err, ce, de)
	}
	fd, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fd.Close() })
	g := &codexJobRecordingGateway{t: t, output: "fixture: no limit"}
	o := &CodexJobOptions{Enabled: true, DataDirectory: e.dir, ConfigDirectory: e.configDir, GatewayPublicURL: "https://gateway.example.com", PortalOrigin: "https://portal.example.com", GatewayFile: fd, GatewaySHA256: hex.EncodeToString(h.Sum(nil)), Artifact: artifact, Bootstrap: b}
	d := codexJobDependencies{euid: func() int { return 0 }, owner: func() (codexJobExecution, error) {
		return codexJobExecution{uint32(e.home.UID), uint32(e.home.GID), e.home.Path}, nil
	}, executor: func(f *os.File, x codexJobExecution) gateway.Executor {
		if f == nil || x.uid != uint32(e.home.UID) {
			t.Fatal("missing owned FD or identity")
		}
		return g
	}}
	return &codexCompositionEnv{e, o, d, g, b, s}
}
func TestCodexJobCompositionConcreteChainAndNoFalseReady(t *testing.T) {
	artifact := bridgeArtifact(t)
	for _, group := range []string{"codex", "all"} {
		t.Run(group, func(t *testing.T) {
			e := codexCompositionFixture(t, artifact)
			bootstrapExec(t, e.db, `UPDATE main.users SET ugroup='`+group+`'`)
			c, err := newCodexJobComposition(context.Background(), e.service, 1, e.opts, e.deps)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if e.gateway.calls != 1 || c.next.Bootstrap != e.bootstrap || e.service.Configurer != nil {
				t.Fatal("constructor authority/mutation")
			}
			both, ok := c.next.Next.(*GroupConfigurer)
			if !ok || both.DB != e.db {
				t.Fatal("not actual bound group")
			}
			cc, ok := both.Codex.(*CodexConfigurer)
			if !ok || cc.Factory == nil || cc.Codec == nil || cc.Artifact.Size() != artifact.Size() || cc.Models == nil {
				t.Fatal("missing real native producers")
			}
			if _, ok := both.Claude.(*ClaudeConfigurer); !ok {
				t.Fatal("all adapter omitted")
			}
			// The same actual private key derives the accepted AEAD; no new key or
			// caller verified boolean is supplied to either codec or model authority.
			plain, err := cc.Decrypt(string(e.modelAuthorityEnv.provisionJobEnvKeyCipher(t)))
			if err != nil || plain != "synthetic-private-own-key" {
				t.Fatal("same existing key decryptor", err)
			}
			var writes int
			e.bootstrap.worker.run = func(context.Context, *os.File, *os.File, *os.File, ManagedHome, extensionRequest) (ideextensions.InstallResult, error) {
				writes++
				return ideextensions.InstallResult{Protocol: "openwises-ide-extensions-v1", Complete: false}, nil
			}
			// Concrete installation says incomplete: a fully assembled native adapter
			// must still refuse, without invoking any actual native process or IDE row.
			err = c.ConfigureExisting(context.Background(), 1, "alice")
			if !errors.Is(err, ideextensions.ErrInstallPartial) || writes != 1 || e.gateway.calls != 2 || provisionCount(t, e.db, "ide_access") != 0 {
				t.Fatal("assembly became fake ready", err, writes, e.gateway.calls)
			}
			if err = c.Close(); err != nil {
				t.Fatal(err)
			}
			if err = c.Close(); err != nil {
				t.Fatal(err)
			}
			if err = c.ConfigureExisting(context.Background(), 1, "alice"); err == nil {
				t.Fatal("closed composition accepted")
			}
			if _, err = e.opts.GatewayFile.Stat(); err != nil {
				t.Fatal("borrowed gateway file was closed")
			}
			if err = e.db.Ping(); err != nil {
				t.Fatal("borrowed DB was closed")
			}
			for _, v := range []any{c, *c, e.opts, *e.opts} {
				for _, format := range []string{"%v", "%+v", "%#v"} {
					if strings.Contains(fmt.Sprintf(format, v), e.dir) {
						t.Fatal("private descriptor formatted")
					}
				}
				if _, err = json.Marshal(v); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
func (e *modelAuthorityEnv) provisionJobEnvKeyCipher(t *testing.T) []byte {
	t.Helper()
	var b []byte
	if err := e.db.QueryRow(`SELECT secret_enc FROM main.gateway_keys WHERE user_id=1`).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCodexJobCompositionRefusesMissingAuthorityBeforeWrites(t *testing.T) {
	artifact := bridgeArtifact(t)
	for _, kind := range []string{"nonroot", "missing-owner", "missing-bootstrap", "zero-artifact", "missing-gateway", "wrong-pin", "wrong-database", "no-responses", "no-quota", "wrong-current-user", "ineligible"} {
		t.Run(kind, func(t *testing.T) {
			e := codexCompositionFixture(t, artifact)
			switch kind {
			case "nonroot":
				e.deps.euid = func() int { return 1000 }
			case "missing-owner":
				e.deps.owner = func() (codexJobExecution, error) { return codexJobExecution{}, ErrProvisionJobPermission }
			case "missing-bootstrap":
				e.opts.Bootstrap = nil
			case "zero-artifact":
				e.opts.Artifact = codexprocess.LauncherArtifact{}
			case "missing-gateway":
				e.opts.GatewayFile = nil
			case "wrong-pin":
				e.opts.GatewaySHA256 = strings.Repeat("0", 64)
			case "wrong-database":
				e.opts.DataDirectory = e.configDir
			case "no-responses":
				e.prefs(t, map[string]any{"responses_verified": false})
			case "no-quota":
				e.gateway.output = "unverified"
			case "wrong-current-user":
				bootstrapExec(t, e.db, `UPDATE main.users SET ugroup='claude'`)
			case "ineligible":
				bootstrapExec(t, e.db, `UPDATE main.users SET status='suspended'`)
			}
			c, err := newCodexJobComposition(context.Background(), e.service, 1, e.opts, e.deps)
			if err == nil || c != nil || e.service.Configurer != nil || provisionCount(t, e.db, "ide_access") != 0 {
				t.Fatal("missing dependency became readiness", kind, err)
			}
			if _, err := os.Stat(filepath.Join(e.home.Path, ".codex")); !os.IsNotExist(err) {
				t.Fatal("constructor wrote customer configuration")
			}
		})
	}
}
func TestCodexJobCompositionOFFAndFixedExecutorGuards(t *testing.T) {
	c, err := NewCodexJobComposition(nil, nil, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(c.ConfigureExisting(context.Background(), 1, "alice"), ErrDisabled) {
		t.Fatal("OFF did I/O")
	}
	if c.Close() != nil {
		t.Fatal("OFF close")
	}
	x := &codexJobGatewayExecutor{}
	for _, argv := range [][]string{nil, {"owned-openwises-gateway", "gateway-key", "remove", "id", "list"}, {"owned-openwises-gateway", "gateway-key", "limit", "-option", "list"}} {
		if _, err := x.Exec(argv, nil, time.Second); err == nil {
			t.Fatal("invalid execution accepted")
		}
	}
	b := &codexJobOutput{}
	if _, err := b.Write(make([]byte, 65537)); err == nil || !b.overflow {
		t.Fatal("unbounded output")
	}
	// Exactly old13-field configuration remains byte-compatible and contains no
	// new command/model/approval fields. New composition is not yet wired to it.
	e := provisionJobFixture(t, false)
	raw, err := json.Marshal(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || len(m) != 13 {
		t.Fatal("old protocol expanded")
	}
}

func TestCodexJobCompositionCurrentEnabledAndTempBoundary(t *testing.T) {
	artifact := bridgeArtifact(t)
	for _, kind := range []string{"temp-before-construction", "temp-after-construction", "disabled-after-construction"} {
		t.Run(kind, func(t *testing.T) {
			e := codexCompositionFixture(t, artifact)
			if kind == "temp-before-construction" {
				bootstrapExec(t, e.db, `CREATE TEMP TABLE users(id INTEGER,username TEXT)`)
				c, err := newCodexJobComposition(context.Background(), e.service, 1, e.opts, e.deps)
				if err == nil || c != nil || e.gateway.calls != 0 {
					t.Fatal("TEMP source reached authority", err)
				}
				return
			}
			c, err := newCodexJobComposition(context.Background(), e.service, 1, e.opts, e.deps)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if kind == "temp-after-construction" {
				bootstrapExec(t, e.db, `CREATE TEMP TABLE users(id INTEGER,username TEXT)`)
			} else {
				e.service.Enabled = false
			}
			if err = c.ConfigureExisting(context.Background(), 1, "alice"); err == nil || e.gateway.calls != 1 || provisionCount(t, e.db, "ide_access") != 0 {
				t.Fatal("changed environment reached effects", err)
			}
		})
	}
}

func TestCodexJobCompositionRejectsSetIDGateway(t *testing.T) {
	e := codexCompositionFixture(t, bridgeArtifact(t))
	if err := syscall.Fchmod(int(e.opts.GatewayFile.Fd()), 04500); err != nil {
		t.Fatal(err)
	}
	c, err := newCodexJobComposition(context.Background(), e.service, 1, e.opts, e.deps)
	if err == nil || c != nil || e.gateway.calls != 0 {
		t.Fatal("set-ID executable reached model authority", err)
	}
}
