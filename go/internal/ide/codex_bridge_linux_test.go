//go:build linux

package ide

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"openwises/platform/internal/codexprocess"
	"openwises/platform/internal/gateway"
	"openwises/platform/internal/ideextensions"
)

// ---- service job: Codex authority bridge ----

type bridgeGatewayExec struct {
	t      *testing.T
	calls  int
	output string
	runAs  codexJobExecution
}

func (e *bridgeGatewayExec) Exec(argv []string, input *string, timeout time.Duration) (gateway.Result, error) {
	e.calls++
	if !reflect.DeepEqual(argv, []string{"owned-openwises-gateway", "gateway-key", "limit", "synthetic-live-id", "list"}) || input != nil || timeout != 30*time.Second {
		e.t.Fatalf("unexpected gateway argv %q", argv)
	}
	return gateway.Result{Stdout: e.output}, nil
}

var bridgeLauncherOnce struct {
	sync.Once
	path, sha string
}

// Real project launcher artifact (buildinfo-checked by codexprocess).
func bridgeLauncher(t *testing.T) codexprocess.LauncherArtifact {
	t.Helper()
	bridgeLauncherOnce.Do(func() {
		d, e := os.MkdirTemp("/tmp", "TestBridgeLauncher-")
		if e != nil {
			t.Fatal(e)
		}
		os.Chmod(d, 0755)
		bridgeLauncherOnce.path, bridgeLauncherOnce.sha = provisionJobTestProgram(t, d, "codex-scoped-launcher")
	})
	f, e := os.Open(bridgeLauncherOnce.path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	a, e := codexprocess.LoadLauncherArtifact(f, bridgeLauncherOnce.sha)
	if e != nil {
		t.Fatal(e)
	}
	return a
}

type bridgeFakes struct {
	exec       *bridgeGatewayExec
	launcherOK bool
	ownerUID   uint32
	configured func(*CodexConfigurer) error
	confCalls  int
}

func (f *bridgeFakes) install(t *testing.T, artifact codexprocess.LauncherArtifact) {
	t.Helper()
	prev := newServiceCodexDependencies
	t.Cleanup(func() { newServiceCodexDependencies = prev })
	newServiceCodexDependencies = func() serviceCodexDependencies {
		return serviceCodexDependencies{
			gatewayFile: func(path, digest string) (*os.File, error) {
				if path != "/synthetic/openwises-gateway" || digest != strings.Repeat("a", 64) {
					t.Fatal("gateway pin not from configuration")
				}
				return os.Open("/dev/null")
			},
			launcher: func(path, digest string) (codexprocess.LauncherArtifact, error) {
				if !f.launcherOK {
					return codexprocess.LauncherArtifact{}, codexprocess.ErrBinary
				}
				return artifact, nil
			},
			execOwner: func() (codexJobExecution, error) {
				return codexJobExecution{uid: f.ownerUID, gid: f.ownerUID, home: "/nonexistent"}, nil
			},
			executor: func(_ *os.File, x codexJobExecution) gateway.Executor {
				f.exec.runAs = x
				return f.exec
			},
			configure: func(ctx context.Context, c *CodexConfigurer, id int64, name string) error {
				f.confCalls++
				if id != 1 || name != "alice" {
					t.Fatal("bridge configured another account")
				}
				return f.configured(c)
			},
		}
	}
}

func bridgeWire(t *testing.T, e *serviceJobEnv) {
	t.Helper()
	e.cfg.CodexGatewayPath, e.cfg.CodexGatewaySHA256 = "/synthetic/openwises-gateway", strings.Repeat("a", 64)
	e.cfg.CodexLauncherPath, e.cfg.CodexLauncherSHA256 = "/synthetic/codex-scoped-launcher", strings.Repeat("b", 64)
	e.cfg.PortalOrigin = "https://portal.example.com"
	e.manifest(t)
}

// Plan with a Codex model and the encrypted server preference.
func bridgeProfile(t *testing.T, e *serviceJobEnv) {
	t.Helper()
	db := e.e.f.e.db
	bootstrapExec(t, db, `ALTER TABLE plans ADD COLUMN models TEXT;INSERT INTO plans(id,ssh_access,models)VALUES(1,1,'gpt-*');UPDATE users SET plan_id=1;CREATE TABLE kv_store(key TEXT PRIMARY KEY,value BLOB)`)
	raw, _ := json.Marshal(map[string]any{"schema": 1, "enabled": true, "model": "gpt-test", "responses_verified": true, "gateway_url": "https://gateway.example.com/v1"})
	crypto, err := readProvisionJobCrypto(e.e.f.e.configDir, e.e.f.e.home.UID)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := crypto.encrypt(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO kv_store VALUES('ide_codex_profile',?)`, blob); err != nil {
		t.Fatal(err)
	}
}

func bridgeAudit(t *testing.T, db *sql.DB) string {
	t.Helper()
	var d string
	if err := db.QueryRow(`SELECT detail FROM audit_log WHERE action='ide.codex.configure' ORDER BY id DESC LIMIT 1`).Scan(&d); err != nil {
		return ""
	}
	return d
}

func TestServiceJobCodexBridgeStart(t *testing.T) {
	for _, kind := range []string{"all-unwired", "codex-unwired-no-key", "all-launcher-refused", "all-owner-mismatch", "all-no-profile", "all-quota-spent", "all-configured", "all-configure-failed", "codex-configured"} {
		t.Run(kind, func(t *testing.T) {
			e := newServiceJobEnv(t)
			db := e.e.f.e.db
			group := strings.SplitN(kind, "-", 2)[0]
			bootstrapExec(t, db, `UPDATE users SET ugroup='`+group+`'`)
			fakes := &bridgeFakes{exec: &bridgeGatewayExec{t: t, output: "fixture: no limit"}, launcherOK: true, ownerUID: uint32(e.e.f.e.home.UID)}
			fakes.configured = func(c *CodexConfigurer) error {
				scope, err := c.Models(context.Background(), 1)
				if err != nil || scope.Model != "gpt-test" || c.Codec == nil || c.Factory == nil || c.Decrypt == nil || c.Artifact.Size() == 0 ||
					c.GatewayPublicURL != "https://gateway.example.com" || c.PortalOrigin != "https://portal.example.com" || c.WorkspaceGatewayURL != e.cfg.WorkspaceGatewayURL {
					t.Fatal("bridge did not assemble the real authority", err)
				}
				own, err := c.Decrypt(string(mustGatewaySecret(t, db)))
				if err != nil || own != "synthetic-private-own-key" {
					t.Fatal("own key not the account's own", err)
				}
				return nil
			}
			wired := !strings.HasSuffix(kind, "unwired") && !strings.HasSuffix(kind, "no-key")
			if kind == "codex-configured" {
				e.cfg.WorkspaceGatewayURL = "http://172.17.0.1:3426"
			}
			if wired {
				bridgeWire(t, e)
				fakes.install(t, bridgeLauncher(t))
			}
			want := CodexOutcomeConfigured
			switch kind {
			case "all-unwired":
				want = CodexOutcomeNotConfigured
			case "codex-unwired-no-key":
				want = CodexOutcomeNotConfigured
				if err := os.Remove(filepath.Join(e.e.f.e.configDir, "master.key")); err != nil {
					t.Fatal(err)
				}
			case "all-launcher-refused":
				fakes.launcherOK = false
				want = CodexOutcomeUnavailable
			case "all-owner-mismatch":
				fakes.ownerUID = 0
				want = CodexOutcomeUnavailable
			case "all-no-profile":
				want = CodexOutcomeNotReady
			case "all-quota-spent":
				bridgeProfile(t, e)
				fakes.exec.output = "Key synthetic-live-id\nWindow per day\nTokens 100 used of 100, 0 left\nCost $0.01 used of $1.00, $0.99 left\nState open"
				want = CodexOutcomeNotReady
			case "all-configure-failed":
				bridgeProfile(t, e)
				fakes.configured = func(*CodexConfigurer) error { return ErrConfiguration }
				want = CodexOutcomeUnavailable
			default:
				bridgeProfile(t, e)
			}
			r, err := runServiceJob(context.Background(), e.path, 1, "alice", "admin", "start", e.authorize, e.deps)
			if err != nil || r.ObservedState() != "active" || !reflect.DeepEqual(e.runner.calls, []string{"enable", "start", "is-active"}) {
				t.Fatal("optional Codex stopped a permitted start", kind, r, err, e.runner.calls)
			}
			if r.CodexOutcome() != want || !bridgeAuditMatches(bridgeAudit(t, db), want) {
				t.Fatal("codex outcome", kind, r.CodexOutcome(), bridgeAudit(t, db))
			}
			settings, serr := os.ReadFile(filepath.Join(e.e.f.e.home.Path, ".claude", "settings.json"))
			if group == "all" && (serr != nil || !strings.Contains(string(settings), "synthetic-private-own-key")) {
				t.Fatal("all account lost its mandatory Claude write", serr)
			}
			if group == "codex" && serr == nil {
				t.Fatal("codex account received Claude settings")
			}
			if want == CodexOutcomeConfigured && (fakes.confCalls != 1 || fakes.exec.calls == 0 || fakes.exec.runAs.uid != uint32(e.e.f.e.home.UID)) {
				t.Fatal("usage not read as the non-root owner", fakes.confCalls, fakes.exec.calls, fakes.exec.runAs)
			}
			if (kind == "all-no-profile" || kind == "all-launcher-refused" || kind == "all-owner-mismatch") && fakes.confCalls != 0 {
				t.Fatal("configure ran without authority")
			}
			if strings.Contains(bridgeAudit(t, db), "synthetic") {
				t.Fatal("credential in audit")
			}
		})
	}
}

func mustGatewaySecret(t *testing.T, db *sql.DB) []byte {
	t.Helper()
	var b []byte
	if err := db.QueryRow(`SELECT secret_enc FROM gateway_keys WHERE user_id=1`).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestServiceJobCodexBridgeRefusals(t *testing.T) {
	for _, kind := range []string{"all-no-master-key", "unknown-group", "all-expired", "codex-no-gateway-url"} {
		t.Run(kind, func(t *testing.T) {
			e := newServiceJobEnv(t)
			db := e.e.f.e.db
			switch kind {
			case "all-no-master-key":
				bootstrapExec(t, db, `UPDATE users SET ugroup='all'`)
				if err := os.Remove(filepath.Join(e.e.f.e.configDir, "master.key")); err != nil {
					t.Fatal(err)
				}
			case "unknown-group":
				bootstrapExec(t, db, `UPDATE users SET ugroup='other'`)
			case "all-expired":
				bootstrapExec(t, db, `UPDATE users SET ugroup='all',expires_at=1`)
			case "codex-no-gateway-url":
				bootstrapExec(t, db, `UPDATE users SET ugroup='codex'`)
				e.cfg.GatewayPublicURL = ""
				e.manifest(t)
			}
			r, err := runServiceJob(context.Background(), e.path, 1, "alice", "admin", "start", e.authorize, e.deps)
			if err == nil || r.Attempted() || len(e.runner.calls) != 0 || r.CodexOutcome() != "" {
				t.Fatal("refusal became effect", kind, r, err, e.runner.calls)
			}
			if bridgeAudit(t, db) != "" {
				t.Fatal("refused start audited a Codex attempt")
			}
		})
	}
}

func TestServiceJobConfigCodexShape(t *testing.T) {
	base := ServiceJobConfiguration{Protocol: ServiceJobProtocol, Enabled: true, ConfigDirectory: "/srv/config", IDEEnabled: true, GatewayPublicURL: "https://gateway.example.com"}
	raw, err := serviceJobConfigBytes(base)
	if err != nil || strings.Contains(string(raw), "codex") || strings.Contains(string(raw), "portal") {
		t.Fatal("v1 manifest bytes changed (deployed digests)", string(raw))
	}
	if _, err = decodeServiceJob(raw); err != nil {
		t.Fatal(err)
	}
	full := base
	full.CodexGatewayPath, full.CodexGatewaySHA256 = "/usr/local/bin/openwises-gateway", strings.Repeat("a", 64)
	full.CodexLauncherPath, full.CodexLauncherSHA256 = "/usr/local/lib/openwises/jobs/codex-scoped-launcher-x", strings.Repeat("b", 64)
	full.PortalOrigin = "https://api.example.com"
	raw, _ = serviceJobConfigBytes(full)
	if got, err := decodeServiceJob(raw); err != nil || got != full || !got.codexWired() {
		t.Fatal("complete Codex section refused", err)
	}
	ws := full
	ws.WorkspaceGatewayURL = "http://172.17.0.1:3426"
	raw, _ = serviceJobConfigBytes(ws)
	if got, err := decodeServiceJob(raw); err != nil || got != ws {
		t.Fatal("workspace URL + Codex section refused", err)
	}
	wsOnly := base
	wsOnly.WorkspaceGatewayURL = "http://172.17.0.1:3426"
	raw, _ = serviceJobConfigBytes(wsOnly)
	if got, err := decodeServiceJob(raw); err != nil || got != wsOnly || got.codexWired() {
		t.Fatal("workspace URL alone refused", err)
	}
	for name, mut := range map[string]func(*ServiceJobConfiguration){
		"ws-partial-codex": func(c *ServiceJobConfiguration) {
			c.WorkspaceGatewayURL = "http://172.17.0.1:3426"
			c.PortalOrigin = ""
		},
		"ws-public-ip":    func(c *ServiceJobConfiguration) { c.WorkspaceGatewayURL = "http://8.8.8.8:3426" },
		"partial":         func(c *ServiceJobConfiguration) { c.CodexLauncherPath = "" },
		"relative":        func(c *ServiceJobConfiguration) { c.CodexGatewayPath = "openwises-gateway" },
		"short-sha":       func(c *ServiceJobConfiguration) { c.CodexLauncherSHA256 = "abc" },
		"http-portal":     func(c *ServiceJobConfiguration) { c.PortalOrigin = "http://api.example.com" },
		"portal-path":     func(c *ServiceJobConfiguration) { c.PortalOrigin = "https://api.example.com/portal" },
		"no-gateway":      func(c *ServiceJobConfiguration) { c.GatewayPublicURL = "" },
		"portal-userinfo": func(c *ServiceJobConfiguration) { c.PortalOrigin = "https://u:p@api.example.com" },
	} {
		c := full
		mut(&c)
		raw, _ := serviceJobConfigBytes(c)
		if _, err := decodeServiceJob(raw); err == nil {
			t.Fatal("bad Codex section accepted", name)
		}
	}
}

// ---- provision job: all / codex accounts ----

func TestProvisionJobAllAndCodexGroups(t *testing.T) {
	for _, group := range []string{"all", "codex"} {
		t.Run(group, func(t *testing.T) {
			e := provisionJobFixture(t, true)
			bootstrapExec(t, e.db, `UPDATE users SET ugroup='`+group+`'`)
			e.deps.provision = func(ctx context.Context, p *Provisioner, id int64, actor string) (Provisioned, error) {
				wrapper, ok := p.Service.Configurer.(*BootstrapConfigurer)
				if !ok {
					t.Fatal("missing bootstrap wrapper")
				}
				g, ok := wrapper.Next.(*GroupConfigurer)
				if !ok || g.Codex != (codexAtStart{}) {
					t.Fatal("Codex half is not the explicit start-time deferral")
				}
				if _, isClaude := g.Claude.(*ClaudeConfigurer); isClaude != (group == "all") {
					t.Fatal("Claude writer presence wrong for group", group)
				}
				wrapper.Bootstrap.worker.run = func(_ context.Context, worker, codex, startup *os.File, h ManagedHome, r extensionRequest) (ideextensions.InstallResult, error) {
					e.worker++
					return ideextensions.InstallResult{Protocol: r.Protocol, Complete: true}, nil
				}
				p.Seed.run = func(context.Context, *os.File, string, ManagedHome) error { e.seed++; return nil }
				return p.Provision(ctx, id, actor)
			}
			out, err := runProvisionJob(context.Background(), e.config, 1, "admin", e.deps)
			if err != nil || !out.Provisioned().Stored() || out.Provisioned().Port() != 19001 || e.worker != 1 {
				t.Fatal("all/codex provisioning refused", out, err)
			}
			_, serr := os.ReadFile(filepath.Join(e.home.Path, ".claude", "settings.json"))
			if (group == "all") != (serr == nil) {
				t.Fatal("Claude settings presence wrong", group, serr)
			}
		})
	}
	t.Run("unknown-group", func(t *testing.T) {
		e := provisionJobFixture(t, false)
		bootstrapExec(t, e.db, `UPDATE users SET ugroup='other'`)
		out, err := runProvisionJob(context.Background(), e.config, 1, "admin", e.deps)
		if err == nil || out.Attempted() || provisionCount(t, e.db, "ide_access") != 0 {
			t.Fatal("unknown group provisioned", out, err)
		}
	})
}

// ---- extensions job: --claude-config ----

type claudeConfigEnv struct {
	*provisionJobEnv
	cfg  ExtensionJobConfiguration
	path string
	deps extensionClaudeDependencies
}

func newClaudeConfigEnv(t *testing.T) *claudeConfigEnv {
	t.Helper()
	e := provisionJobFixture(t, false)
	bootstrapExec(t, e.db, `INSERT INTO ide_access VALUES(1,19001,'h',NULL,0,10)`)
	c := &claudeConfigEnv{provisionJobEnv: e}
	c.cfg = ExtensionJobConfiguration{Enabled: true, WorkerPath: "/synthetic/worker", WorkerSHA256: strings.Repeat("2", 64), CodeServerSHA256: strings.Repeat("0", 64), ConfigDirectory: e.configDir, GatewayPublicURL: "https://gateway.example.com"}
	c.path = extensionJobConfigFile(t, e.dir, e.home.UID, c.cfg)
	c.deps = extensionClaudeDependencies{rootDir: e.deps.root, euid: func() int { return 0 }, owner: func() (int, error) { return e.home.UID, nil }, now: func() time.Time { return time.Unix(100, 0) }, lookup: e.deps.lookup}
	return c
}

func TestExtensionJobClaudeConfig(t *testing.T) {
	for _, group := range []string{"claude", "all"} {
		t.Run(group, func(t *testing.T) {
			c := newClaudeConfigEnv(t)
			bootstrapExec(t, c.db, `UPDATE users SET ugroup='`+group+`'`)
			if err := runExtensionClaudeConfig(context.Background(), c.path, 1, c.deps); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(c.home.Path, ".claude", "settings.json"))
			if err != nil || !strings.Contains(string(raw), "synthetic-private-own-key") || !strings.Contains(string(raw), "https://gateway.example.com") {
				t.Fatal("own key/gateway not written", err)
			}
		})
	}
	t.Run("workspace-url", func(t *testing.T) {
		c := newClaudeConfigEnv(t)
		cfg := c.cfg
		cfg.WorkspaceGatewayURL = "http://172.17.0.1:3426"
		path := extensionJobConfigFile(t, c.dir, c.home.UID, cfg)
		if err := runExtensionClaudeConfig(context.Background(), path, 1, c.deps); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(c.home.Path, ".claude", "settings.json"))
		if err != nil || !strings.Contains(string(raw), "http://172.17.0.1:3426") || strings.Contains(string(raw), "gateway.example.com") {
			t.Fatal("workspace proxy address not used", err)
		}
	})
	t.Run("workspace-url-without-claude-section", func(t *testing.T) {
		raw := []byte(`{"protocol":"` + extensionJobProtocol + `","enabled":true,"worker_path":"/w","worker_sha256":"` + strings.Repeat("2", 64) + `","code_server_sha256":"` + strings.Repeat("0", 64) + `","startup_sha256":"","workspace_gateway_url":"http://172.17.0.1:3426"}`)
		if _, err := decodeExtensionJob(raw); err == nil {
			t.Fatal("workspace URL without Claude section accepted")
		}
	})
	for _, kind := range []string{"codex-group", "nonroot", "no-claude-fields", "disabled", "expired", "no-ide", "no-master-key"} {
		t.Run("refuse-"+kind, func(t *testing.T) {
			c := newClaudeConfigEnv(t)
			path := c.path
			switch kind {
			case "codex-group":
				bootstrapExec(t, c.db, `UPDATE users SET ugroup='codex'`)
			case "nonroot":
				c.deps.euid = func() int { return 1000 }
			case "no-claude-fields":
				cfg := c.cfg
				cfg.ConfigDirectory, cfg.GatewayPublicURL = "", ""
				path = extensionJobConfigFile(t, c.dir, c.home.UID, cfg)
			case "disabled":
				cfg := c.cfg
				cfg.Enabled = false
				path = extensionJobConfigFile(t, c.dir, c.home.UID, cfg)
			case "expired":
				bootstrapExec(t, c.db, `UPDATE users SET expires_at=1`)
			case "no-ide":
				bootstrapExec(t, c.db, `DELETE FROM ide_access`)
			case "no-master-key":
				if err := os.Remove(filepath.Join(c.configDir, "master.key")); err != nil {
					t.Fatal(err)
				}
			}
			if err := runExtensionClaudeConfig(context.Background(), path, 1, c.deps); err == nil {
				t.Fatal("refusal became a write", kind)
			}
			if _, err := os.Stat(filepath.Join(c.home.Path, ".claude", "settings.json")); err == nil {
				t.Fatal("settings written on refusal", kind)
			}
		})
	}
	t.Run("half-section-rejected", func(t *testing.T) {
		raw := []byte(`{"protocol":"` + extensionJobProtocol + `","enabled":true,"worker_path":"/w","worker_sha256":"` + strings.Repeat("2", 64) + `","code_server_sha256":"` + strings.Repeat("0", 64) + `","startup_sha256":"","config_directory":"/c"}`)
		if _, err := decodeExtensionJob(raw); err == nil {
			t.Fatal("config_directory without gateway_public_url accepted")
		}
		raw = []byte(`{"protocol":"` + extensionJobProtocol + `","enabled":true,"worker_path":"/w","worker_sha256":"` + strings.Repeat("2", 64) + `","code_server_sha256":"` + strings.Repeat("0", 64) + `","startup_sha256":"","config_directory":"/c","gateway_public_url":"http://g"}`)
		if _, err := decodeExtensionJob(raw); err == nil {
			t.Fatal("non-https gateway accepted")
		}
	})
}

func TestExtensionSchedulerConfigureClaudeArgv(t *testing.T) {
	c := newClaudeConfigEnv(t)
	job, sha := extensionJobBuild(t, "ide-extensions-job")
	var got []string
	fail := false
	runner := extensionScheduleRun(func(_ context.Context, program string, args ...string) ([]byte, error) {
		got = append([]string{program}, args...)
		if fail {
			return nil, errors.New("exit status 1")
		}
		return []byte(`{"configured":true}`), nil
	})
	s, err := NewExtensionsScheduler(&Service{Repo: SQLRepository{DB: c.db}, Enabled: true, Now: func() time.Time { return time.Unix(100, 0) }}, c.db, &ExtensionScheduleOptions{Enabled: true, JobPath: job, JobSHA256: sha, ConfigPath: c.path, Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	s.uid = func() int { return c.home.UID }
	if err = s.ConfigureClaude(context.Background(), 1, "alice"); err != nil {
		t.Fatal(err)
	}
	want := []string{"/usr/bin/sudo", "-n", job, "--server-config", c.path, "--user-id", "1", "--claude-config"}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("argv", got)
	}
	fail = true
	if err = s.ConfigureClaude(context.Background(), 1, "alice"); !errors.Is(err, ErrExtensionClaudeConfig) {
		t.Fatal("job failure hidden", err)
	}
	got = nil
	if err = s.ConfigureClaude(context.Background(), 1, "mallory"); err == nil || got != nil {
		t.Fatal("other username reached the job")
	}
	off, _ := NewExtensionsScheduler(nil, nil, nil)
	if err = off.ConfigureClaude(context.Background(), 1, "alice"); !errors.Is(err, ErrDisabled) {
		t.Fatal("unwired scheduler did not refuse")
	}
}

func bridgeAuditMatches(got, want string) bool {
	if got == want+"; no credentials logged" {
		return true
	}
	return want == CodexOutcomeUnavailable && strings.HasPrefix(got, want+" at ") && strings.HasSuffix(got, "; no credentials logged")
}
