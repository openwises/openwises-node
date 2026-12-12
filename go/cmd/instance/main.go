// Command instance is the Go instance (Sharer-side) web service, the
// replacement for `uvicorn app.web:app` (platform/systemd/api-platform.service).
//
// Configuration is the same PLATFORM_* environment the Python unit loads
// from its EnvironmentFile (PLATFORM_DATA_DIR, PLATFORM_CONFIG_DIR,
// PLATFORM_BASE_URL, ...); flags cover what uvicorn and the working
// directory provided. It opens the existing platform.db in place and
// never creates or migrates it: run the Python installer/initialization
// first.
//
// Slice 1 served /, /login, /healthz, /lang/{code}, /logout,
// /portal/login (GET/POST), /portal, /portal/billing, the portal OAuth
// start/callback and /static; the later slices added the account, admin,
// IDE, recovery, misc and ops pages (see deploy/instance-web/SWAP.md for what
// is still on the fallback). Every other route goes to -fallback (the
// Python service on another port during the migration; it shares the
// session cookie and database) or gets the Python-style 404.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/instanceide"
	"openwises/platform/internal/instanceweb"
	"openwises/platform/internal/nodeapi"
	"openwises/platform/internal/ops"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// loadEnvFile applies a systemd EnvironmentFile (KEY=VALUE lines,
// comments, optional quotes) without overriding variables already set.
func loadEnvFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
	return sc.Err()
}

func run() error {
	host := flag.String("host", "127.0.0.1", "listen address (uvicorn --host)")
	port := flag.Int("port", 8100, "listen port (uvicorn --port)")
	platformDir := flag.String("platform-dir", ".", "platform/ directory of the installed release (static assets, version.py)")
	envFile := flag.String("env-file", "", "optional EnvironmentFile to load (.env); existing variables win")
	fallback := flag.String("fallback", "", "base URL of the Python instance for routes not yet ported, e.g. http://127.0.0.1:8101")
	modproxyAddr := flag.String("desktop-modproxy-addr", "", "host:port of the moderation listener for desktop resources (default: 127.0.0.1:$PLATFORM_DESKTOP_MODPROXY_PORT, as Python)")
	noGateway := flag.Bool("no-gateway", false, "leave the gateway CLI seams unwired (pages show gateway unavailable)")
	noIDE := flag.Bool("no-ide", false, "leave Root's IDE/runtime seams unwired (IDE actions fail closed)")
	expiring := flag.Bool("expiring-notices", false, "send expiring-plan reminder mail (enforce._expiring_notices). Default off: no mail pass at all, also none at startup; turn on only once no Python enforce runner does it")
	publicOffersFile := flag.String("public-offers-file", "", "issue #8: where to write the public seat-plan snapshot the instance agent reports to the centre (default <PLATFORM_DATA_DIR>/public-offers.json; \"off\" disables)")
	publicOffersEvery := flag.Duration("public-offers-interval", instanceweb.DefaultPublicOffersInterval, "issue #8: public seat-plan snapshot rewrite interval (also rewritten right after an admin plan/offer/display change)")
	seatRetention := flag.String("seat-retention", instanceweb.SeatRetentionOn, "seat expiry day 30 (with -enforce-cutoff): \"on\" deletes the workspace files and Linux account of a main-site seat user 30 days after expiry (through the ops worker's delete action, which re-checks the rule), \"dry-run\" only logs what it would delete, \"off\" does nothing")
	platformCheckout := flag.String("platform-checkout", instanceweb.PlatformCheckoutAuto, "issue #39: seat checkout route: \"auto\" sends buyers of public plans to the platform (centre) checkout while the instance agent reports it available, else this instance's own merchant checkout; \"off\" always uses the merchant checkout")
	platformOrdersDir := flag.String("platform-orders-dir", "", "issue #39: hand-off directory shared with the instance agent (agent config orders_dir): checkout.json and paid centre orders (default <PLATFORM_DATA_DIR>/platform-orders; \"off\" disables platform checkout and order delivery)")
	ownerAPIAddr := flag.String("owner-api-addr", "", "node 1.0.15 owner API for OpenWises Desktop on the same machine (owner-api-spec.md), e.g. 127.0.0.1:8768 (default $OPENWISES_OWNER_API_ADDR; empty: off). Never put it in the tunnel ingress")
	ownerKeyFile := flag.String("owner-key-file", "", "owner API secret (0600, written by the host script; default $OW_OWNER_KEY_FILE, else /etc/openwises/owner-api.key); the API refuses every call while it is missing")
	platformOrdersEvery := flag.Duration("platform-orders-interval", instanceweb.DefaultPlatformOrdersInterval, "issue #39: how often paid centre orders in the hand-off directory are applied")
	expiringEvery := flag.Duration("expiring-interval", instanceweb.DefaultExpiringInterval, "expiring-notice pass interval (Python enforce --loop: 60s)")
	cutoff := flag.Bool("enforce-cutoff", false, "run the Go port of enforce.check_all every -cutoff-interval: expire_due, reassert_removed, check_gateway_keys (key repair / stray removal), hooks.deliver_due, snapshot_usage, plus the expiring notices when -expiring-notices is on. The SSH lock needs an existing root context or -ops-worker. Default off: leave on only when no Python enforce runner (timer or --loop) runs")
	cutoffEvery := flag.Duration("cutoff-interval", instanceweb.DefaultExpiringInterval, "cutoff pass interval (Python enforce --loop: 60s)")
	schemaFlag := flag.String("schema", envOr("OPENWISES_WEB_SCHEMA", string(instanceweb.SchemaVerify)), "verify: no DDL at all, refuse to start on a missing core object, feature tables absent = feature on the fallback (default); lazy: Python behaviour")
	opsWorker := flag.String("ops-worker", "", "absolute path of the pinned ops-account worker (Root cmd/ops-account-worker); run via sudo -n for account lock/unlock/create/key install. Empty (default): off, RC1 behaviour")
	opsWorkerSHA := flag.String("ops-worker-sha256", "", "required with -ops-worker: sha256 of the worker binary, verified before every exec")
	opsWorkerTimeout := flag.Duration("ops-worker-timeout", 100*time.Second, "per-call worker timeout")
	preflightOnly := flag.Bool("preflight", false, "check settings, secrets, database and schema, then exit (0 ok, 1 failed); changes nothing")
	codexModels := flag.Bool("codex-model-authority", false, "RC4: take the Codex model scope for /portal/ide/codex/prepare and ai/status from Root's CodexModelAuthority over this service's own gateway client (needs the gateway). Default off: RC3 behaviour")
	codexJob := flag.Bool("codex-job", false, "RC4: configure Codex through Root's CodexJobComposition (needs euid 0 with SUDO_UID; every artifact below pinned). Default off: RC3 behaviour")
	codexGatewayBin := flag.String("codex-gateway-bin", "", "with -codex-job: absolute path of the native gateway binary (never a manifest command)")
	codexGatewaySHA := flag.String("codex-gateway-sha256", "", "with -codex-job: sha256 of -codex-gateway-bin")
	codexLauncher := flag.String("codex-launcher", "", "with -codex-job: absolute path of the project LauncherArtifact manifest")
	codexLauncherSHA := flag.String("codex-launcher-sha256", "", "with -codex-job: sha256 of -codex-launcher")
	codexExtWorker := flag.String("codex-ext-worker", "", "with -codex-job: absolute path of the extension worker")
	codexExtWorkerSHA := flag.String("codex-ext-worker-sha256", "", "with -codex-job: sha256 of -codex-ext-worker")
	codexExtStartup := flag.String("codex-ext-startup", "", "with -codex-job: absolute path of the extension startup helper")
	codexExtStartupSHA := flag.String("codex-ext-startup-sha256", "", "with -codex-job: sha256 of -codex-ext-startup")
	codeServerSHA := flag.String("code-server-sha256", "", "with -codex-job: expected code-server sha256")
	resetJob := flag.String("ide-reset-job", "", "RC4: absolute path of Root's pinned ide-password-reset-job; admin IDE reset goes through it with a per-call session/CSRF authorizer. Empty (default): RC3 behaviour")
	resetJobSHA := flag.String("ide-reset-job-sha256", "", "required with -ide-reset-job: sha256 of the job binary")
	resetConfig := flag.String("ide-reset-config", "", "with -ide-reset-job: absolute path of the job configuration")
	ownPWJob := flag.String("ide-own-password-job", "", "RC7: absolute path of Root's pinned ide-own-password-job; POST /portal/ide/password goes through it with a per-call portal session/CSRF/account-password authorizer. Empty (default): RC6 behaviour")
	ownPWJobSHA := flag.String("ide-own-password-job-sha256", "", "required with -ide-own-password-job: sha256 of the job binary")
	ownPWConfig := flag.String("ide-own-password-config", "", "with -ide-own-password-job: absolute path of the job configuration")
	svcJob := flag.String("ide-service-job", "", "RC7: absolute path of Root's pinned ide-service-job; the admin ide_start/ide_stop actions go through it with a per-call admin session/CSRF authorizer. Empty (default): RC6 behaviour")
	svcJobSHA := flag.String("ide-service-job-sha256", "", "required with -ide-service-job: sha256 of the job binary")
	svcConfig := flag.String("ide-service-config", "", "with -ide-service-job: absolute path of the job configuration")
	provJob := flag.String("ide-provision-job", "", "absolute path of the pinned ide-provision-job; admin ide_provision and activation provisioning go through it. Empty (default): unavailable")
	provJobSHA := flag.String("ide-provision-job-sha256", "", "required with -ide-provision-job: sha256 of the job binary")
	provConfig := flag.String("ide-provision-config", "", "with -ide-provision-job: absolute path of the job configuration")
	extJob := flag.String("ide-extensions-job", "", "absolute path of the pinned ide-extensions-job; portal Claude setup and the default extension install go through it. Empty (default): unavailable")
	extJobSHA := flag.String("ide-extensions-job-sha256", "", "required with -ide-extensions-job: sha256 of the job binary")
	filesJob := flag.String("ide-files-job", "", "absolute path of Root's pinned ide-workspace-files-job; turns on the portal 「文件」 page. Empty (default): page off")
	filesJobSHA := flag.String("ide-files-job-sha256", "", "required with -ide-files-job: sha256 of the job binary")
	extConfig := flag.String("ide-extensions-config", "", "with -ide-extensions-job: absolute path of the job configuration")

	updateScript := flag.String("update-apply-script", "", "absolute path of the pinned scripts/apply-update.sh for POST /admin/update/apply (run by /bin/bash with this service's privileges; its restart uses the existing PLATFORM_RESTART_CMD / sudo -n rule). Empty (default): apply fails closed with Python's missing-script message")
	updateScriptSHA := flag.String("update-apply-script-sha256", "", "required with -update-apply-script: sha256 of the script, verified at startup and before every run")
	distExpire := flag.Bool("dist-expire-check", false, "one-shot for a systemd timer (Python `app.admin dist-expire-check`, distribute.check_expiry): tear down every active distribution past its expiry, mark it expired, print \"处理 N 个到期\" and exit (2 when PLATFORM_DISTRIBUTE is off, 1 on a database error). Never listens; no gateway, IDE or ops worker is wired. Default off")
	updateCheck := flag.Bool("update-check", false, "one-shot for a systemd timer (Python `app.admin update-check`, update.run_scheduled): check the release feed once, remind on a new version and auto-apply as the update_auto_check / update_auto_apply / update_notify_email settings say, print the JSON result and exit. Never listens, never restarts: an automatic apply is cold (staged restart, admin banner). Default off")
	adminsList := flag.Bool("admins", false, "one-shot (server terminal, as the service account): list the administrators (id, name, status, must_change) and exit. Replaces `python -m app.admin admins`")
	adminReset := flag.String("admin-reset", "", "one-shot (server terminal, as the service account): reset the password of the named administrator and exit. Reads the new password from stdin (prompted twice without echo on a terminal); an empty answer or empty stdin generates a temporary password that is printed once. A change is forced at the next sign-in; other sessions of that administrator end; a disabled account stays disabled. Replaces `python -m app.admin admins-reset NAME`")
	workspaceEnable := flag.Bool("workspace-enable", false, "one-shot (installer, as the service account): turn cloud workspaces on (kv workspace_enabled, audited) and allow desktop connections for this site when they are configured, then exit")
	turnstileOff := flag.Bool("turnstile-disable", false, "one-shot (server terminal, as the service account): turn Turnstile off when a bad key blocks sign-in, and exit. Replaces `python -m app.admin turnstile-disable`")
	featureRecheck := flag.Duration("feature-recheck", 5*time.Minute, "schema mode verify: read-only re-check of the lazily created feature tables (IM, registration, desktop, OAuth) so Go takes a feature over from the fallback once Python has created them; also on SIGHUP. 0: SIGHUP only")
	proofAgentDir := flag.String("instance-proof-agent-dir", "", "absolute state directory of this instance's agent (config.json + credentials.json): serve the node reachability proof and visitor health the centre checks before publishing (the routes the retired Python pilot web registered). Empty (default): not served")
	showVersion := flag.Bool("version", false, "print the source revision and exit")
	requireEnv := flag.String("require-env", strings.Join(instanceweb.DefaultRequiredEnv, ","), "comma-separated PLATFORM_* settings that must be set")
	relaysFile := flag.String("relays-file", "", "route relays assigned to this node (JSON from the centre node document; default $PLATFORM_RELAYS_FILE, also from -env-file); empty or no relays: off")
	flag.Parse()
	if *showVersion {
		fmt.Println(SourceRevision())
		return nil
	}

	if *envFile != "" {
		if err := loadEnvFile(*envFile); err != nil {
			return fmt.Errorf("env file: %w", err)
		}
	}
	home, _ := os.UserHomeDir()
	settings, err := instanceweb.LoadSettings(nil, home)
	if err != nil {
		return err
	}
	mode, err := instanceweb.ParseSchemaMode(*schemaFlag)
	if err != nil {
		return err
	}
	settings.SchemaMode = mode
	var required []string
	for _, k := range strings.Split(*requireEnv, ",") {
		if k = strings.TrimSpace(k); k != "" {
			required = append(required, k)
		}
	}
	if err := instanceweb.Preflight(context.Background(), settings, required, mode); err != nil {
		return err
	}
	if *preflightOnly {
		feats := "all (lazy mode)"
		if mode == instanceweb.SchemaVerify {
			got, err := instanceweb.ProbeFeatures(context.Background(), settings.DBPath())
			if err != nil {
				return err
			}
			var parts []string
			for _, f := range instanceweb.Features {
				where := "go"
				if !got[f] {
					where = "fallback"
				}
				parts = append(parts, string(f)+"="+where)
			}
			feats = strings.Join(parts, " ")
		}
		log.Printf("instance: preflight ok (revision %s, schema mode %s, db %s, features %s)", SourceRevision(), mode, settings.DBPath(), feats)
		return nil
	}
	if fi, err := os.Stat(settings.DBPath()); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s not found: the Go service opens the existing database in place and never creates it", settings.DBPath())
	}
	// The node's own tables (market_plans, market_seats, market_nonces):
	// no Python release creates them and verify mode runs no DDL later.
	if created, err := instanceweb.EnsureNodeTables(context.Background(), settings.DBPath()); err != nil {
		return err
	} else if len(created) > 0 {
		log.Printf("instance: created node tables %s", strings.Join(created, ", "))
	}
	appDir := filepath.Join(*platformDir, "app")
	version, err := instanceweb.ReadUIVersion(filepath.Join(appDir, "version.py"))
	if err != nil {
		return err
	}
	opts := instanceweb.Options{Settings: settings, UIVersion: version, StaticDir: filepath.Join(appDir, "static")}
	if *fallback != "" {
		u, err := url.Parse(*fallback)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("bad -fallback %q", *fallback)
		}
		opts.Fallback = instanceweb.FallbackProxy(u)
	}
	app, err := instanceweb.New(opts)
	if err != nil {
		return err
	}
	defer app.Store.Close()
	if err := app.MigrateMailNames(context.Background()); err != nil {
		log.Printf("instance: mail settings rename skipped: %v", err)
	}
	// Node hostname move: per-origin state follows the node to its new name.
	instanceweb.CarryHostMove(context.Background(), app)
	carryIDEConfigs(settings.BaseURL, svcConfig, provConfig, extConfig)
	if *workspaceEnable {
		if err := instanceweb.AdminCLIWorkspaceEnable(context.Background(), app); err != nil {
			return err
		}
		fmt.Println("Cloud workspaces turned on.")
		return nil
	}
	if *adminsList || *adminReset != "" || *turnstileOff {
		return runAdminCLI(context.Background(), app, *adminsList, *adminReset, *turnstileOff, os.Stdin, os.Stdout, os.Stderr)
	}
	if *distExpire {
		if *updateCheck {
			return fmt.Errorf("use one of -update-check, -dist-expire-check at a time")
		}
		// Only the store and the distribution teardown's GitHub client are
		// used (the Python CLI imports distribute.py alone).
		code := instanceweb.OpsDistExpireCheckCLI(context.Background(), app, os.Stdout, os.Stderr)
		app.Store.Close()
		os.Exit(code)
	}
	if *updateCheck {
		// Only the update channel is wired: no gateway, IDE, ops worker,
		// enforce pass or listener (the Python CLI imports update.py alone).
		if err := wireUpdateScript(app, *updateScript, *updateScriptSHA); err != nil {
			return err
		}
		res, err := instanceweb.OpsRunScheduledUpdate(context.Background(), app, "")
		if err != nil {
			return err
		}
		fmt.Println(res.PythonJSON())
		return nil
	}
	var gwClient *gateway.Client
	if !*noGateway {
		gwClient, err = instanceweb.GatewayClientFromEnv(os.Getenv)
		if err != nil {
			return err
		}
		instanceweb.WireGateway(app, instanceweb.GatewayWiring{Client: gwClient, ModproxyAddr: *modproxyAddr})
		instanceweb.ReserveKeepSynced(context.Background(), app)
	}
	enforcer := instanceweb.WireEnforcer(app, instanceweb.EnforceWiring{Gateway: gwClient})
	instanceweb.WireProfileWriter(app)
	if (*opsWorker == "") != (*opsWorkerSHA == "") {
		return fmt.Errorf("-ops-worker and -ops-worker-sha256 must be set together")
	}
	if err := wireUpdateScript(app, *updateScript, *updateScriptSHA); err != nil {
		return err
	}
	if !*noIDE {
		instanceide.Wire(app, instanceide.ConfigFor(app))
		if (*codexModels || *codexJob) && gwClient == nil {
			return fmt.Errorf("-codex-model-authority/-codex-job need the gateway (drop -no-gateway)")
		}
		if (*resetJob == "") != (*resetJobSHA == "") {
			return fmt.Errorf("-ide-reset-job and -ide-reset-job-sha256 must be set together")
		}
		// Root's job callers require a single-connection handle (their
		// TEMP-schema check pins MaxOpenConnections == 1); the web's pooled
		// Store handle always failed them with ErrConfiguration.
		jobCfg := instanceide.ConfigFor(app)
		if *codexModels || *codexJob || *resetJob != "" || *ownPWJob != "" || *svcJob != "" || *provJob != "" || *extJob != "" {
			jobDB, err := app.Store.OpenSingle()
			if err != nil {
				return fmt.Errorf("ide job database: %w", err)
			}
			defer jobDB.Close()
			jobCfg.DB = jobDB
		}
		if err := instanceide.WireRC4(app, jobCfg, instanceide.RC4Options{
			ModelAuthority: *codexModels, Gateway: gwClient,
			CodexJob: *codexJob, CodexGatewayBin: *codexGatewayBin, CodexGatewaySHA: *codexGatewaySHA,
			LauncherPath: *codexLauncher, LauncherSHA: *codexLauncherSHA,
			ExtWorkerPath: *codexExtWorker, ExtWorkerSHA: *codexExtWorkerSHA,
			ExtStartupPath: *codexExtStartup, ExtStartupSHA: *codexExtStartupSHA, CodeServerSHA: *codeServerSHA,
			ResetJob: *resetJob != "", ResetJobPath: *resetJob, ResetJobSHA: *resetJobSHA, ResetConfigPath: *resetConfig,
		}); err != nil {
			return err
		}
		if (*ownPWJob == "") != (*ownPWJobSHA == "") || (*svcJob == "") != (*svcJobSHA == "") {
			return fmt.Errorf("-ide-own-password-job / -ide-service-job need their -sha256 flag (and vice versa)")
		}
		if err := instanceide.WireRC7(app, jobCfg, instanceide.RC7Options{
			OwnPasswordJob: *ownPWJob != "", OwnPasswordJobPath: *ownPWJob, OwnPasswordJobSHA: *ownPWJobSHA, OwnPasswordConfigPath: *ownPWConfig,
			ServiceJob: *svcJob != "", ServiceJobPath: *svcJob, ServiceJobSHA: *svcJobSHA, ServiceConfigPath: *svcConfig,
		}); err != nil {
			return err
		}
		if (*provJob == "") != (*provJobSHA == "") || (*extJob == "") != (*extJobSHA == "") {
			return fmt.Errorf("-ide-provision-job / -ide-extensions-job need their -sha256 flag (and vice versa)")
		}
		if err := instanceide.WireJobs(app, jobCfg, instanceide.JobOptions{
			ProvisionJob: *provJob != "", ProvisionJobPath: *provJob, ProvisionJobSHA: *provJobSHA, ProvisionConfigPath: *provConfig,
			ExtensionsJob: *extJob != "", ExtensionsJobPath: *extJob, ExtensionsJobSHA: *extJobSHA, ExtensionsConfigPath: *extConfig,
		}); err != nil {
			return err
		}
	} else if *codexModels || *codexJob || *resetJob != "" || *ownPWJob != "" || *svcJob != "" || *provJob != "" || *extJob != "" {
		return fmt.Errorf("RC4/RC7 IDE flags need the IDE seams (drop -no-ide)")
	}
	if *opsWorker != "" {
		w := &instanceweb.OpsWorker{Path: *opsWorker, SHA256: *opsWorkerSHA, DataDir: settings.DataDir, Timeout: *opsWorkerTimeout}
		if err := instanceweb.WireOpsWorker(app, w, enforcer); err != nil {
			return err
		}
	}
	if *filesJob != "" || *filesJobSHA != "" {
		fj, err := instanceweb.NewSudoWorkspaceFiles(*filesJob, *filesJobSHA)
		if err != nil {
			return err
		}
		app.WorkspaceFiles = fj
	}
	instanceweb.CheckJobConfigs(app, *extConfig, *provConfig)
	instanceweb.SetWorkspaceParts(app, instanceweb.WorkspaceParts{OpsWorker: *opsWorker != "", ServiceJob: *svcJob != "",
		ProvisionJob: *provJob != "", ExtensionsJob: *extJob != ""})
	instanceweb.ApplyWorkspaceSwitch(context.Background(), app)

	// PLATFORM_API_PROXY_URL: this hostname also serves the node's public
	// API (/v1, /v1beta) through the local moderation proxy. The server sets
	// no read/write deadline, so long LLM streams are not cut.
	var handler http.Handler = app
	if settings.APIProxyURL != "" {
		up, err := nodeapi.ParseUpstream(settings.APIProxyURL)
		if err != nil {
			return err
		}
		handler = nodeapi.New(up, app, nil, log.Printf)
		log.Printf("instance: public API /v1 relayed to the moderation proxy %s (advertised %s)", settings.APIProxyURL, settings.GatewayPublicURL)
	}
	handler = newLegacyHostRedirect(handler, settings.BaseURL)
	if *proofAgentDir != "" {
		creds, err := loadNodeProofCredentials(*proofAgentDir)
		if err != nil {
			return err
		}
		handler = newNodeProofHandler(handler, creds).watchAgentDir(*proofAgentDir)
		log.Printf("instance: node proof and visitor health served for instance %s", creds.Binding.InstanceID)
	}
	srv := &http.Server{Addr: net.JoinHostPort(*host, fmt.Sprint(*port)), Handler: handler,
		ReadHeaderTimeout: 15 * time.Second, MaxHeaderBytes: 64 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *expiring && !*cutoff {
		go instanceweb.RunExpiringNotices(ctx, app, *expiringEvery)
	}
	switch *publicOffersFile {
	case "off":
	case "":
		app.PublicOffersPath = instanceweb.DefaultPublicOffersPath(settings)
	default:
		app.PublicOffersPath = *publicOffersFile
	}
	if app.PublicOffersPath != "" && *publicOffersEvery > 0 {
		go instanceweb.RunPublicOffers(ctx, app, *publicOffersEvery)
	}
	switch *seatRetention {
	case instanceweb.SeatRetentionOn, instanceweb.SeatRetentionDryRun, instanceweb.SeatRetentionOff:
		app.SeatRetention = *seatRetention
	default:
		return fmt.Errorf("-seat-retention must be on, dry-run or off")
	}
	if *platformCheckout != instanceweb.PlatformCheckoutAuto && *platformCheckout != instanceweb.PlatformCheckoutOff {
		return fmt.Errorf("-platform-checkout must be auto or off")
	}
	switch *platformOrdersDir {
	case "off":
	case "":
		app.PlatformOrdersDir = instanceweb.DefaultPlatformOrdersDir(settings)
	default:
		if !filepath.IsAbs(*platformOrdersDir) {
			return fmt.Errorf("-platform-orders-dir must be an absolute path")
		}
		app.PlatformOrdersDir = *platformOrdersDir
	}
	// Buyers go to the platform only while paid orders are applied here.
	if app.PlatformOrdersDir != "" && *platformOrdersEvery > 0 {
		app.PlatformCheckout = *platformCheckout
		go instanceweb.RunPlatformOrders(ctx, app, *platformOrdersEvery)
	}
	// Per-AI-family allowances for the moderation proxy and buyers'
	// usage (PLATFORM_MODPROXY_LIMITS; "off" disables).
	if lp := instanceweb.ModproxyLimitsPathFromEnv(settings); lp != "" {
		app.ModproxyLimitsPath = lp
		go instanceweb.RunFamilyLimits(ctx, app, instanceweb.DefaultFamilyInterval)
		// the pinned Codex IDE extension on first use (no-op while workspaces are off)
		go instanceweb.RunCodexExtensionFetch(ctx, app, time.Hour)
	}
	if mode == instanceweb.SchemaVerify {
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		kick := make(chan struct{}, 1)
		go func() {
			for range hup {
				select {
				case kick <- struct{}{}:
				default:
				}
			}
		}()
		go app.RunFeatureRecheck(ctx, *featureRecheck, kick)
	}
	if *cutoff {
		// enforce.check_all in Python order; it includes the expiring
		// notices when -expiring-notices is on (no second loop then).
		go instanceweb.RunCheckAll(ctx, app, *cutoffEvery, *expiring)
		go instanceweb.RunSharedWorkspaceHeal(ctx, app)
	}
	// Route relays (speed plan 2b): idle legs only when relays are assigned.
	if *relaysFile == "" {
		*relaysFile = envOr("PLATFORM_RELAYS_FILE", "") // after -env-file was loaded
	}
	go instanceweb.RunRelayLegs(ctx, app, *relaysFile)
	errc := make(chan error, 1)
	// flags win, then the environment (incl. -env-file): OPENWISES_OWNER_API_ADDR, OW_OWNER_KEY_FILE
	// Desktop-first portal: browser IDE, VS Code and API ways
	// hidden unless PLATFORM_PORTAL_ALL_METHODS=1.
	app.PortalDesktopOnly = envOr("PLATFORM_PORTAL_ALL_METHODS", "") != "1"
	if *ownerAPIAddr == "" {
		*ownerAPIAddr = envOr("OPENWISES_OWNER_API_ADDR", "")
	}
	if *ownerKeyFile == "" {
		*ownerKeyFile = envOr("OW_OWNER_KEY_FILE", "/etc/openwises/owner-api.key")
	}
	if *ownerAPIAddr != "" {
		oapi := instanceweb.NewOwnerAPI(app, *ownerKeyFile, envOr("OPENWISES_NODE_VERSION", version))
		// the one-time page URL must name the port Desktop reaches: the
		// container host publishes 18768, a native node listens itself
		oapi.PagePort = instanceweb.OwnerPagePort(*ownerAPIAddr, os.Getenv("OPENWISES_OWNER_API_ANY_PEER") == "1", os.Getenv("OPENWISES_OWNER_PAGE_PORT"))
		owner := &http.Server{Addr: *ownerAPIAddr, Handler: oapi,
			ReadHeaderTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10, WriteTimeout: 60 * time.Second}
		go func() {
			if err := owner.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("instance: owner API stopped: %v", err)
			}
		}()
		go func() { <-ctx.Done(); _ = owner.Close() }()
		log.Printf("instance: owner API on %s", *ownerAPIAddr)
	}
	go func() { errc <- srv.ListenAndServe() }()
	log.Printf("instance: listening on %s (revision %s, ui %s, fallback %q, gateway wired %v, ide wired %v, expiring notices %v every %s, cutoff %v, schema %s, ops worker %v)", srv.Addr, SourceRevision(), version, *fallback, !*noGateway, !*noIDE, *expiring, *expiringEvery, *cutoff, mode, *opsWorker != "")
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(shut)
		// Python lifespan: cancel unfinished native sign-ins, stop "<cli> web".
		instanceweb.GwaClose(app)
		return err
	}
	return nil
}

// wireUpdateScript pins -update-apply-script for the apply path (admin POST
// and -update-check). Empty: apply fails closed after staging, as Python
// does without scripts/apply-update.sh.
func wireUpdateScript(app *instanceweb.App, path, sha string) error {
	if (path == "") != (sha == "") {
		return fmt.Errorf("-update-apply-script and -update-apply-script-sha256 must be set together")
	}
	if path == "" {
		return nil
	}
	pinned := ops.PinnedApplyScript{Path: path, SHA256: sha}
	if _, err := pinned.Script(); err != nil {
		return fmt.Errorf("-update-apply-script %s: not a regular file matching -update-apply-script-sha256", path)
	}
	instanceweb.OpsSetApplyRunner(app, pinned)
	return nil
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// sourceRevision is set at build time (-ldflags "-X main.sourceRevision=<commit>").
var sourceRevision string

// SourceRevision is the build's source commit: the -ldflags value, else the
// Go VCS stamp (vcs.revision, "+dirty" when modified), else "unknown".
func SourceRevision() string {
	if sourceRevision != "" {
		return sourceRevision
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		rev, dirty := "", false
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
		if rev != "" {
			if dirty {
				rev += "+dirty"
			}
			return rev
		}
	}
	return "unknown"
}
