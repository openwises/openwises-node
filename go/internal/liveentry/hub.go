package liveentry

import (
	"crypto/ecdsa"
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"openwises/platform/internal/cfprovider"
	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/directory"
	"openwises/platform/internal/hub"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/nodealerts"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodeinstall"
	"openwises/platform/internal/portal"
)

// HubAssembly is the round-3 hub composition (Python
// instance_runtime_factory's build order): the website instance
// accounts adapter, the license authority and grant store, the
// enrollment service, the network-reports queue (whose Visible is the
// registry's publication gate), the connectivity registry behind the
// RegisteredAuthority projection, the installer directory (publisher
// and public reader), order licenses plus the paid-entitlement sync
// (the scheduler's renewals leg), instance recovery, the HTTPS proof
// verifier, the tunnel broker and the ProviderScheduler本体.
//
// Enablement posture, stated plainly (round 7): the service,
// reports, registry, directory and renewals are built Enabled. When
// the runtime root carries a cloudflare credential file, the
// cfprovider is constructed enabled (its scope is verified when the
// caller opted in, exactly like build_live_runtime: a failed scope
// check persists the cloudflare_scope runtime alert and leaves the
// scheduler disabled), the tunnel broker is built ENABLED over it,
// the scheduler is built enabled unless the scope check failed, and
// Assembly.Scheduler is assigned. Without a credential file the
// composition keeps the skeleton posture (broker and scheduler
// disabled, Assembly.Scheduler nil): the P0 smoke runtime has no
// provider intent, where Python's production entry would instead
// refuse to start.
type HubAssembly struct {
	Accounts            *hub.WebsiteInstanceAccounts
	Authority           *licensing.Authority
	Store               *identity.Store
	Service             *licensing.InstanceService
	HubService          hub.Service
	Reports             *hub.NetworkReports
	Registry            *connectivity.Registry
	RegisteredAuthority *hub.RegisteredAuthority
	Directory           *directory.InstallerDirectory
	Orders              *hub.OrderLicenses
	Renewals            *hub.PaidEntitlementSync
	Recovery            *hub.InstanceRecovery
	Transport           *hub.HTTPSProofTransport
	Verifier            *hub.InstanceHTTPSVerifier
	Broker              *hub.TunnelBroker
	Scheduler           *hub.ProviderScheduler
	// Provider is the round-7 Cloudflare provider when the runtime
	// root carries a credential file; nil otherwise.
	Provider *cfprovider.Provider
	// Claims and Handoff are the round-7 route-layer services
	// (order_instance_claims / instance_authorization_handoff),
	// constructed with the hub like Python's runtime factory.
	Claims  *hub.Claims
	Handoff *hub.Handoff
	// NodeConfig is the owner-managed node settings service
	// (marketplace phase 2: plans, usage rates, admin sign-in).
	NodeConfig *nodeconfig.Service
	// NodeInstall is the one-command node installer service; nil
	// unless Options.NodeReleaseDir is set.
	NodeInstall *nodeinstall.Service
	// ScopeOK reports the startup credential scope check outcome
	// (true when no provider exists or the check passed / was not
	// requested).
	ScopeOK bool
}

// registryPort adapts the connectivity registry plus the registered
// authority projection to the installer directory's RegistryPort
// (Python InstallerDirectory reads registry.authority / registry
// .public_entry; the Go registry keeps its authority private, so the
// composition supplies both halves explicitly).
type registryPort struct {
	registry *connectivity.Registry
	auth     *hub.RegisteredAuthority
}

func (p registryPort) Authority(instanceID string) *licensing.AuthoritySnapshot {
	snap, err := p.auth.Snapshot(instanceID)
	if err != nil || snap == nil || snap.Binding == nil {
		return nil
	}
	return &licensing.AuthoritySnapshot{
		Binding: *snap.Binding, Revision: snap.Revision,
		EntitlementEnd: snap.EntitlementEnd, Status: snap.Status,
	}
}

func (p registryPort) PublicEntry(instanceID string) (map[string]any, error) {
	return p.registry.PublicEntry(instanceID)
}

// CountryOf is the listing country the registry stored at allocation.
func (p registryPort) CountryOf(instanceID string) string {
	c, err := p.registry.Country(instanceID)
	if err != nil {
		return ""
	}
	return c
}

func buildHub(accounts *portal.Accounts, cfg *RuntimeConfig, receiptSigner Signer, trust *licensing.ReceiptTrust, opts Options, runtimeRoot string) (*HubAssembly, error) {
	wia, err := hub.NewWebsiteInstanceAccounts(accounts, cfg.StampKey)
	if err != nil {
		return nil, err
	}
	// The identity store's factory mints a fresh handle per operation
	// (its Conn closes the handle when a transaction settles), pointed
	// at the very file the portal accounts store lives in — the same
	// database, as Python's shared db callable guarantees. The hub
	// constructors verify that identity via sameDatabase.
	dbFactory := accounts.DBFactory()
	authority := &licensing.Authority{Open: dbFactory, AccountExists: wia.AccountExists}
	// F1 app-integration A: the target identity (DB, issuer, site,
	// InstanceProfile, consent) comes from instanceStoreConfig, the
	// same source the explicit rotation-schema command uses.
	storeCfg := instanceStoreConfig(dbFactory, accounts.Now, cfg)
	storeCfg.LoadAccount = wia.LoadAccount
	// One long-lived handle for the hub instance store (each operation
	// still gets its own connection and transaction).
	storeCfg.SharedHandle = true
	storeCfg.Audit = func(c *identity.Conn, event, deviceID string, userID any) error {
		_, err := c.Exec(`INSERT INTO auth_audit VALUES(?,?,?)`,
			fmt.Sprint(userID), "instance."+event, accounts.Now())
		return err
	}
	store, err := identity.NewStore(storeCfg)
	if err != nil {
		return nil, err
	}
	nonces, err := identity.NewNonces(cfg.NonceKey,
		licensing.NonceContext(cfg.Origin, cfg.SiteID, identity.InstanceClientID))
	if err != nil {
		return nil, err
	}
	service, err := licensing.NewInstanceService(licensing.InstanceServiceConfig{
		Store:       store,
		Nonces:      nonces,
		LoadSession: wia.Session,
		LoadBinding: func(c *identity.Conn, instanceID string) (*licensing.AuthoritySnapshot, error) {
			return authority.Load(c, instanceID)
		},
		Signer: func(b licensing.Binding, now, revision, entitlementEnd, sequence int64, challengeID string) (string, error) {
			return receiptSigner(&b, now, revision, entitlementEnd, sequence, challengeID)
		},
		Trust:   trust,
		Enabled: true,
	})
	if err != nil {
		return nil, err
	}
	// -14b: no enrolment for a banned owner.
	service.OwnerGate = accounts.BanOwnerGate
	// Issue #31: attributable credential refusals feed the node alert
	// counter (one bounded row per instance; failures are logged
	// without request data).
	service.AuthFailure = func(instanceID, code string) {
		if err := nodealerts.RecordAuthFailure(accounts.DB(), instanceID, code, accounts.Now()); err != nil {
			log.Printf("hub: node alert counter write failed: %v", err)
		}
	}
	svc := hub.AdaptService(service)
	reports, err := hub.NewNetworkReports(svc, wia, true)
	if err != nil {
		return nil, err
	}
	// 2026-11-11: heartbeat accepted but network reports refused feeds
	// the REPORTS node alert (one row per instance, codes only).
	reports.OnRefused = func(instanceID, code string) {
		if err := nodealerts.RecordReportRefusal(accounts.DB(), instanceID, code, accounts.Now()); err != nil {
			log.Printf("hub: report refusal write failed: %v", err)
		}
	}
	reports.OnAccepted = func(instanceID string) {
		if err := nodealerts.ClearReportRefusal(accounts.DB(), instanceID); err != nil {
			log.Printf("hub: report refusal clear failed: %v", err)
		}
	}
	regAuth := hub.NewRegisteredAuthority(svc)
	routeMode := opts.HubRouteMode
	if routeMode == "" {
		routeMode = "tunnel"
	}
	// Python's registry_path is <runtime root>/registry.db, a
	// dedicated onboarding store — NOT the accounts database. The
	// accounts DB carries only a stale vestigial onboarding table
	// whose hostnames no longer match the provider state; pointing
	// the registry there is what cleared both pilots' directory
	// flags at the round-10 flip (every reconcile failed at the
	// provider hostname check and withdrew). Keep the registry on
	// the runtime-root file (round 11).
	var registry *connectivity.Registry
	if opts.RegistryPostgres != nil {
		registry, err = connectivity.NewRegistryPostgres(opts.RegistryPostgres,
			cfg.Zone, regAuth, accounts.Now, true, routeMode, reports.Visible, nil)
	} else {
		registry, err = connectivity.NewRegistry(
			filepath.Join(runtimeRoot, "registry.db"), cfg.Zone, regAuth,
			accounts.Now, true, routeMode, reports.Visible, nil)
	}
	if err != nil {
		return nil, err
	}
	registry.SetLogger(log.Printf)
	installerDir, err := directory.NewInstallerDirectory(wia,
		registryPort{registry: registry, auth: regAuth}, true)
	if err != nil {
		return nil, err
	}
	orders := hub.NewOrderLicenses(wia)
	renewals := &hub.PaidEntitlementSync{A: wia, Authority: authority, Store: store, Enabled: true}
	recovery := hub.NewInstanceRecovery(svc)
	transport, err := hub.NewHTTPSProofTransport(cfg.Zone, true)
	if err != nil {
		return nil, err
	}
	verifier, err := hub.NewInstanceHTTPSVerifier(svc, cfg.Zone, transport, true)
	if err != nil {
		return nil, err
	}
	// Round 7: the Cloudflare provider is constructed from the
	// runtime credential file when one is present (Python
	// build_live_runtime reads the same file with a 2048-byte cap
	// and strips it), over a provider-locks directory it owns.
	var provider *cfprovider.Provider
	scopeOK := true
	credPath := filepath.Join(runtimeRoot, "cloudflare-token")
	if _, statErr := os.Stat(credPath); statErr == nil {
		raw, err := readPrivate(credPath, 2048)
		if err != nil {
			return nil, err
		}
		locksDir := filepath.Join(runtimeRoot, "provider-locks")
		if err := os.Mkdir(locksDir, 0o700); err != nil && !os.IsExist(err) {
			return nil, err
		}
		api := cfprovider.NewAPI(strings.TrimSpace(string(raw)), opts.CFTransport, true)
		provider, err = cfprovider.NewProvider(wia, api, cfg.AccountID, cfg.ZoneID, cfg.Zone, locksDir, true)
		if err != nil {
			return nil, err
		}
		if err := provider.Initialize(); err != nil {
			return nil, err
		}
		if opts.VerifyTokenScope {
			// Audit #10: a credential issued for a different
			// account fails here; the publication chain stays
			// disabled and the alert is persisted for the admin
			// plane instead of failing silently per publication.
			if err := provider.VerifyScope(); err != nil {
				scopeOK = false
				setRuntimeAlert(accounts.DB(), "cloudflare_scope", "token_scope_mismatch", accounts.Now())
			} else {
				clearRuntimeAlert(accounts.DB(), "cloudflare_scope")
			}
		}
	}
	claims, err := hub.NewClaims(wia, authority, svc)
	if err != nil {
		return nil, err
	}
	handoff := &hub.Handoff{A: wia, Service: service}
	brokerEnabled := provider != nil
	broker, err := hub.NewTunnelBroker(svc, wia, reports, providerPort(provider), "", brokerEnabled)
	if err != nil {
		return nil, err
	}
	// The scheduler follows Python: built enabled with the hub, and
	// flipped off when the credential scope check failed. Its DNS
	// port stays nil in tunnel mode (Python validates the verifier
	// only in that mode).
	scheduler, err := hub.NewProviderScheduler(reports, registry, installerDir, nil, verifier, renewals, broker, brokerEnabled && scopeOK)
	if err != nil {
		return nil, err
	}
	// Q19/CW01: suspend/cleanup observability on the same process
	// logger as the registry (fixed constant lines only).
	scheduler.SetLogger(log.Printf)
	// 2026-12-04 (Hanoi #3): an expired license on a live node renews and
	// waits instead of suspending it (hub.LiveNodeGuard).
	scheduler.Guard = liveNodeGuard{accounts: accounts}
	if brokerEnabled {
		scheduler.IDE = broker // node cloud IDE hostnames (hub/idehosts.go)
	}
	for _, init := range []func() error{
		authority.Initialize, service.Initialize, registry.Initialize,
		reports.Initialize, orders.Initialize, broker.Initialize,
		handoff.Initialize,
	} {
		if err := init(); err != nil {
			return nil, err
		}
	}
	nodeCfg := &nodeconfig.Service{DB: accounts.DB(), Now: accounts.Now, Origin: accounts.Origin,
		Official: nodeconfig.OfficialFromFile(os.Getenv("OPENWISES_OFFICIAL_PRICES"))}
	if runtimeRoot != "" {
		// Relay leg ticket key (relays.go): created 0600 on first use.
		nodeCfg.RelayKeyPath = filepath.Join(runtimeRoot, nodeconfig.RelayKeyFile)
		// -15s: published relay binary (relays_public.go).
		nodeCfg.RelayReleaseFile = filepath.Join(runtimeRoot, nodeconfig.RelayReleaseFile)
	}
	if accounts != nil {
		// -15s: relay SSH logins are sealed with the settings cipher.
		nodeCfg.RelaySecrets = accounts
	}
	// Admin node transfer (2026-11-27): the owner rebind is signed with
	// the license receipt key (same kid and issuer the agent pins); the
	// node's device moves to the new owner with that owner's device
	// stamp; a transfer confirmed by the old owner's mail reassigns the
	// registry row like the admin path. All of it only runs while
	// node_transfer_enabled is on (no transfer, no rebind row).
	nodeCfg.RebindSigner = func(r licensing.OwnerRebind) (string, error) {
		return licensing.IssueOwnerRebind(cfg.SignKey, ReceiptKID, cfg.Origin, r)
	}
	if accounts != nil {
		accounts.InstanceStamp = func(uid string) (string, error) {
			acc, err := wia.LoadAccount(nil, uid)
			if err != nil {
				return "", err
			}
			if acc == nil {
				// Unknown target: the transfer check refuses it.
				return "", nil
			}
			return acc.PasswordStamp, nil
		}
		accounts.TransferReassign = registry.Reassign
	}
	var install *nodeinstall.Service
	if opts.NodeReleaseDir != "" {
		install = &nodeinstall.Service{
			DB: accounts.DB(), Claims: claims, Origin: cfg.Origin, SiteID: cfg.SiteID, Zone: cfg.Zone,
			ReceiptKeys: map[string]*ecdsa.PublicKey{ReceiptKID: &cfg.SignKey.PublicKey},
			ReleaseDir:  opts.NodeReleaseDir, Now: accounts.Now, FreeDevice: true,
			Screen: accounts.BanInstallScreen,
		}
		if err := install.Initialize(); err != nil {
			return nil, err
		}
	}
	if install != nil {
		nodeCfg.Latest = func() string {
			if r := install.Latest(); r != nil {
				return r.Version
			}
			return ""
		}
	}
	return &HubAssembly{
		NodeConfig: nodeCfg,
		Accounts:   wia, Authority: authority, Store: store, Service: service,
		HubService: svc, Reports: reports, Registry: registry,
		RegisteredAuthority: regAuth, Directory: installerDir, Orders: orders,
		Renewals: renewals, Recovery: recovery, Transport: transport,
		Verifier: verifier, Broker: broker, Scheduler: scheduler,
		Provider: provider, ScopeOK: scopeOK,
		Claims: claims, Handoff: handoff, NodeInstall: install,
	}, nil
}

// providerPort adapts the cfprovider to the broker's connector
// provider port (nil stays nil).
func providerPort(p *cfprovider.Provider) hub.ConnectorProvider {
	if p == nil {
		return nil
	}
	return p
}

// setRuntimeAlert / clearRuntimeAlert port runtime_alerts.py over
// the customer accounts database.
func setRuntimeAlert(db *sql.DB, key, detail string, now int64) {
	if len(detail) > 200 {
		detail = detail[:200]
	}
	_, _ = db.Exec(`CREATE TABLE IF NOT EXISTS runtime_alerts(key TEXT PRIMARY KEY,detail TEXT NOT NULL,updated_at INTEGER NOT NULL)`)
	_, _ = db.Exec(`INSERT INTO runtime_alerts VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET detail=excluded.detail,updated_at=excluded.updated_at`,
		key, detail, now)
}

func clearRuntimeAlert(db *sql.DB, key string) {
	_, _ = db.Exec(`CREATE TABLE IF NOT EXISTS runtime_alerts(key TEXT PRIMARY KEY,detail TEXT NOT NULL,updated_at INTEGER NOT NULL)`)
	_, _ = db.Exec(`DELETE FROM runtime_alerts WHERE key=?`, key)
}

// ChainProbes wires the node chain health pass (nodealerts.ChainPass)
// to the live registry, HTTPS proof verifier, tunnel broker and public
// installer directory: the same checks the /network/ listing depends
// on, read-only (the proof check uses a fresh challenge and stores
// nothing).
func (h *HubAssembly) ChainProbes() nodealerts.ChainProbes {
	probes := nodealerts.ChainProbes{}
	if h == nil || h.Registry == nil {
		return probes
	}
	probes.Registry = func(iid string) (nodealerts.RegistryView, error) {
		v, err := h.Registry.HealthView(iid)
		if err != nil || !v.Found {
			return nodealerts.RegistryView{}, err
		}
		out := nodealerts.RegistryView{Found: true, Route: v.Route, Hostname: v.Hostname, TunnelUnready: v.TunnelUnready}
		if h.Broker != nil {
			out.TunnelUsable = h.Broker.Usable(iid, v.Hostname)
		}
		return out, nil
	}
	if h.Verifier != nil {
		probes.Proof = func(iid string) bool {
			ok, err := h.Registry.ProofCheck(iid, h.Verifier)
			return err == nil && ok
		}
	}
	probes.Entry = func(iid string) bool {
		entry, err := h.Registry.PublicEntry(iid)
		return err == nil && entry != nil
	}
	if h.Directory != nil {
		probes.Listed = nodealerts.ListedFromDirectory(h.Directory.Public)
	}
	return probes
}

// liveNodeGuard is hub.LiveNodeGuard on the customer accounts database.
type liveNodeGuard struct{ accounts *portal.Accounts }

func (g liveNodeGuard) ExpiredButLive(instanceID, ownerID string) bool {
	db, now := g.accounts.DB(), g.accounts.Now()
	var owner, status string
	var end int64
	if db.QueryRow(`SELECT owner_id,status,entitlement_end FROM license_authority_bindings WHERE instance_id=?`, instanceID).Scan(&owner, &status, &end) != nil {
		return false
	}
	if owner != ownerID || status != "active" || end > now {
		return false
	}
	var beat sql.NullInt64
	if db.QueryRow(`SELECT MAX(last_issued_at) FROM instance_registrations WHERE instance_id=?`, instanceID).Scan(&beat) != nil || !beat.Valid {
		return false
	}
	return now-beat.Int64 <= hub.LiveNodeWindow
}

func (g liveNodeGuard) Renew(_, ownerID string) {
	if _, err := g.accounts.SyncTierLicense(ownerID); err != nil {
		log.Printf("hub: live-node license renewal failed")
	}
}
