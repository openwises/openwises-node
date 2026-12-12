// Package liveentry ports the explicit website runtime composition
// of instance_live_entry.py (build_live_runtime / build_customer) at
// main a23e646: a private runtime directory holding runtime.json with
// a pinned field set, a P-256 signing key and three purpose keys,
// validated before anything is constructed, and one assembly shared
// by the customer, administrator and worker services.
//
// Scope: configuration validation, key loading, the receipt
// signer/trust pair (kid website-instance-v1) and the shared assembly
// object are ported (P0). The hub composition (hub.go) assembles the
// round-3 ports — network reports, registry, installer directory,
// entitlement sync, recovery, HTTPS verifier, tunnel broker and the
// ProviderScheduler本体 — behind Options.HubEnabled. Since round 7
// the cfprovider port supplies the broker's connector provider from
// the runtime credential file: with one present, the broker and the
// scheduler are enabled (a failed credential scope check disables
// only the scheduler, with the alert persisted, as in Python) and
// Assembly.Scheduler is assigned; without one, the skeleton posture
// (disabled, unassigned, integrity ticks only) is kept.
package liveentry

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"database/sql"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/affiliate"
	"openwises/platform/internal/apiaccess"
	"openwises/platform/internal/directory"
	"openwises/platform/internal/feedback"
	"openwises/platform/internal/freebenefit"
	"openwises/platform/internal/hub"
	"openwises/platform/internal/imcenter"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/nodealerts"
	"openwises/platform/internal/paymentsvc"
	"openwises/platform/internal/payouts"
	"openwises/platform/internal/portal"
	"openwises/platform/internal/seatcheckout"
)

// ReceiptKID is the instance receipt signing key id.
const ReceiptKID = "website-instance-v1"

// Signer issues instance receipts with the runtime key, mirroring the
// signer closure build_live_runtime constructs.
type Signer func(binding *licensing.Binding, now, revision, entitlementEnd, sequence int64, challengeID string) (string, error)

// RuntimeConfig is the validated content of runtime.json.
type RuntimeConfig struct {
	SiteID    string
	Origin    string
	Zone      string
	AccountID string
	ZoneID    string
	SignKey   *ecdsa.PrivateKey
	StampKey  []byte
	RateKey   []byte
	NonceKey  []byte
}

// LoadRuntimeConfig reads and validates runtime.json under root with
// the same strictness as build_live_runtime: the root must be an
// absolute, resolved, owner-held 0700 directory; the document must
// carry exactly the pinned field set.
func LoadRuntimeConfig(root string) (*RuntimeConfig, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(root) || resolved != root || !info.IsDir() ||
		info.Mode().Perm() != 0o700 {
		return nil, fmt.Errorf("private caller-owned runtime directory required")
	}
	raw, err := readPrivate(filepath.Join(root, "runtime.json"), 16384)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("explicit website runtime scope required")
	}
	want := map[string]bool{
		"schema_version": true, "site_id": true, "origin": true, "zone": true,
		"account_id": true, "zone_id": true, "signing_pem": true,
		"stamp_key": true, "rate_key": true, "nonce_key": true,
	}
	if len(fields) != len(want) {
		return nil, fmt.Errorf("explicit website runtime scope required")
	}
	for k := range fields {
		if !want[k] {
			return nil, fmt.Errorf("explicit website runtime scope required")
		}
	}
	var doc struct {
		SchemaVersion int    `json:"schema_version"`
		SiteID        string `json:"site_id"`
		Origin        string `json:"origin"`
		Zone          string `json:"zone"`
		AccountID     string `json:"account_id"`
		ZoneID        string `json:"zone_id"`
		SigningPEM    string `json:"signing_pem"`
		StampKey      string `json:"stamp_key"`
		RateKey       string `json:"rate_key"`
		NonceKey      string `json:"nonce_key"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("explicit website runtime scope required")
	}
	if doc.SchemaVersion != 1 || doc.Origin != "https://openwises.com" ||
		doc.Zone != "openwises.com" || !canonicalUUID(doc.SiteID) {
		return nil, fmt.Errorf("explicit website runtime scope required")
	}
	key, err := parseP256PrivateKey(doc.SigningPEM)
	if err != nil {
		return nil, fmt.Errorf("purpose-specific P256 signing key required")
	}
	cfg := &RuntimeConfig{
		SiteID: doc.SiteID, Origin: doc.Origin, Zone: doc.Zone,
		AccountID: doc.AccountID, ZoneID: doc.ZoneID, SignKey: key,
	}
	for _, item := range []struct {
		name string
		dst  *[]byte
	}{
		{"stamp_key", &cfg.StampKey}, {"rate_key", &cfg.RateKey}, {"nonce_key", &cfg.NonceKey},
	} {
		rawKey := map[string]string{"stamp_key": doc.StampKey, "rate_key": doc.RateKey, "nonce_key": doc.NonceKey}[item.name]
		decoded, err := base64.URLEncoding.DecodeString(rawKey)
		if err != nil || len(decoded) != 32 {
			return nil, fmt.Errorf("purpose-specific key sizes required")
		}
		*item.dst = decoded
	}
	return cfg, nil
}

func readPrivate(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("private runtime configuration exceeds limit")
	}
	return data, nil
}

func parseP256PrivateKey(pemText string) (*ecdsa.PrivateKey, error) {
	rest := []byte(pemText)
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if ec, ok := key.(*ecdsa.PrivateKey); ok && ec.Curve.Params().Name == "P-256" {
				return ec, nil
			}
			return nil, fmt.Errorf("not a P-256 key")
		}
		if ec, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			if ec.Curve.Params().Name == "P-256" {
				return ec, nil
			}
			return nil, fmt.Errorf("not a P-256 key")
		}
	}
	return nil, fmt.Errorf("no private key found")
}

func canonicalUUID(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i, c := range v {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// Options mirror the keyword arguments of build_live_runtime.
type Options struct {
	EnablePayments       bool
	PaymentTransport     paymentsvc.Transport
	PaymentHTTPTransport http.RoundTripper
	FeedbackRepository   feedback.Repository
	VerifyTokenScope     bool
	TokenScopeChecked    bool // set by composition when a provider port exists

	// CFTransport is the Cloudflare API transport seam: production
	// leaves it nil (a real, TLS-verifying, no-proxy transport);
	// tests inject a fake so no real Cloudflare call ever happens.
	CFTransport http.RoundTripper

	// HubEnabled assembles the round-3 hub composition (hub.go) into
	// Assembly.Hub. Default off: the three services keep running the
	// P0 skeleton exactly as before until composition enables it.
	HubEnabled bool
	// HubRouteMode is the connectivity registry route mode ("direct"
	// or "tunnel"); empty defaults to "tunnel", the production mode.
	HubRouteMode string
	// RegistryPostgres, when non-nil, runs the connectivity registry
	// on this PostgreSQL handle (search_path pinned to the registry
	// schema) instead of <runtime root>/registry.db. Nil keeps the
	// SQLite file (default; --registry-store=sqlite).
	RegistryPostgres *sql.DB
	// NodeReleaseDir is the directory of the node installer release
	// (node.sh, SHA256SUMS, latest.json, bundles) served under
	// /install/; empty keeps the one-command installer off.
	NodeReleaseDir string
}

// Assembly is the shared runtime composition the three services run.
type Assembly struct {
	Accounts *portal.Accounts
	Root     string
	Config   *RuntimeConfig
	Signer   Signer
	Trust    *licensing.ReceiptTrust
	Options  Options
	// Hub carries the round-3 hub composition when Options.HubEnabled
	// was set; nil otherwise.
	Hub *HubAssembly
	// Affiliate and Directory are the round-5 page-layer services
	// (build_portal constructs both over the same accounts store:
	// AffiliateService(accounts) and Directory(accounts)). The
	// customer service mounts them on its portal shell.
	Affiliate *affiliate.Service
	Directory *directory.Directory
	// Support is the round-6 support chat (build_portal's
	// SupportChat(accounts), schema initialized at assembly).
	Support *imcenter.SupportChat
	// Business is the round-6 business reader the configuration
	// channel dispatches to (identity_live_entry's BusinessReader
	// over the live directory; payments stay unmounted while the
	// payment master switch is off, so the reader's payment and
	// license adapters are nil and stored ledgers stay readable).
	Business *adminpages.BusinessReader
	Payments *paymentsvc.PersistentService
	Feedback *feedback.Service

	businessAccounts adminpages.AccountsPort
	// Scheduler is the worker-facing reconcile loop. It is assigned
	// when the hub is assembled WITH a Cloudflare provider (round
	// 7): the ported ProviderScheduler at Hub.Scheduler, whose own
	// Enabled flag still reflects the credential scope check, so a
	// scope-failed scheduler ticks as a no-op exactly like Python's.
	// Without a provider credential it stays nil and the worker
	// performs integrity ticks only.
	Scheduler Scheduler
}

// hubScheduler adapts the hub ProviderScheduler to the worker's
// Scheduler interface.
type hubScheduler struct {
	inner interface {
		Tick(limit int) (hub.TickResult, error)
	}
}

// Scheduler is the reconcile loop the worker drives.
type Scheduler interface {
	Tick(limit int) error
}

// BuildCustomerAssembly is the build_customer counterpart: it refuses
// to assemble unless explicitly enabled with a customer-plane store,
// then validates the runtime directory and wires signer and trust.
func BuildCustomerAssembly(accounts *portal.Accounts, runtimeRoot string, enabled bool, opts Options) (*Assembly, error) {
	if !enabled {
		return nil, fmt.Errorf("separate identity runtime is disabled")
	}
	if accounts.Plane != portal.PlaneCustomer {
		return nil, fmt.Errorf("%w: dedicated customer identity required", portal.ErrPermission)
	}
	cfg, err := LoadRuntimeConfig(runtimeRoot)
	if err != nil {
		return nil, err
	}
	const kid = ReceiptKID
	trust, err := licensing.NewReceiptTrust(cfg.Origin, map[string]*ecdsa.PublicKey{kid: &cfg.SignKey.PublicKey})
	if err != nil {
		return nil, err
	}
	signer := func(binding *licensing.Binding, now, revision, entitlementEnd, sequence int64, challengeID string) (string, error) {
		receiptID, err := randomReceiptID()
		if err != nil {
			return "", err
		}
		return licensing.IssueReceipt(cfg.SignKey, kid, cfg.Origin, binding, now, revision, entitlementEnd, sequence, challengeID, receiptID)
	}
	asm := &Assembly{Accounts: accounts, Root: runtimeRoot, Config: cfg, Signer: signer, Trust: trust, Options: opts}
	aff, err := affiliate.NewService(affiliatePort{a: accounts}, nil)
	if err != nil {
		return nil, err
	}
	// -15q: one 提现 PIN per account; old referral PINs move over once
	// (idempotent; audited per account).
	if res, err := accounts.Payouts().MergeReferralPins(); err != nil {
		return nil, err
	} else if res != (payouts.PinMergeResult{}) {
		log.Printf("payout PIN merge: carried %d, wrapped %d, dropped %d, unusable %d", res.Carried, res.Wrapped, res.Dropped, res.Unusable)
	}
	// A referral of oneself from a second account on the same device
	// (or mailbox) is not attributed (freebenefit, as dash.wises.me).
	aff.SameDevice = func(ctx context.Context, c *sql.Conn, a, b string) (bool, error) {
		return freebenefit.SharesDevice(ctx, c, a, b)
	}
	asm.Affiliate = aff
	dirSvc, err := directory.NewDirectory(accounts)
	if err != nil {
		return nil, err
	}
	dirSvc.HideNeverOnline = true
	asm.Directory = dirSvc
	chat, err := imcenter.NewSupportChat(imStore{a: accounts}, true)
	if err != nil {
		return nil, err
	}
	asm.Support = chat
	bport := imStore{a: accounts}
	reader, err := adminpages.NewBusinessReader(bport, dirSvc, nil, nil)
	if err != nil {
		return nil, err
	}
	reader.ReferralManagement, err = adminpages.NewReferralManagement(bport, aff)
	if err != nil {
		return nil, err
	}
	supportMgmt, err := imcenter.NewSupportManagement(bport)
	if err != nil {
		return nil, err
	}
	reader.SupportManagement = supportMgmt
	reader.Payouts = payouts.Manager{S: accounts.Payouts(), RetryActions: func(ctx context.Context) (int, error) {
		return accounts.SeatCheckout(nil).ProcessActions(ctx)
	}, DeductedRefund: func(ctx context.Context, orderID string, amount int64, actor string) (string, string, error) {
		return accounts.SeatCheckout(nil).DeductedRefund(ctx, orderID, amount, actor)
	}, PinResetNotice: accounts.PayoutPinResetNotice}
	reader.PayRam = seatcheckout.PayRamManager{S: accounts.SeatCheckout(nil), Fees: accounts.Payouts()}
	reader.NodeAlerts = nodealerts.Manager{DB: accounts.DB, Now: accounts.Now}
	reader.FreeReview = freebenefit.Manager{DB: accounts.DB, Now: accounts.Now}
	reader.APIAccess = apiaccess.Manager{DB: accounts.DB, Now: accounts.Now}
	reader.AccountAdmin = accounts
	reader.NodeAdmin = nodeAdmin{accounts: accounts, hub: func() *HubAssembly { return asm.Hub }, latest: func() string {
		if asm.Hub != nil && asm.Hub.NodeConfig != nil {
			return asm.Hub.NodeConfig.LatestVersion()
		}
		return ""
	}, bindings: func() *adminpages.BindingManagement { return reader.Bindings }}
	reader.SeatAdmin = seatAdmin{accounts: accounts}
	// Admin node list indexes (node_page.go); a table another owner has not
	// created yet just skips its index.
	for _, stmt := range NodePageIndexes {
		_, _ = accounts.DB().Exec(stmt)
	}
	asm.Business = reader
	asm.businessAccounts = bport
	if opts.HubEnabled {
		hubAsm, err := buildHub(accounts, cfg, signer, trust, opts, runtimeRoot)
		if err != nil {
			return nil, err
		}
		asm.Hub = hubAsm
		hubAsm.Directory.SetPromotionAuthority(hubAsm.Reports.PromotionAuthorityCurrent)
		// Managed public listings retain the canonical owner, consent,
		// current license and verified public-entry publication guard.
		hubAsm.Directory.Directory.HideNeverOnline = true
		asm.Directory = hubAsm.Directory.Directory
		reader.NodeQueue, err = hub.NewQueueManagement(hubAsm.Reports, bport)
		if err != nil {
			return nil, err
		}
		if hubAsm.Provider != nil && hubAsm.Scheduler != nil {
			asm.Scheduler = hubScheduler{inner: hubAsm.Scheduler}
		}
	}
	reader.Promotions, err = adminpages.NewDirectoryPromotionManagement(bport, asm.Directory)
	if err != nil {
		return nil, err
	}
	if err := asm.initializeCompletionServices(bport); err != nil {
		return nil, err
	}
	return asm, nil
}

// Tick drives one bounded scheduler pass.
func (s hubScheduler) Tick(limit int) error {
	_, err := s.inner.Tick(limit)
	return err
}

// affiliatePort adapts the portal accounts store to the affiliate
// service's port: Origin is a field on portal.Accounts, so the
// method the port wants lives on this adapter (the seam the
// affiliate package doc prescribes).
// imStore adapts the portal accounts store to the imcenter
// store port (Accounts.account() email resolution included).
type imStore struct{ a *portal.Accounts }

func (s imStore) DB() *sql.DB       { return s.a.DB() }
func (s imStore) Now() int64        { return s.a.Now() }
func (s imStore) PlaneName() string { return s.a.PlaneName() }
func (s imStore) LookupEmail(uid string) (string, bool) {
	acc := s.a.Account(uid)
	if acc == nil {
		return "", false
	}
	return acc.Email, true
}

// BusinessAccounts returns the accounts port the business
// reader was constructed over — the identity configuration
// dispatch checks (Python's `business.a is accounts`).
func (asm *Assembly) BusinessAccounts() adminpages.AccountsPort {
	return asm.businessAccounts
}

// managedAccess adapts the admin-plane accounts store to the
// adminpages managed facade's access port.
type managedAccess struct{ a *portal.Accounts }

func (m managedAccess) PlaneName() string { return m.a.PlaneName() }
func (m managedAccess) Now() int64        { return m.a.Now() }
func (m managedAccess) Admin(uid string) error {
	_, err := m.a.Admin(uid)
	return err
}

// ManagedAccessFor builds the managed access port for an
// admin-plane accounts store.
func ManagedAccessFor(a *portal.Accounts) adminpages.ManagedAccess {
	return managedAccess{a: a}
}

type affiliatePort struct{ a *portal.Accounts }

func (p affiliatePort) DB() *sql.DB    { return p.a.DB() }
func (p affiliatePort) Now() int64     { return p.a.Now() }
func (p affiliatePort) Origin() string { return p.a.Origin }

func randomReceiptID() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
