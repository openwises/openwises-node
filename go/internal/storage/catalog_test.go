package storage

import (
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// centralSources are the non-test Go files whose DDL lands in a central
// accounts.db or registry.db. Agent-side (licensing/journal.go,
// agent/telemetry.go) and platform-side (passkey) DDL is excluded.
var centralSources = map[string]Database{
	"directory/promotions.go":            DBAccounts,
	"adminpages/directory_promotions.go": DBAccounts,
	"portal/portal.go":                   DBAccounts,
	"directory/directory.go":             DBAccounts,
	"directory/installer.go":             DBAccounts,
	"directory/seats.go":                 DBAccounts,
	"directory/signals_store.go":         DBAccounts,
	"affiliate/affiliate.go":             DBAccounts,
	"imcenter/imcenter.go":               DBAccounts,
	"hub/handoff.go":                     DBAccounts,
	"hub/renewals.go":                    DBAccounts,
	"hub/reports.go":                     DBAccounts,
	"hub/queue_management.go":            DBAccounts,
	"paymentsvc/schema.go":               DBAccounts,
	"feedback/store.go":                  DBAccounts,
	"hub/tunnels.go":                     DBAccounts,
	"licensing/authority.go":             DBAccounts,
	"licensing/enrollment.go":            DBAccounts,
	"identity/store.go":                  DBAccounts,
	"identity/rotation.go":               DBAccounts,
	"cfprovider/provider.go":             DBAccounts,
	"adminpages/business.go":             DBAccounts,
	"adminpages/bindings.go":             DBAccounts,
	"liveentry/hub.go":                   DBAccounts,
	"liveentry/cfhealth.go":              DBAccounts,
	"connectivity/registry.go":           DBRegistry,
	"instanceoffers/offers.go":           DBAccounts,
	"seatcheckout/schema.go":             DBAccounts,
	"seatcheckout/refund.go":             DBAccounts,
	"payouts/fees.go":                    DBAccounts,
	"payouts/ledger.go":                  DBAccounts,
	"nodealerts/nodealerts.go":           DBAccounts,
}

var reCreate = regexp.MustCompile(`(?i)CREATE TABLE (?:IF NOT EXISTS )?(?:main\.)?"?([A-Za-z_][A-Za-z0-9_]*)`)

// TestCatalogCoversCentralDDL keeps the inventory closed: every table a
// central package creates must be classified.
func TestCatalogCoversCentralDDL(t *testing.T) {
	seen := 0
	for rel, db := range centralSources {
		raw, err := os.ReadFile(filepath.Join("..", rel))
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		for _, m := range reCreate.FindAllStringSubmatch(string(raw), -1) {
			name := m[1]
			if rel == "identity/store.go" {
				// The central services run the instance profile.
				name = strings.Replace(name, "desktop_", "instance_identity_", 1)
			}
			seen++
			spec, ok := LookupTable(db, name)
			if !ok {
				t.Errorf("%s creates %s (%s) but the storage catalog does not classify it", rel, name, db)
				continue
			}
			if spec.Class != ClassDurable && spec.Class != ClassExpirable {
				t.Errorf("%s: %s has class %q", rel, name, spec.Class)
			}
		}
	}
	if seen < 40 {
		t.Fatalf("source scan found only %d CREATE TABLE statements; scan is broken", seen)
	}
}

// TestCatalogProductionShape pins the table set of the 2026-11-04
// production copy (names only): every one must be classified.
func TestCatalogProductionShape(t *testing.T) {
	prod := map[Database][]string{
		DBAccounts: strings.Fields(`accounts affiliate_clicks affiliate_commissions affiliate_invites
affiliate_payout_requests affiliate_refs affiliate_settings affiliates attempts auth_audit
central_license_facts central_order_licenses central_payment_deliveries central_payment_facts
central_payment_offers central_payment_orders central_payment_receipts central_payment_subscriptions
directory_stats identity_plane im_messages im_threads instance_authorization_handoffs
instance_cloudflare_resources instance_cloudflare_resources_bak_20261104 instance_connector_delivery
instance_directory_links instance_enrollments instance_identity_codes instance_identity_consents
instance_identity_devices instance_identity_proofs instance_identity_rate_limits
instance_identity_site_policy instance_identity_tokens instance_network_policy instance_network_queue
instance_pilot_grants instance_registrations license_authority_bindings oauth_links partner_sites
passkeys runtime_alerts sessions settings sqlite_sequence tickets`),
		DBRegistry: {"onboarding"},
	}
	for db, names := range prod {
		for _, n := range names {
			if _, ok := LookupTable(db, n); !ok {
				t.Errorf("production table %s.%s is not classified", db, n)
			}
		}
	}
}

func TestCatalogClassificationRules(t *testing.T) {
	type key struct {
		db   Database
		name string
	}
	seen := map[key]bool{}
	for _, s := range CentralCatalog {
		k := key{s.DB, s.Name}
		if seen[k] {
			t.Errorf("duplicate catalog entry %s.%s", s.DB, s.Name)
		}
		seen[k] = true
		if s.ValkeyPorted && s.Class != ClassExpirable {
			t.Errorf("%s: ValkeyPorted on a %s table", s.Name, s.Class)
		}
	}
	// End-state rule: sessions, rate limits, one-time tokens and
	// flow state are expirable; accounts and money are durable.
	// Valkey carries only the portal's sessions, tickets and attempts.
	for _, s := range CentralCatalog {
		isPortal := s.Name == "sessions" || s.Name == "tickets" || s.Name == "attempts"
		if (s.Class == ClassExpirable) != (isPortal && s.DB == DBAccounts) {
			t.Errorf("%s.%s class %q: only portal sessions/tickets/attempts are Valkey-class", s.DB, s.Name, s.Class)
		}
	}
	// decision 2026-11-08: TTL tables stay durable with a sweep predicate
	want := map[string]string{
		"instance_identity_codes": "expires_at<=?", "instance_identity_proofs": "expires_at<?",
		"instance_identity_rate_limits": `"window"<?-3600`, "instance_identity_consents": "expires_at<?",
		"instance_enrollments": "expires_at<=?", "instance_authorization_handoffs": "expires_at<=?",
	}
	for n, pred := range want {
		if s, _ := LookupTable(DBAccounts, n); s.Class != ClassDurable || s.Sweep != pred {
			t.Errorf("%s: class %q sweep %q, want durable %q", n, s.Class, s.Sweep, pred)
		}
	}
	if got := len(SweepTables(DBAccounts)); got != len(want) {
		t.Errorf("SweepTables = %d, want %d", got, len(want))
	}
	for _, n := range []string{"accounts", "auth_audit", "affiliate_commissions", "central_payment_orders",
		"stripe_events", "site_subscriptions", "license_authority_bindings", "instance_identity_devices",
		"instance_identity_tokens"} {
		if s, _ := LookupTable(DBAccounts, n); s.Class != ClassDurable {
			t.Errorf("%s must be durable, got %q", n, s.Class)
		}
	}
	for _, n := range []string{"sessions", "tickets", "attempts"} {
		if s, _ := LookupTable(DBAccounts, n); !s.ValkeyPorted {
			t.Errorf("%s: portal Valkey backend exists; mark ValkeyPorted", n)
		}
	}
}

func TestConfigDefaultsAndValidation(t *testing.T) {
	c := DefaultConfig()
	if err := c.Validate(); err != nil {
		t.Fatalf("default config must validate: %v", err)
	}
	if c.Accounts != DurableSQLite || c.Registry != DurableSQLite || c.Ephemeral != EphemeralSQLite {
		t.Fatalf("defaults must stay SQLite: %+v", c)
	}
	bad := c
	bad.Accounts = DurablePostgres
	if err := bad.Validate(); err == nil {
		t.Fatal("accounts-store=postgres without --pg-dsn-file must be refused")
	}
	bad.PostgresDSNFile = "/x"
	if err := bad.Validate(); err != nil {
		t.Fatalf("accounts-store=postgres with a dsn file refused: %v", err)
	}
	bad.AccountsSchema = "Bad Schema"
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid accounts schema accepted")
	}
	bad = c
	bad.Registry = DurablePostgres
	if err := bad.Validate(); err == nil {
		t.Fatal("registry-store=postgres without --pg-dsn-file must be refused")
	}
	bad.PostgresDSNFile = "/x"
	bad.RegistrySchema = "Bad-Schema"
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid schema must be refused")
	}
	bad = c
	bad.Ephemeral = EphemeralValkey
	if err := bad.Validate(); err == nil {
		t.Fatal("ephemeral-store=valkey without --valkey-addr must be refused")
	}
	bad.ValkeyAddr = "127.0.0.1:1"
	if err := bad.Validate(); err != nil {
		t.Fatalf("valid valkey selection refused: %v", err)
	}
	bad.Ephemeral = "memcached"
	if err := bad.Validate(); err == nil {
		t.Fatal("unknown backend must be refused")
	}
}

func TestReadDSNFilePermissions(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "dsn")
	if err := os.WriteFile(p, []byte("postgres://u@h/db\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDSNFile(p); err == nil {
		t.Fatal("world-readable dsn file accepted")
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadDSNFile(p)
	if err != nil || got != "postgres://u@h/db" {
		t.Fatalf("got %q %v", got, err)
	}
	if err := os.WriteFile(p, []byte("a\nb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDSNFile(p); err == nil {
		t.Fatal("multi-line dsn accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDSNFile(link); err == nil {
		t.Fatal("symlinked dsn file accepted")
	}
}

func TestRebind(t *testing.T) {
	cases := map[string]string{
		`SELECT a FROM t WHERE x=? AND y=?`:      `SELECT a FROM t WHERE x=$1 AND y=$2`,
		`UPDATE t SET s='a?b', "q?"=? WHERE k=?`: `UPDATE t SET s='a?b', "q?"=$1 WHERE k=$2`,
		`SELECT 1`:                               `SELECT 1`,
	}
	for in, want := range cases {
		if got := Rebind(DialectPostgres, in); got != want {
			t.Errorf("Rebind(%q) = %q, want %q", in, got, want)
		}
		if got := Rebind(DialectSQLite, in); got != in {
			t.Errorf("sqlite rebind changed %q", in)
		}
	}
}

func TestRegisterFlagsEnvPresets(t *testing.T) {
	t.Setenv("OPENWISES_ACCOUNTS_STORE", "postgres")
	t.Setenv("OPENWISES_PG_DSN_FILE", "/etc/openwises/pg-dsn-customer")
	t.Setenv("OPENWISES_EPHEMERAL_STORE", "valkey")
	t.Setenv("OPENWISES_VALKEY_ADDR", "127.0.0.1:6380")
	var c Config
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	c.RegisterFlags(fs)
	if err := fs.Parse([]string{"--valkey-addr", "127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	if c.Accounts != DurablePostgres || c.PostgresDSNFile != "/etc/openwises/pg-dsn-customer" || c.Ephemeral != EphemeralValkey || c.ValkeyAddr != "127.0.0.1:1" || c.Registry != DurableSQLite {
		t.Fatalf("env presets/flag override: %+v", c)
	}
}

// The money rule (2026-11-11) adds the sharer owed ledger and deducted
// refunds; custom domains were withdrawn, so their table stays out.
func TestCatalogMoneyRuleTables(t *testing.T) {
	for name, comp := range map[string]string{"sharer_owed_entries": "payouts", "seat_refunds": "seatcheckout",
		"platform_order_fees": "payouts"} {
		spec, ok := LookupTable(DBAccounts, name)
		if !ok || spec.Class != ClassDurable || spec.Owner != comp {
			t.Errorf("%s: %+v %v", name, spec, ok)
		}
	}
	if _, ok := LookupTable(DBAccounts, "node_custom_domains"); ok {
		t.Error("node_custom_domains must not be catalogued")
	}
}
