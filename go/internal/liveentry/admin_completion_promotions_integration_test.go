package liveentry

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/configchannel"
	"openwises/platform/internal/directory"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/portal"
	"openwises/platform/internal/storage"
)

// Synthetic PG/real customer assembly and UID Unix channel; enrollment proof is fixture-seeded.
func TestDirectoryPromotionsPostgresUnixGuardedAssembly(t *testing.T) {
	dsn := os.Getenv("OPENWISES_TEST_QUEUE_PG_DSN")
	if dsn == "" {
		t.Skip("integration: set OPENWISES_TEST_QUEUE_PG_DSN to a dedicated test database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || !strings.Contains(strings.ToLower(cfg.Database), "test") && !strings.Contains(strings.ToLower(cfg.Database), "acceptance") {
		t.Fatal("a dedicated test/acceptance database is required")
	}
	ctx := context.Background()
	id := fmt.Sprintf("%d", time.Now().UnixNano())
	customerSchema, adminSchema, registrySchema := "t_qcustomer_"+id, "t_qadmin_"+id, "t_qregistry_"+id
	raw, err := storage.OpenPostgresSQL(ctx, dsn, "")
	if err != nil {
		t.Fatal("dedicated promotion database unavailable")
	}
	t.Cleanup(func() {
		for _, schema := range []string{customerSchema, adminSchema, registrySchema} {
			if _, err := raw.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`); err != nil {
				t.Error("promotion assembly schema cleanup failed")
			}
		}
		raw.Close()
	})
	if _, err = raw.Exec(`CREATE SCHEMA ` + registrySchema); err != nil {
		t.Fatal(err)
	}
	registryDB, err := storage.OpenPostgresSQL(ctx, dsn, registrySchema)
	if err != nil {
		t.Fatal("promotion registry fixture unavailable")
	}
	defer registryDB.Close()
	open := func(plane portal.Plane, origin, schema string) *portal.Accounts {
		root := filepath.Join(t.TempDir(), "state")
		accounts, err := portal.OpenWith(root, plane, origin, portal.OpenOptions{PostgresDSN: dsn, PostgresSchema: schema})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { accounts.Close() })
		return accounts
	}
	customer := open(portal.PlaneCustomer, portal.CustomerOrigin, customerSchema)
	admin := open(portal.PlaneAdmin, portal.AdminOrigin, adminSchema)
	now := int64(2_000_000_000)
	customer.Clock = func() int64 { return now }
	admin.Clock = customer.Clock
	if err := customer.InsertAccount("promotion-owner", "promotion-owner@example.invalid", "synthetic-promotion-private-password", "buyer", true); err != nil {
		t.Fatal(err)
	}
	if err := admin.InsertAccount("promotion-admin", "promotion-admin@example.invalid", "synthetic-admin-private-password", "admin", true); err != nil {
		t.Fatal(err)
	}
	cf := &queueFixtureCFTransport{}
	assembly, err := BuildCustomerAssembly(customer, writeCFRuntime(t), true, Options{HubEnabled: true, VerifyTokenScope: true, CFTransport: cf, RegistryPostgres: registryDB})
	if err != nil {
		t.Fatal(err)
	}
	if assembly.Hub == nil || assembly.Business.Promotions == nil || assembly.Directory != assembly.Hub.Directory.Directory || !assembly.Hub.ScopeOK {
		t.Fatal("promotion management missing from real customer assembly")
	}
	h := assembly.Hub
	defer h.Registry.Close()
	binding := licensing.Binding{InstanceID: "promotion-instance", OwnerID: "promotion-owner", OrderID: "promotion-order", LicenseID: "promotion-license"}
	if err := h.Authority.InstallApproved(&licensing.AuthoritySnapshot{Binding: binding, Revision: 1, Status: "active", EntitlementEnd: now + 10000}, nil); err != nil {
		t.Fatal(err)
	}
	err = h.Store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		account, err := h.Accounts.LoadAccount(c, "promotion-owner")
		if err != nil || account == nil {
			return errors.New("synthetic owner identity unavailable")
		}
		if _, err = c.Exec(h.Store.SQL(`INSERT INTO desktop_devices(id,issuer,site_id,client_id,user_id,subject,jkt,stamp,scopes,created_at,expires_at,activated_at,revoked_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL)`), "promotion-device", assembly.Config.Origin, assembly.Config.SiteID, identity.InstanceClientID, "promotion-owner", account.Subject, strings.Repeat("a", 43), account.PasswordStamp, `["license:heartbeat"]`, now, now+10000, now); err != nil {
			return err
		}
		if _, err = c.Exec(`INSERT INTO instance_registrations(issuer,site_id,instance_id,owner_id,order_id,license_id,device_id,binding_revision,last_issued_at) VALUES(?,?,?,?,?,?,?,?,?)`, assembly.Config.Origin, assembly.Config.SiteID, binding.InstanceID, binding.OwnerID, binding.OrderID, binding.LicenseID, "promotion-device", int64(1), now); err != nil {
			return err
		}
		if _, err = c.Exec(`INSERT INTO instance_network_policy VALUES(?,?,?,?,?)`, binding.InstanceID, binding.OwnerID, "promotion-device", 1, now); err != nil {
			return err
		}
		_, err = c.Exec(`INSERT INTO instance_network_queue(instance_id,owner_id,device_id,sequence,seen_at,payload,digest,published_sequence,published_digest) VALUES(?,?,?,?,?,?,?,?,?)`, binding.InstanceID, binding.OwnerID, "promotion-device", 1, now, `["8.8.8.8"]`, "synthetic-digest", 1, "synthetic-digest")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	rawExec := func(t *testing.T, statement string, args ...any) {
		t.Helper()
		if _, err := customer.DB().Exec(statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	enrolled, err := h.Registry.Enroll(binding.InstanceID, binding.OwnerID, []string{"8.8.8.8"}, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	hostname := enrolled["hostname"].(string)
	if _, err = registryDB.Exec(`UPDATE onboarding SET state='published',checked_at=$1 WHERE instance_id=$2`, now, binding.InstanceID); err != nil {
		t.Fatal(err)
	}
	if err = h.Directory.Publish(binding.InstanceID, hostname, "synthetic-publication", now); err != nil {
		t.Fatal(err)
	}
	rawExec(t, `UPDATE partner_sites SET country='VN',featured=1 WHERE domain=?`, hostname)
	if err = assembly.Directory.Deployed("ordinary-listing", binding.OwnerID, "ordinary.example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	if !h.Reports.Visible(binding.InstanceID) || !assembly.Directory.PromotionAllowed(hostname, binding.OwnerID) {
		t.Fatal("synthetic fixture lacks actual service authority eligibility")
	}
	runtime := filepath.Join(t.TempDir(), "ipc")
	if err = os.Mkdir(runtime, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(runtime, "promotion.sock")
	server, err := configchannel.NewServer(socket, customer, assembly.Business, assembly.businessAccounts, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	managed, err := adminpages.NewManagedBusiness(managedAccess{a: admin}, configchannel.NewUnixTransport(socket, os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	session := map[string]any{"uid": "promotion-admin", "auth_at": now}
	list := func(t *testing.T) adminpages.DirectoryPromotionPage {
		page, err := managed.DirectoryPromotions(ctx, session, hostname, 0)
		if err != nil || len(page.Rows) != 1 {
			t.Fatal("actual customer/UID promotion list failed", err)
		}
		return page
	}
	page := list(t)
	if page.Rows[0]["eligible"] != true {
		t.Fatal("actual eligibility lost in management channel")
	}
	providerCalls := cf.calls
	payload := map[string]any{"domain": hostname, "owner_id": binding.OwnerID, "revision": int64(0), "enabled": true, "ordinal": int64(2), "starts_at": now - 1, "ends_at": now + 10, "confirm": true}
	if err = managed.SaveDirectoryPromotion(ctx, session, payload); err != nil {
		t.Fatal(err)
	}
	var conflict *adminpages.DirectoryPromotionConflict
	if err = managed.SaveDirectoryPromotion(ctx, session, payload); !errors.As(err, &conflict) {
		t.Fatal("stale replay lost typed CAS conflict", err)
	}
	assertPublic := func(t *testing.T, promoted, managedVisible bool) {
		t.Helper()
		rows, err := assembly.Directory.Public()
		if err != nil {
			t.Fatal(err)
		}
		found, ordinary := false, false
		for _, row := range rows {
			if row.Domain == "ordinary.example.com" {
				ordinary = true
			}
			if row.Domain == hostname {
				found = true
				if row.Promoted != promoted {
					t.Fatal("actual guarded public promotion mismatch")
				}
			}
		}
		if found != managedVisible || !ordinary {
			t.Fatal("managed filter or unmanaged ordinary listing changed")
		}
	}
	assertPublic(t, true, true)
	for _, lang := range []string{"zh", "en"} {
		body, err := assembly.Directory.Render(lang, directory.RenderOpts{})
		label := "推广"
		if lang == "en" {
			label = "Promoted"
		}
		if err != nil || !strings.Contains(body, label) || !strings.Contains(body, `data-node-sort`) {
			t.Fatal("actual Go renderer did not consume promotion and visitor latency features")
		}
	}
	payload["revision"] = int64(1)
	for _, gate := range []string{"consent", "disabled-owner", "credential-stamp", "license", "heartbeat", "public-proof"} {
		t.Run(gate, func(t *testing.T) {
			switch gate {
			case "consent":
				rawExec(t, `UPDATE instance_network_policy SET allowed=0 WHERE instance_id=?`, binding.InstanceID)
			case "disabled-owner":
				rawExec(t, `UPDATE accounts SET disabled=1 WHERE id=?`, binding.OwnerID)
			case "credential-stamp":
				rawExec(t, `UPDATE instance_identity_devices SET stamp='synthetic-invalid-stamp' WHERE id='promotion-device'`)
			case "license":
				rawExec(t, `UPDATE license_authority_bindings SET entitlement_end=? WHERE instance_id=?`, now-1, binding.InstanceID)
			case "heartbeat":
				rawExec(t, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id=?`, now-directory.NodeOnlineWindow-1, binding.InstanceID)
			case "public-proof":
				if _, err = registryDB.Exec(`UPDATE onboarding SET checked_at=$1 WHERE instance_id=$2`, now-61, binding.InstanceID); err != nil {
					t.Fatal(err)
				}
			}
			if list(t).Rows[0]["eligible"] != false {
				t.Fatal("stale current authority exposed eligible promotion")
			}
			var ineligible *adminpages.DirectoryPromotionIneligible
			if err = managed.SaveDirectoryPromotion(ctx, session, payload); !errors.As(err, &ineligible) {
				t.Fatal("current authority refusal lost on Unix channel", err)
			}
			assertPublic(t, false, gate == "heartbeat")
			switch gate {
			case "consent":
				rawExec(t, `UPDATE instance_network_policy SET allowed=1 WHERE instance_id=?`, binding.InstanceID)
			case "disabled-owner":
				rawExec(t, `UPDATE accounts SET disabled=0 WHERE id=?`, binding.OwnerID)
			case "credential-stamp":
				err = h.Store.WithConn(func(c *identity.Conn) error {
					account, e := h.Accounts.LoadAccount(c, binding.OwnerID)
					if e != nil || account == nil {
						return errors.New("fixture identity unavailable")
					}
					_, e = c.Exec(h.Store.SQL(`UPDATE desktop_devices SET stamp=? WHERE id='promotion-device'`), account.PasswordStamp)
					return e
				})
				if err != nil {
					t.Fatal(err)
				}
			case "license":
				rawExec(t, `UPDATE license_authority_bindings SET entitlement_end=? WHERE instance_id=?`, now+10000, binding.InstanceID)
			case "heartbeat":
				rawExec(t, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id=?`, now, binding.InstanceID)
			case "public-proof":
				if _, err = registryDB.Exec(`UPDATE onboarding SET checked_at=$1 WHERE instance_id=$2`, now, binding.InstanceID); err != nil {
					t.Fatal(err)
				}
			}
			assertPublic(t, true, true)
		})
	}
	// The legacy manual-visibility fallback without a policy cannot supply
	// new promotion authority, even with a still-published registry record.
	for _, kind := range []string{"manual-no-policy", "manual-disabled-owner", "manual-stamp", "manual-license"} {
		t.Run(kind, func(t *testing.T) {
			rawExec(t, `DELETE FROM instance_network_policy WHERE instance_id=?`, binding.InstanceID)
			switch kind {
			case "manual-disabled-owner":
				rawExec(t, `UPDATE accounts SET disabled=1 WHERE id=?`, binding.OwnerID)
			case "manual-stamp":
				rawExec(t, `UPDATE instance_identity_devices SET stamp='synthetic-invalid-stamp' WHERE id='promotion-device'`)
			case "manual-license":
				rawExec(t, `UPDATE license_authority_bindings SET entitlement_end=? WHERE instance_id=?`, now-1, binding.InstanceID)
			}
			if assembly.Directory.PromotionAllowed(hostname, binding.OwnerID) {
				t.Fatal("legacy manual visibility minted new promotion authority")
			}
			var ineligible *adminpages.DirectoryPromotionIneligible
			if err = managed.SaveDirectoryPromotion(ctx, session, payload); !errors.As(err, &ineligible) {
				t.Fatal("manual authority refusal did not survive management channel", err)
			}
			switch kind {
			case "manual-disabled-owner":
				rawExec(t, `UPDATE accounts SET disabled=0 WHERE id=?`, binding.OwnerID)
			case "manual-stamp":
				err = h.Store.WithConn(func(c *identity.Conn) error {
					account, e := h.Accounts.LoadAccount(c, binding.OwnerID)
					if e != nil || account == nil {
						return errors.New("fixture identity unavailable")
					}
					_, e = c.Exec(h.Store.SQL(`UPDATE desktop_devices SET stamp=? WHERE id='promotion-device'`), account.PasswordStamp)
					return e
				})
				if err != nil {
					t.Fatal(err)
				}
			case "manual-license":
				rawExec(t, `UPDATE license_authority_bindings SET entitlement_end=? WHERE instance_id=?`, now+10000, binding.InstanceID)
			}
			rawExec(t, `INSERT INTO instance_network_policy VALUES(?,?,?,?,?)`, binding.InstanceID, binding.OwnerID, "promotion-device", 1, now)
			assertPublic(t, true, true)
		})
	}
	now += 10
	assertPublic(t, false, true)
	var legacy int64
	if err = customer.DB().QueryRow(`SELECT featured FROM partner_sites WHERE domain=?`, hostname).Scan(&legacy); err != nil || legacy != 0 {
		t.Fatal("old renderer rollback would resurrect promotion")
	}
	payload["enabled"] = false
	if err = managed.SaveDirectoryPromotion(ctx, session, payload); err != nil {
		t.Fatal(err)
	}
	var audits int64
	if err = customer.DB().QueryRow(`SELECT count(*) FROM directory_promotion_audit WHERE domain=?`, hostname).Scan(&audits); err != nil || audits != 2 {
		t.Fatal("exact-once promotion audit mismatch")
	}
	var ordinal, start, end int64
	if err = customer.DB().QueryRow(`SELECT ordinal,starts_at,ends_at FROM directory_promotion_audit WHERE domain=? AND revision=1`, hostname).Scan(&ordinal, &start, &end); err != nil || ordinal != 2 || start != now-11 || end != now {
		t.Fatal("audit omitted scheduled configuration")
	}
	// Real PostgreSQL must roll back schedule, legacy display metadata and
	// both audits when the durable schedule audit refuses the write.
	if _, err = raw.Exec(`CREATE FUNCTION ` + customerSchema + `.reject_promotion_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic audit refusal'; END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err = raw.Exec(`CREATE TRIGGER reject_promotion_audit BEFORE INSERT ON ` + customerSchema + `.directory_promotion_audit FOR EACH ROW EXECUTE FUNCTION ` + customerSchema + `.reject_promotion_audit()`); err != nil {
		t.Fatal(err)
	}
	rawExec(t, `UPDATE partner_sites SET featured=1 WHERE domain=?`, hostname)
	payload["revision"] = int64(2)
	payload["ordinal"] = int64(9)
	if err = managed.SaveDirectoryPromotion(ctx, session, payload); err == nil {
		t.Fatal("PostgreSQL audit refusal was ignored")
	}
	var revision int64
	if err = customer.DB().QueryRow(`SELECT revision,ordinal FROM directory_promotions WHERE domain=?`, hostname).Scan(&revision, &ordinal); err != nil || revision != 2 || ordinal != 2 {
		t.Fatal("unaudited PostgreSQL schedule changed")
	}
	if err = customer.DB().QueryRow(`SELECT featured FROM partner_sites WHERE domain=?`, hostname).Scan(&legacy); err != nil || legacy != 1 {
		t.Fatal("failed audit did not roll back legacy metadata change")
	}
	if _, err = raw.Exec(`DROP FUNCTION ` + customerSchema + `.reject_promotion_audit() CASCADE`); err != nil {
		t.Fatal(err)
	}
	rawExec(t, `UPDATE partner_sites SET featured=0 WHERE domain=?`, hostname)
	// Two actual Unix requests with one revision have exactly one winner.
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { results <- managed.SaveDirectoryPromotion(ctx, session, payload) }()
	}
	winners, conflicts := 0, 0
	for i := 0; i < 2; i++ {
		e := <-results
		var changed *adminpages.DirectoryPromotionConflict
		switch {
		case e == nil:
			winners++
		case errors.As(e, &changed):
			conflicts++
		default:
			t.Fatal("unexpected concurrent PG promotion outcome", e)
		}
	}
	if winners != 1 || conflicts != 1 {
		t.Fatal("concurrent PostgreSQL CAS did not produce one winner")
	}
	if err = customer.DB().QueryRow(`SELECT count(*) FROM directory_promotion_audit WHERE domain=?`, hostname).Scan(&audits); err != nil || audits != 3 {
		t.Fatal("PostgreSQL retry/concurrency duplicated or lost audit")
	}
	if cf.calls != providerCalls {
		t.Fatal("promotion management performed provider action")
	}
	wrongPeer := configchannel.NewUnixTransport(socket, os.Getuid()+1)
	if _, err = wrongPeer.Request(ctx, "directory.promotions_save", payload, "promotion-admin"); err == nil {
		t.Fatal("wrong service UID accepted mutation")
	}
}
