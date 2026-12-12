package liveentry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/configchannel"
	"openwises/platform/internal/hub"
	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/portal"
	"openwises/platform/internal/storage"
)

type queueFixtureCFTransport struct{ calls int }

func (f *queueFixtureCFTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.calls++
	return (scopeTransport{}).RoundTrip(req)
}

// Real customer/admin account owners, real hub.Service/authority, PostgreSQL
// durable state and the dual-UID Unix channel. Only Cloudflare HTTP is fake;
// no actual node, network proof, production identity or provider is used.
func TestAdminCompletionQueuePostgresUnixAssembly(t *testing.T) {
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
		t.Fatal("dedicated queue database unavailable")
	}
	t.Cleanup(func() {
		for _, schema := range []string{customerSchema, adminSchema, registrySchema} {
			if _, err := raw.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`); err != nil {
				t.Error("queue assembly schema cleanup failed")
			}
		}
		raw.Close()
	})
	if _, err = raw.Exec(`CREATE SCHEMA ` + registrySchema); err != nil {
		t.Fatal(err)
	}
	registryDB, err := storage.OpenPostgresSQL(ctx, dsn, registrySchema)
	if err != nil {
		t.Fatal("queue registry fixture unavailable")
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
	if err := customer.InsertAccount("queue-owner", "queue-owner@example.invalid", "synthetic-queue-private-password", "buyer", true); err != nil {
		t.Fatal(err)
	}
	if err := admin.InsertAccount("queue-admin", "queue-admin@example.invalid", "synthetic-admin-private-password", "admin", true); err != nil {
		t.Fatal(err)
	}
	cf := &queueFixtureCFTransport{}
	assembly, err := BuildCustomerAssembly(customer, writeCFRuntime(t), true, Options{HubEnabled: true, VerifyTokenScope: true, CFTransport: cf, RegistryPostgres: registryDB})
	if err != nil {
		t.Fatal(err)
	}
	if assembly.Hub == nil || assembly.Business.NodeQueue == nil || !assembly.Hub.ScopeOK {
		t.Fatal("queue management missing from real customer assembly")
	}
	h := assembly.Hub
	defer h.Registry.Close()
	binding := licensing.Binding{InstanceID: "queue-instance", OwnerID: "queue-owner", OrderID: "queue-order", LicenseID: "queue-license"}
	if err := h.Authority.InstallApproved(&licensing.AuthoritySnapshot{Binding: binding, Revision: 1, Status: "active", EntitlementEnd: now + 10000}, nil); err != nil {
		t.Fatal(err)
	}
	err = h.Store.WithConn(func(c *identity.Conn) error {
		if err := c.BeginImmediate(); err != nil {
			return err
		}
		account, err := h.Accounts.LoadAccount(c, "queue-owner")
		if err != nil || account == nil {
			return errors.New("synthetic owner identity unavailable")
		}
		if _, err = c.Exec(h.Store.SQL(`INSERT INTO desktop_devices(id,issuer,site_id,client_id,user_id,subject,jkt,stamp,scopes,created_at,expires_at,activated_at,revoked_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL)`), "queue-device", assembly.Config.Origin, assembly.Config.SiteID, identity.InstanceClientID, "queue-owner", account.Subject, strings.Repeat("a", 43), account.PasswordStamp, "license:heartbeat", now, now+10000, now); err != nil {
			return err
		}
		if _, err = c.Exec(`INSERT INTO instance_registrations(issuer,site_id,instance_id,owner_id,order_id,license_id,device_id,binding_revision) VALUES(?,?,?,?,?,?,?,?)`, assembly.Config.Origin, assembly.Config.SiteID, binding.InstanceID, binding.OwnerID, binding.OrderID, binding.LicenseID, "queue-device", int64(1)); err != nil {
			return err
		}
		if _, err = c.Exec(`INSERT INTO instance_network_policy VALUES(?,?,?,?,?)`, binding.InstanceID, binding.OwnerID, "queue-device", 1, now); err != nil {
			return err
		}
		_, err = c.Exec(`INSERT INTO instance_network_queue(instance_id,owner_id,device_id,sequence,seen_at,payload,digest,queue_state,attempts,next_at,lease_until,terminal_at,last_failure) VALUES(?,?,?,?,?,?,?,'dead',9,?,?,?,'reconcile_failed')`, binding.InstanceID, binding.OwnerID, "queue-device", 1, now, `["8.8.8.8"]`, "synthetic-digest", hub.QueueParkedUntil, hub.QueueParkedUntil, now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime := filepath.Join(t.TempDir(), "ipc")
	if err := os.Mkdir(runtime, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(runtime, "queue.sock")
	server, err := configchannel.NewServer(socket, customer, assembly.Business, assembly.businessAccounts, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	defer server.Close()
	transport := configchannel.NewUnixTransport(socket, os.Getuid())
	managed, err := adminpages.NewManagedBusiness(managedAccess{a: admin}, transport)
	if err != nil {
		t.Fatal(err)
	}
	session := map[string]any{"uid": "queue-admin", "auth_at": now}
	list := func() adminpages.NodeTaskPage {
		page, err := managed.NodeTasks(ctx, session, "all", "queue-instance", 0)
		if err != nil || len(page.Rows) != 1 {
			t.Fatal("real UID/SQL queue projection failed")
		}
		return page
	}
	page := list()
	revision, _ := page.Rows[0]["revision"].(int64)
	providerCalls := cf.calls
	action := map[string]any{"instance_id": binding.InstanceID, "revision": revision, "action": "retry", "confirm": true}
	if err := managed.ChangeNodeTask(ctx, session, action); err != nil {
		t.Fatal(err)
	}
	var conflict *adminpages.NodeQueueConflict
	if err := managed.ChangeNodeTask(ctx, session, action); !errors.As(err, &conflict) {
		t.Fatal("Unix channel lost current-revision conflict")
	}
	page = list()
	if page.Rows[0]["state"] != "ready" || h.Reports.Visible(binding.InstanceID) {
		t.Fatal("real redrive prematurely published")
	}
	revision, _ = page.Rows[0]["revision"].(int64)
	action["revision"] = revision
	action["action"] = "stop"
	if err := managed.ChangeNodeTask(ctx, session, action); err != nil {
		t.Fatal(err)
	}
	page = list()
	if page.Rows[0]["state"] != "stopped" {
		t.Fatal("real queue stop not persisted")
	}
	revision, _ = page.Rows[0]["revision"].(int64)
	action["revision"] = revision
	action["action"] = "retry"
	if _, err := customer.DB().Exec(`UPDATE license_authority_bindings SET entitlement_end=? WHERE instance_id=?`, now-1, binding.InstanceID); err != nil {
		t.Fatal(err)
	}
	if err := managed.ChangeNodeTask(ctx, session, action); err == nil {
		t.Fatal("expired real authority revived over Unix channel")
	}
	wrongPeer := configchannel.NewUnixTransport(socket, os.Getuid()+1)
	if _, err := wrongPeer.Request(ctx, "nodes.queue_list", map[string]any{"state": "all", "q": "", "offset": int64(0), "limit": int64(25)}, "queue-admin"); err == nil {
		t.Fatal("wrong service UID accepted")
	}
	deniedSocket := filepath.Join(runtime, "denied.sock")
	denied, err := configchannel.NewServer(deniedSocket, customer, assembly.Business, assembly.businessAccounts, os.Getuid()+1)
	if err != nil {
		t.Fatal(err)
	}
	go denied.Serve()
	defer denied.Close()
	if _, err := configchannel.NewUnixTransport(deniedSocket, os.Getuid()).Request(ctx, "nodes.queue_action", action, "queue-admin"); err == nil {
		t.Fatal("wrong administrator peer UID accepted")
	}
	if cf.calls != providerCalls {
		t.Fatal("queue management contacted a provider")
	}
	var audits int
	if err := customer.DB().QueryRow(`SELECT count(*) FROM instance_network_queue_audit WHERE instance_id=?`, binding.InstanceID).Scan(&audits); err != nil || audits != 2 {
		t.Fatal("real queue action audit missing or duplicated")
	}
}
