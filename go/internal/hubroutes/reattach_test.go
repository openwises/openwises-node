package hubroutes

import (
	"database/sql"
	"path/filepath"
	"testing"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/nodeinstall"
)

// -16: the bind after a reattaching exchange replaces the device (the
// instance is registered already); the network consent of the bind
// follows the owner's 自动联网 switch and an administrator's suspension.
func TestAutoConfirmReattachAndNetwork(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clock := int64(300)
	ni := &nodeinstall.Service{DB: db, Now: func() int64 { return clock }}
	if err := ni.Initialize(); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE auth_audit(actor TEXT,action TEXT,at INTEGER)`,
		`CREATE TABLE license_authority_bindings(instance_id TEXT PRIMARY KEY,owner_id TEXT,order_id TEXT,license_id TEXT,revision INTEGER,entitlement_end INTEGER,status TEXT)`,
		`CREATE TABLE instance_registrations(instance_id TEXT,device_id TEXT)`,
		`CREATE TABLE node_suspensions(instance_id TEXT PRIMARY KEY,reason TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL,prev_listed INTEGER NOT NULL DEFAULT -1,created INTEGER NOT NULL)`,
		`INSERT INTO license_authority_bindings VALUES('inst-a','alice','o','l',1,9999999999,'active'),('inst-b','alice','o','l',1,9999999999,'active')`,
		`INSERT INTO instance_registrations VALUES('inst-a','d0'),('inst-b','d0')`,
		// alice's code reattached inst-a at 250; inst-b had a plain re-install code.
		`INSERT INTO node_install_codes VALUES('h1','alice','o',100,4000,250,'inst-a'),('h2','alice','o',100,4000,250,'inst-b')`,
		`INSERT INTO node_reattached VALUES('h1','inst-a','alice',250)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	nc := &nodeconfig.Service{DB: db, Now: func() int64 { return clock }}
	if err := nc.Initialize(); err != nil {
		t.Fatal(err)
	}
	var reattached []string
	var network []bool
	rt := &Runtime{Service: testService(t), NodeConfig: nc, Install: ni,
		confirmFor: func(owner, rid string) (*identity.IssueResult, error) {
			return nil, identity.NewPairingError("instance_already_bound", 409)
		},
		reattachFor: func(owner, rid string) (*identity.IssueResult, error) {
			reattached = append(reattached, owner+"|"+rid)
			return &identity.IssueResult{Code: "c", DeviceID: "d1", State: "s"}, nil
		},
		finish: func(rid, iid, owner string, r *identity.IssueResult, n bool) (bool, error) {
			network = append(network, n)
			return n, nil
		}}
	if !rt.autoConfirm("inst-a", "req-1") || len(reattached) != 1 || reattached[0] != "alice|req-1" || !network[0] {
		t.Fatalf("reattach bind: %v %v", reattached, network)
	}
	// No reattaching exchange: a registered instance is not taken over.
	if rt.autoConfirm("inst-b", "req-2") || len(reattached) != 1 {
		t.Fatal("registered instance taken over without a reattach")
	}
	// Owner switched 自动联网 off: bound, no network consent.
	if err := ni.SetAutoNetwork("alice", "inst-a", false); err != nil {
		t.Fatal(err)
	}
	if !rt.autoConfirm("inst-a", "req-3") || network[len(network)-1] {
		t.Fatal("bind recorded network consent against the owner's switch")
	}
	if err := ni.SetAutoNetwork("alice", "inst-a", true); err != nil {
		t.Fatal(err)
	}
	// Suspended by an administrator: no automatic network consent.
	if _, err := db.Exec(`INSERT INTO node_suspensions(instance_id,actor,created) VALUES('inst-a','admin',1)`); err != nil {
		t.Fatal(err)
	}
	if !rt.autoConfirm("inst-a", "req-4") || network[len(network)-1] {
		t.Fatal("bind re-enabled networking of a suspended node")
	}
	// After the reattach window the instance is not taken over.
	clock = 250 + nodeinstall.ReattachWindow + 1
	if rt.autoConfirm("inst-a", "req-5") {
		t.Fatal("reattach outside its window")
	}
}
