package hubroutes

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/nodeconfig"

	_ "modernc.org/sqlite"
)

// -14b/-15c1: the enroll hook confirms through ConfirmFor + the shared
// finish step only when nodeconfig allows it (the bound account's own
// install code; no switch since -15c1), and logs the confirmation.
func TestAutoConfirmHook(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`CREATE TABLE auth_audit(actor TEXT,action TEXT,at INTEGER)`,
		`CREATE TABLE license_authority_bindings(instance_id TEXT PRIMARY KEY,owner_id TEXT,order_id TEXT,license_id TEXT,revision INTEGER,entitlement_end INTEGER,status TEXT)`,
		`CREATE TABLE node_install_codes(code_hash TEXT PRIMARY KEY,owner_id TEXT NOT NULL,order_id TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,used_at INTEGER,instance_id TEXT)`,
		`INSERT INTO license_authority_bindings VALUES('inst-a','alice','o','l',1,9999999999,'active')`,
		`INSERT INTO node_install_codes VALUES('h','alice','o',100,4000,200,'inst-a')`,
		`INSERT INTO license_authority_bindings VALUES('inst-b','bob','o','l',1,9999999999,'active')`,
		`INSERT INTO node_install_codes VALUES('h2','alice','o',100,4000,200,'inst-b')`,
		// inst-old: alice's own code used long ago, bind still pending (never registered).
		`INSERT INTO license_authority_bindings VALUES('inst-old','alice','o','l',1,9999999999,'active')`,
		`INSERT INTO node_install_codes VALUES('h3','alice','o',100,4000,150,'inst-old')`,
		`CREATE TABLE instance_registrations(instance_id TEXT,device_id TEXT)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	clock := int64(300)
	nc := &nodeconfig.Service{DB: db, Now: func() int64 { return clock }}
	if err := nc.Initialize(); err != nil {
		t.Fatal(err)
	}
	var confirmed, finished []string
	var network bool
	rt := &Runtime{Service: testService(t), NodeConfig: nc,
		confirmFor: func(owner, rid string) (*identity.IssueResult, error) {
			confirmed = append(confirmed, owner+"|"+rid)
			return &identity.IssueResult{Code: "c", DeviceID: "d", State: "s"}, nil
		},
		finish: func(rid, iid, owner string, r *identity.IssueResult, n bool) (bool, error) {
			finished, network = append(finished, rid+"|"+iid+"|"+owner), n
			return n, nil
		}}
	// A node bound to another account than the code's: not confirmed, the
	// bound owner is asked by mail once (a second check-in adds nothing).
	if rt.autoConfirm("inst-b", "req-1") || len(confirmed) != 0 {
		t.Fatal("foreign code: confirmed")
	}
	if rt.autoConfirm("inst-b", "req-1b") || len(confirmed) != 0 {
		t.Fatal("foreign code: confirmed on the second check-in")
	}
	var asks int
	_ = db.QueryRow(`SELECT count(*) FROM node_bind_ask WHERE instance_id='inst-b' AND owner_id='bob' AND request_id='req-1'`).Scan(&asks)
	if asks != 1 {
		t.Fatalf("bind asks = %d, want 1", asks)
	}
	if !rt.autoConfirm("inst-a", "req-2") || len(confirmed) != 1 || confirmed[0] != "alice|req-2" ||
		len(finished) != 1 || finished[0] != "req-2|inst-a|alice" || !network {
		t.Fatalf("on: %v %v %v", confirmed, finished, network)
	}
	var logged, audits int
	_ = db.QueryRow(`SELECT count(*) FROM node_autoconfirm_log WHERE request_id='req-2' AND owner_id='alice'`).Scan(&logged)
	_ = db.QueryRow(`SELECT count(*) FROM auth_audit WHERE action='node.autoconfirmed:inst-a:request=req-2'`).Scan(&audits)
	if logged != 1 || audits != 1 {
		t.Fatalf("log %d audit %d", logged, audits)
	}
	// A bind left pending from before (own code, used long ago, never
	// registered) confirms on its next check-in, with the unbind mail.
	clock = 100000
	if !rt.autoConfirm("inst-old", "req-old") || confirmed[len(confirmed)-1] != "alice|req-old" {
		t.Fatalf("existing pending own-code bind: %v", confirmed)
	}
	_ = db.QueryRow(`SELECT count(*) FROM node_autoconfirm_log WHERE request_id='req-old'`).Scan(&logged)
	if logged != 1 {
		t.Fatal("existing pending bind not logged for the unbind mail")
	}
	// The bound owner answers 「是我的」: the next check-in confirms, with
	// no second (unbind) mail.
	if _, err := nc.AnswerBindAsk(context.Background(), "req-1", nodeconfig.BindAskMine); err != nil {
		t.Fatal(err)
	}
	if !rt.autoConfirm("inst-b", "req-1c") || confirmed[len(confirmed)-1] != "bob|req-1c" {
		t.Fatalf("approved ask: %v", confirmed)
	}
	_ = db.QueryRow(`SELECT count(*) FROM node_autoconfirm_log WHERE request_id='req-1c'`).Scan(&logged)
	if logged != 0 {
		t.Fatal("approved ask mailed again")
	}
	// Without node config the hook is off.
	off := &Runtime{Service: rt.Service, confirmFor: rt.confirmFor, finish: rt.finish}
	if off.autoConfirm("inst-a", "req-3") {
		t.Fatal("no node config: confirmed")
	}
}
