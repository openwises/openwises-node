package configchannel_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/configchannel"
	"openwises/platform/internal/licensing"
)

// accounts.delete_test is on the dispatch allow-list: over the real
// UID-authenticated wire it deletes a create_test account, refuses a real
// one, and a busy refusal crosses as the typed test_account_busy error.
func TestDeleteTestAccountDispatch(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.business.AccountAdmin = f.a
	_, path := f.serve(t, "deletetest.sock", f.uid)
	transport := configchannel.NewUnixTransport(path, f.uid)
	const actor = "operator-claude: release smoke"
	db := f.a.DB()
	for _, s := range strings.Split(licensing.AuthoritySchema, ";\n") {
		if strings.TrimSpace(s) != "" {
			if _, err := db.Exec(s); err != nil {
				t.Fatal(err)
			}
		}
	}
	r, err := transport.Request(ctx, "accounts.create_test", map[string]any{"email": "smoke-a1b2c3d4@example.com"}, actor)
	if err != nil {
		t.Fatalf("create_test: %v", err)
	}
	uid, _ := r["uid"].(string)
	pw, _ := r["password"].(string)

	// Busy over the wire: a live node.
	if _, err := db.Exec(`INSERT INTO license_authority_bindings(instance_id,owner_id,order_id,license_id,revision,entitlement_end,status) VALUES('inst-w',?,'ord-w','lic-w',1,1,'active')`, uid); err != nil {
		t.Fatal(err)
	}
	var busy *adminpages.TestAccountBusy
	if _, err := transport.Request(ctx, "accounts.delete_test", map[string]any{"uid": uid}, actor); !errors.As(err, &busy) {
		t.Fatalf("busy over the wire: %v", err)
	}
	if _, err := db.Exec(`UPDATE license_authority_bindings SET status='revoked'`); err != nil {
		t.Fatal(err)
	}

	r, err = transport.Request(ctx, "accounts.delete_test", map[string]any{"uid": uid}, actor)
	if err != nil || len(r) != 2 || r["uid"] != uid || r["state"] != "deleted" {
		t.Fatalf("delete_test over the wire: %v %v", r, err)
	}
	if _, err := f.a.Login("smoke-a1b2c3d4@example.com", pw); err == nil {
		t.Fatal("deleted account still signs in")
	}
	var auditActor string
	if err := db.QueryRow(`SELECT actor FROM auth_audit WHERE action=?`, "account.delete_test:"+uid).Scan(&auditActor); err != nil || auditActor != "admin-plane:"+actor {
		t.Fatalf("audit actor %q %v", auditActor, err)
	}
	// A real account (fixture alice, given a 32-hex id) is refused.
	const realUID = "0123456789abcdef0123456789abcdef"
	if _, err := db.Exec(`UPDATE accounts SET id=? WHERE id='u_alice'`, realUID); err != nil {
		t.Fatal(err)
	}
	if _, err := transport.Request(ctx, "accounts.delete_test", map[string]any{"uid": realUID}, actor); err == nil || errors.As(err, &busy) {
		t.Fatalf("real account over the wire: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM accounts WHERE id=?`, realUID).Scan(&n); err != nil || n != 1 {
		t.Fatal("real account deleted")
	}
}
