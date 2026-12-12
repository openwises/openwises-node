package configchannel_test

import (
	"context"
	"testing"

	"openwises/platform/internal/configchannel"
)

// accounts.create_test is on the dispatch allow-list and reaches the
// customer account owner over the UID-authenticated wire; the password
// comes back once in the response.
func TestCreateTestAccountDispatch(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.business.AccountAdmin = f.a
	_, path := f.serve(t, "createtest.sock", f.uid)
	transport := configchannel.NewUnixTransport(path, f.uid)
	r, err := transport.Request(ctx, "accounts.create_test", map[string]any{"email": "smoke-a1b2c3d4@example.com", "role": "sharer"}, "operator-claude: release smoke")
	if err != nil {
		t.Fatalf("create_test over the wire: %v", err)
	}
	pw, _ := r["password"].(string)
	uid, _ := r["uid"].(string)
	if r["email"] != "smoke-a1b2c3d4@example.com" || len(pw) < 24 || uid == "" || len(r) != 3 {
		t.Fatal("unexpected response shape")
	}
	if got, err := f.a.Login("smoke-a1b2c3d4@example.com", pw); err != nil || got != uid {
		t.Fatal("created account cannot sign in")
	}
	if _, err := transport.Request(ctx, "accounts.create_test", map[string]any{"email": "e2e-a1b2c3d4@example.com"}, "operator-claude: release smoke"); err == nil {
		t.Fatal("e2e- address accepted over the wire")
	}
	if _, err := transport.Request(ctx, "accounts.create_test", map[string]any{"email": "smoke-a1b2c3d4@example.com"}, "operator-claude: release smoke"); err == nil {
		t.Fatal("existing address accepted over the wire")
	}
	var actor string
	if err := f.a.DB().QueryRow(`SELECT actor FROM auth_audit WHERE action=?`, "account.create_test:"+uid).Scan(&actor); err != nil || actor != "admin-plane:operator-claude: release smoke" {
		t.Fatalf("audit actor %q %v", actor, err)
	}
}
