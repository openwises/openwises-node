package configchannel_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/affiliate"
	"openwises/platform/internal/configchannel"
)

// This is the real UID-authenticated Unix transport, not a simulated provider
// signature or a live PayPal connection. Provider settlement proofs remain in
// the existing canonical affiliate state machine and its fake-provider tests.
func TestReferralManagementUIDAuthenticatedWireAndExactOwner(t *testing.T) {
	t.Setenv("AFFILIATE_PAYPAL_CLIENT_ID", "")
	t.Setenv("AFFILIATE_PAYPAL_CLIENT_SECRET", "")
	f := newFixture(t)
	ctx := context.Background()
	var calls atomic.Int64
	aff, err := affiliate.NewService(f.port, func(string, string, map[string]string, []byte) (any, error) {
		calls.Add(1)
		return nil, errors.New("synthetic no network")
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"kind": "payouts", "status": "all", "offset": int64(0), "limit": int64(10)}
	request := map[string]any{"operation": "referrals.manage_read", "payload": payload, "actor": "finance-operator"}
	if _, err = configchannel.Dispatch(ctx, f.a, f.business, f.port, request); err == nil {
		t.Fatal("missing manager accepted")
	}
	f.business.ReferralManagement, err = adminpages.NewReferralManagement(f.port, aff)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.a.DB().Exec(`INSERT INTO affiliate_payout_requests(id,affiliate_user,amount,currency,method,address,status,created) VALUES(1,'u_alice',3000,'USD','paypal','alice@example.com','pending',2000000000)`); err != nil {
		t.Fatal(err)
	}
	_, path := f.serve(t, "referrals.sock", f.uid)
	transport := configchannel.NewUnixTransport(path, f.uid)
	page, err := transport.Request(ctx, "referrals.manage_read", payload, "finance-operator")
	if err != nil || len(page["rows"].([]any)) != 1 || calls.Load() != 0 {
		t.Fatal("wire projection failed or reached provider")
	}
	badPeer := configchannel.NewUnixTransport(path, f.uid+1)
	action := map[string]any{"action": "payout_reject", "id": int64(1), "note": "fixture decision"}
	if _, err = badPeer.Request(ctx, "referrals.manage_action", action, "finance-operator"); err == nil {
		t.Fatal("wrong service peer allowed mutation")
	}
	if _, err = transport.Request(ctx, "referrals.manage_action", action, "finance-operator"); err != nil {
		t.Fatal(err)
	}
	var st string
	if err = f.a.DB().QueryRow(`SELECT status FROM affiliate_payout_requests WHERE id=1`).Scan(&st); err != nil || st != "rejected" || calls.Load() != 0 {
		t.Fatal("wire rejection failed or paid money")
	}
	request["operation"] = "referrals.configure_provider"
	if _, err = configchannel.Dispatch(ctx, f.a, f.business, f.port, request); err == nil {
		t.Fatal("unknown financial operation accepted")
	}
	other := newFixture(t)
	if _, err = adminpages.NewReferralManagement(other.port, aff); err == nil {
		t.Fatal("manager accepted another customer database")
	}
}
