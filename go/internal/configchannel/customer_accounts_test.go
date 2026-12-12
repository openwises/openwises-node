package configchannel_test

import (
	"context"
	"errors"
	"testing"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/configchannel"
)

func TestCustomerAccountDispatchAndUIDAuthenticatedWire(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	request := map[string]any{"operation": "accounts.list", "actor": "real-admin", "payload": map[string]any{"q": "", "status": "all", "offset": int64(0), "limit": int64(25)}}
	if _, err := configchannel.Dispatch(ctx, f.a, f.business, f.port, request); err == nil {
		t.Fatal("missing account owner was accepted")
	}
	f.business.AccountAdmin = f.a
	page, err := configchannel.Dispatch(ctx, f.a, f.business, f.port, request)
	if err != nil || page["total"] != int64(1) {
		t.Fatal("real customer account owner not reached")
	}
	_, path := f.serve(t, "accounts.sock", f.uid)
	transport := configchannel.NewUnixTransport(path, f.uid)
	if _, err := transport.Request(ctx, "accounts.list", request["payload"].(map[string]any), "real-admin"); err != nil {
		t.Fatal("authenticated channel list failed")
	}
	payload := map[string]any{"uid": "u_alice", "expected_disabled": false, "disabled": true}
	if _, err := transport.Request(ctx, "accounts.set_status", payload, "real-admin"); err != nil {
		t.Fatal("authenticated channel status failed")
	}
	_, err = transport.Request(ctx, "accounts.set_status", payload, "real-admin")
	var conflict *adminpages.AccountStatusConflict
	if !errors.As(err, &conflict) {
		t.Fatal("wire failed to preserve fixed typed conflict")
	}
	badPeer := configchannel.NewUnixTransport(path, f.uid+1)
	if _, err := badPeer.Request(ctx, "accounts.list", request["payload"].(map[string]any), "real-admin"); err == nil {
		t.Fatal("wrong service identity was accepted")
	}
	other := newFixture(t)
	f.business.AccountAdmin = other.a
	if _, err := configchannel.Dispatch(ctx, f.a, f.business, f.port, request); err == nil {
		t.Fatal("account owner mounted over a different customer store")
	}
	f.business.AccountAdmin = f.a
	request["operation"] = "accounts.promote"
	if _, err := configchannel.Dispatch(ctx, f.a, f.business, f.port, request); err == nil {
		t.Fatal("undeclared account operation was accepted")
	}
}
