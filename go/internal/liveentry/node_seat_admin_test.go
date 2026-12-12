package liveentry

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/portal"
)

func nodeSeatAccounts(t *testing.T) *portal.Accounts {
	t.Helper()
	root := filepath.Join(t.TempDir(), "portal")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	a, err := portal.Open(root, portal.PlaneCustomer, portal.CustomerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	if err := a.InsertAccount("owner-1", "owner@example.invalid", "x", "buyer", true); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS instance_registrations(issuer TEXT NOT NULL,site_id TEXT NOT NULL,instance_id TEXT NOT NULL,device_id TEXT UNIQUE NOT NULL,owner_id TEXT NOT NULL,order_id TEXT NOT NULL,license_id TEXT NOT NULL,binding_revision INTEGER NOT NULL,sequence INTEGER NOT NULL DEFAULT 0,last_issued_at INTEGER,last_receipt_id TEXT,PRIMARY KEY(issuer,site_id,instance_id))`,
		`INSERT INTO instance_registrations(issuer,site_id,instance_id,device_id,owner_id,order_id,license_id,binding_revision,last_issued_at) VALUES('i','s','inst-1','d1','owner-1','o','l',1,1700000000)`,
		`INSERT INTO market_buyers(customer_id,instance_id,buyer_ref,created) VALUES('owner-1','inst-1','buyer-x',1)`,
		`INSERT INTO seat_subscriptions(seat_ref,subscription_id,instance_id,owner_uid,buyer_ref,offer_id,status,period_end,created,updated) VALUES('seat-1','sub_1','inst-1','owner-1','buyer-x',1,'active',1800000000,1,1)`,
		`INSERT INTO seat_invoices(invoice_id,seat_ref,amount_minor,currency,period_end,paid_at,refund_status,created) VALUES('in_1','seat-1',1000,'usd',1,1,'disputed',1)`,
	} {
		if _, err := a.DB().Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	return a
}

func TestNodeAdminDetailAndGuards(t *testing.T) {
	a := nodeSeatAccounts(t)
	n := nodeAdmin{accounts: a, hub: func() *HubAssembly { return nil }}
	ctx := context.Background()
	d, err := n.Perform(ctx, "detail", map[string]any{"instance_id": "inst-1"}, "actor")
	if err != nil || d["owner_email"] != "owner@example.invalid" || d["listed"] != "none" {
		t.Fatalf("%v %v", d, err)
	}
	if _, err := n.Perform(ctx, "detail", map[string]any{"instance_id": "missing"}, "actor"); err == nil {
		t.Fatal("missing node returned")
	}
	if _, err := n.Perform(ctx, "detail", map[string]any{"instance_id": "bad id;"}, "actor"); err == nil {
		t.Fatal("bad id accepted")
	}
	if r, err := n.Perform(ctx, "move_hostname", map[string]any{"instance_id": "inst-1"}, "actor"); err != nil || r["state"] != "unavailable" {
		t.Fatalf("move without hub: %v %v", r, err)
	}
	if r, err := n.Perform(ctx, "set_listed", map[string]any{"instance_id": "inst-1", "listed": false}, "actor"); err != nil || r["state"] != "no_listing" {
		t.Fatalf("unlist without listing: %v %v", r, err)
	}
}

func TestSeatAdminListsCancelAndAudit(t *testing.T) {
	a := nodeSeatAccounts(t)
	s := seatAdmin{accounts: a}
	ctx := context.Background()
	for view, want := range map[string]string{"subscriptions": "seat-1", "disputes": "in_1"} {
		r, err := s.Perform(ctx, "list", map[string]any{"view": view, "status": "", "offset": int64(0)}, "actor")
		if err != nil {
			t.Fatal(view, err)
		}
		rows := r["rows"].([]any)
		if len(rows) != 1 || rows[0].([]any)[0] != want {
			t.Fatalf("%s rows %v", view, rows)
		}
		if _, ok := adminpages.SeatViewCols[view]; !ok || len(rows[0].([]any)) != adminpages.SeatViewCols[view] {
			t.Fatalf("%s column count", view)
		}
	}
	if _, err := s.Perform(ctx, "list", map[string]any{"view": "secrets", "status": "", "offset": int64(0)}, "actor"); err == nil {
		t.Fatal("unknown view")
	}
	r, err := s.Perform(ctx, "cancel", map[string]any{"seat_ref": "seat-1"}, "actor")
	if err != nil || r["state"] != "queued" {
		t.Fatalf("cancel %v %v", r, err)
	}
	var pending string
	if err := a.DB().QueryRow(`SELECT pending_action FROM seat_subscriptions WHERE seat_ref='seat-1'`).Scan(&pending); err != nil || !strings.Contains(pending, "cancel") {
		t.Fatalf("pending %q %v", pending, err)
	}
	if r, _ := s.Perform(ctx, "cancel", map[string]any{"seat_ref": "nope"}, "actor"); r["state"] != "not_found" {
		t.Fatalf("missing seat %v", r)
	}
	var n int
	_ = a.DB().QueryRow(`SELECT count(*) FROM auth_audit WHERE action LIKE 'seat.cancel_renewal:%'`).Scan(&n)
	if n != 2 {
		t.Fatalf("audit %d", n)
	}
	csv := adminpages.SeatsCSV("en", "disputes", [][]string{{"=cmd", "a\"b", "", "-5", "", "", "", ""}})
	if !strings.Contains(csv, `"'=cmd"`) || !strings.Contains(csv, `"a""b"`) || !strings.Contains(csv, `"-5"`) {
		t.Fatalf("csv %q", csv)
	}
}
