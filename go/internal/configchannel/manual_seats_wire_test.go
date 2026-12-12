package configchannel_test

import (
	"context"
	"openwises/platform/internal/configchannel"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/seatcheckout"
	"strconv"
	"testing"
)

func TestManualSeatsAuthenticatedWirePreservesActorAndStore(t *testing.T) {
	f := newFixture(t)
	if _, err := f.a.DB().Exec(licensing.AuthoritySchema); err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.DB().Exec(`INSERT INTO license_authority_bindings VALUES('manual-node','u_alice','ord','lic',1,?,'active')`, f.a.Now()+86400); err != nil {
		t.Fatal(err)
	}
	offers := `[{"id":2,"plan_id":2,"name":"Manual","ai_category":"Claude","seats":1,"price_minor":2250,"currency":"USD","period":"month","enabled":true}]`
	if _, err := f.a.DB().Exec(`INSERT INTO instance_public_offers VALUES('manual-node','u_alice','dev',?,1,?)`, offers, f.a.Now()); err != nil {
		t.Fatal(err)
	}
	m := seatcheckout.ManualManager{DB: f.a.DB(), S: func() *seatcheckout.Service { return f.a.SeatCheckout(nil) }, Authorize: configchannel.AuthorizeManagementActor}
	f.business.ManualSeats = m
	payload := map[string]any{"instance": "manual-node", "offer": "2", "email": "alice@example.com", "start": strconv.FormatInt(f.a.Now(), 10), "end": strconv.FormatInt(f.a.Now()+3600, 10), "note": "synthetic"}
	if _, err := m.Perform(context.Background(), "grant", payload, "separate-admin"); err == nil {
		t.Fatal("untrusted string actor minted authority")
	}
	_, path := f.serve(t, "manual-seats.sock", f.uid)
	tr := configchannel.NewUnixTransport(path, f.uid)
	out, err := tr.Request(context.Background(), "manualseats.grant", payload, "separate-admin")
	if err != nil || out["seat"] == nil {
		t.Fatalf("trusted manual grant failed: %v %v", out, err)
	}
	ref := out["seat"].(string)
	var actor string
	if err := f.a.DB().QueryRow(`SELECT actor FROM seat_manual WHERE seat_ref=?`, ref).Scan(&actor); err != nil || actor != "admin:separate-admin" {
		t.Fatal("separate admin actor was replaced with customer role")
	}
	// c92a: seatadmin.move / change_plan over the wire (manual seats).
	moved, err := tr.Request(context.Background(), "manualseats.move", map[string]any{"seat": ref, "email": "", "instance": "", "offer": "2", "note": "c92"}, "separate-admin")
	if err != nil || moved["seat"] == nil || moved["seat"] == ref {
		t.Fatalf("manual move over the wire: %v %v", moved, err)
	}
	wrong := configchannel.NewUnixTransport(path, f.uid+1)
	if _, err := wrong.Request(context.Background(), "manualseats.list", map[string]any{}, "separate-admin"); err == nil {
		t.Fatal("wrong service UID accepted")
	}
	// JSON actor/owner fields cannot replace the administrator supplied by the facade.
	payload["actor"] = "forged"
	if _, err := tr.Request(context.Background(), "manualseats.grant", payload, "separate-admin"); err == nil {
		t.Fatal("extra actor accepted")
	}
	delete(payload, "actor")
	other := newFixture(t)
	m.DB = other.a.DB()
	f.business.ManualSeats = m
	if _, err := tr.Request(context.Background(), "manualseats.list", map[string]any{}, "separate-admin"); err == nil {
		t.Fatal("another customer store owner accepted")
	}
}
