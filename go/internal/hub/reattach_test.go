package hub

import (
	"errors"
	"strings"
	"testing"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

// -16: ReattachFor is the recovery transaction for an owner the caller
// established (no browser session): it replaces the node's active device,
// only for the bound owner, once per bind request.
func TestReattachForReplacesActiveDevice(t *testing.T) {
	db, dsn := openTestDBPath(t)
	const now = int64(1794160000)
	store := newTestStore(t, dsn, now)
	if err := store.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSiteAllowed(true, "synthetic-admin"); err != nil {
		t.Fatal(err)
	}
	execAll(t, db, licensing.EnrollmentSchema)
	challenge, err := identity.Challenge(strings.Repeat("v", 43))
	if err != nil {
		t.Fatal(err)
	}
	params := `{"client_id":"` + identity.InstanceClientID + `","redirect_uri":"` + identity.InstanceProfile.Callback + `","challenge":"` + challenge +
		`","state":"synthetic_state_` + strings.Repeat("x", 16) + `","dpop_jkt":"` + strings.Repeat("A", 43) + `","scopes":["license:heartbeat"]}`
	const req = "6f1c2d3e-4f50-4617-8899-aabbccddeeff"
	execAll(t, db,
		`INSERT INTO instance_registrations(issuer,site_id,instance_id,device_id,owner_id,order_id,license_id,binding_revision) VALUES('https://openwises.com','`+testSiteID+`','inst-1','dev-1','owner-1','order-1','lic-1',1)`,
		store.SQL(`INSERT INTO desktop_devices VALUES('dev-1','https://openwises.com','`+testSiteID+`','`+identity.InstanceClientID+`','owner-1','owner-1','jkt-1','stamp','license:heartbeat',1,`+itoa(now+100000)+`,1,NULL)`),
		`INSERT INTO instance_enrollments VALUES('`+req+`','https://openwises.com','`+testSiteID+`','inst-1','`+strings.ReplaceAll(params, "'", "''")+`',`+itoa(now+100)+`,NULL)`,
	)
	snap := &licensing.AuthoritySnapshot{Binding: licensing.Binding{OwnerID: "owner-1", OrderID: "order-1", LicenseID: "lic-1", InstanceID: "inst-1"},
		Revision: 2, Status: "active", EntitlementEnd: now + 100000}
	rec := NewInstanceRecovery(&fakeService{store: store, snapshot: snap, owner: "owner-1"})
	// A device revoked by someone else is never brought back.
	execAll(t, db, store.SQL(`UPDATE desktop_devices SET revoked_at=1 WHERE id='dev-1'`))
	var pe *identity.PairingError
	if _, err := rec.ReattachFor("owner-1", req); !errors.As(err, &pe) || pe.Code != "device_revoked" {
		t.Fatalf("reattach over a revoked device: %v", err)
	}
	execAll(t, db, store.SQL(`UPDATE desktop_devices SET revoked_at=NULL WHERE id='dev-1'`))
	if _, err := rec.ReattachFor("owner-2", req); err == nil {
		t.Fatal("another account reattached the node")
	}
	if _, err := rec.ReattachFor("owner-1", "not-a-uuid"); err == nil {
		t.Fatal("malformed request id accepted")
	}
	res, err := rec.ReattachFor("owner-1", req)
	if err != nil || res == nil || res.DeviceID == "" || res.DeviceID == "dev-1" {
		t.Fatalf("reattach: %+v %v", res, err)
	}
	var device string
	var revision int64
	if err := db.QueryRow(`SELECT device_id,binding_revision FROM instance_registrations WHERE instance_id='inst-1'`).Scan(&device, &revision); err != nil {
		t.Fatal(err)
	}
	if device != res.DeviceID || revision != 2 {
		t.Fatalf("registration = %s/%d", device, revision)
	}
	var revoked any
	if err := db.QueryRow(store.SQL(`SELECT revoked_at FROM desktop_devices WHERE id='dev-1'`)).Scan(&revoked); err != nil || revoked == nil {
		t.Fatalf("old device not revoked: %v", err)
	}
	if _, err := rec.ReattachFor("owner-1", req); err == nil {
		t.Fatal("bind request used twice")
	}
}
