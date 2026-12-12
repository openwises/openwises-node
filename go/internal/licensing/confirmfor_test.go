package licensing

import "testing"

// -14b: ConfirmFor is Confirm's approve step without the session; the
// binding's owner must still be the given owner.
func TestConfirmForOwnerOnly(t *testing.T) {
	env := newEnrollEnv(t, enrollEnvOpts{})
	pending := env.begin(t, "instance-A", nil)
	if _, err := env.service.ConfirmFor("", pending.RequestID); err == nil {
		t.Fatal("empty owner confirmed")
	}
	_, err := env.service.ConfirmFor(enrollOther, pending.RequestID)
	wantPairingErr(t, err, "access_denied")
	issued, err := env.service.ConfirmFor(enrollOwner, pending.RequestID)
	if err != nil || issued == nil || issued.Code == "" {
		t.Fatalf("owner: %+v %v", issued, err)
	}
	_, err = env.service.ConfirmFor(enrollOwner, pending.RequestID)
	wantPairingErr(t, err, "invalid_grant")
	if n := env.queryInt(t, "SELECT count(*) FROM instance_registrations WHERE instance_id='instance-A'"); n != 1 {
		t.Fatalf("registrations %d", n)
	}
}
