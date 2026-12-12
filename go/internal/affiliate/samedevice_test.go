package affiliate_test

import (
	"context"
	"database/sql"
	"testing"
)

// A referral of oneself from a second account on the same device (the
// SameDevice hook, freebenefit.SharesDevice in production) is not
// attributed; other referrals are, and without the hook nothing changes.
func TestAttributeSkipsSameDevice(t *testing.T) {
	e := newQ33(t, false)
	e.account("ref")
	e.account("twin")
	e.account("friend")
	a, err := e.svc.ForUser(e.ctx, "ref")
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SameDevice = func(_ context.Context, _ *sql.Conn, x, y string) (bool, error) {
		return x == "ref" && y == "twin", nil
	}
	if ok, err := e.svc.Attribute(e.ctx, "twin@example.com", a.ReferralCode, ""); err != nil || ok {
		t.Fatalf("same-device referral attributed: %v %v", ok, err)
	}
	if ok, err := e.svc.Attribute(e.ctx, "friend@example.com", a.ReferralCode, ""); err != nil || !ok {
		t.Fatalf("ordinary referral refused: %v %v", ok, err)
	}
	if _, found, _ := e.svc.ReferrerOf(e.ctx, "twin"); found {
		t.Fatal("twin has a referrer")
	}
}
