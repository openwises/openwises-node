package affiliate_test

// -15q: one 提现 PIN per account. The referral payout checks the
// account PIN (payouts, its own lockout) through RequestPayoutChecked;
// a referral PIN hashed by this package is carried over by
// payouts.MergeReferralPins and keeps working.

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"openwises/platform/internal/affiliate"
	"openwises/platform/internal/payouts"
)

func q33Payouts(t *testing.T, e *q33Env) *payouts.Service {
	t.Helper()
	payouts.PinCost = bcrypt.MinCost
	for _, stmt := range append([]string{`CREATE TABLE IF NOT EXISTS auth_audit(actor TEXT,action TEXT,at INTEGER)`}, payouts.Schema...) {
		if _, err := e.db.Exec(stmt); err != nil {
			t.Fatalf("%v: %s", err, stmt)
		}
	}
	run := func(write bool, fn func(*sql.Conn) error) error {
		ctx := context.Background()
		c, err := e.db.Conn(ctx)
		if err != nil {
			return err
		}
		defer c.Close()
		begin := "BEGIN"
		if write {
			begin = "BEGIN IMMEDIATE"
		}
		if _, err := c.ExecContext(ctx, begin); err != nil {
			return err
		}
		if err := fn(c); err != nil {
			c.ExecContext(ctx, "ROLLBACK")
			return err
		}
		_, err = c.ExecContext(ctx, "COMMIT")
		return err
	}
	return payouts.New(run, func() int64 { return e.clock })
}

// fundLocked makes "aff" eligible for a 3000-cent payout with a locked
// wallet and no referral PIN.
func (e *q33Env) fundLocked() {
	e.t.Helper()
	e.refer("aff", "buy")
	if err := e.svc.SaveSettings(e.ctx, map[string]string{"default_bp": "300", "hold_days": "0", "min_payout_cents": "100"}); err != nil {
		e.t.Fatal(err)
	}
	if ok, err := e.svc.Accrue(e.ctx, affiliate.OrderFact{OwnerID: "buy", ID: "o1", Amount: 100000, Currency: "USD"}); err != nil || !ok {
		e.t.Fatalf("accrue %v %v", ok, err)
	}
	if _, err := e.svc.BulkApprove(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	if err := e.svc.SaveWallet(e.ctx, "aff", "paypal", "aff@example.com"); err != nil {
		e.t.Fatal(err)
	}
	if err := e.svc.LockWallet(e.ctx, "aff"); err != nil {
		e.t.Fatal(err)
	}
}

func TestReferralPayoutUsesAccountPin(t *testing.T) {
	e := newQ33(t, false)
	p := q33Payouts(t, e)
	e.fundLocked()
	check := func(pin string) func() error { return func() error { return p.CheckPin("aff", pin) } }
	if _, err := e.svc.RequestPayoutChecked(e.ctx, "aff", check("123456")); !errors.Is(err, payouts.ErrPinNotSet) {
		t.Fatalf("no account PIN: %v", err)
	}
	if err := p.SetPin("aff", "123456", "123456"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RequestPayoutChecked(e.ctx, "aff", check("000000")); !errors.Is(err, payouts.ErrPinWrong) {
		t.Fatalf("wrong PIN: %v", err)
	}
	// The old referral PIN is not read (none is set here).
	rid, err := e.svc.RequestPayoutChecked(e.ctx, "aff", check("123456"))
	if err != nil || rid == 0 {
		t.Fatalf("payout %d %v", rid, err)
	}
	reqs, err := e.svc.PayoutRequests(e.ctx, "aff")
	if err != nil || len(reqs) != 1 || reqs[0].Amount != 3000 || reqs[0].Status != "pending" {
		t.Fatalf("requests %+v %v", reqs, err)
	}
	if _, err := e.svc.RequestPayoutChecked(e.ctx, "aff", nil); err == nil {
		t.Fatal("nil check accepted")
	}
}

func TestReferralPayoutAccountPinLocked(t *testing.T) {
	e := newQ33(t, false)
	p := q33Payouts(t, e)
	e.fundLocked()
	if err := p.SetPin("aff", "123456", "123456"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < payouts.PinMaxFails; i++ {
		_, _ = e.svc.RequestPayoutChecked(e.ctx, "aff", func() error { return p.CheckPin("aff", "000000") })
	}
	if _, err := e.svc.RequestPayoutChecked(e.ctx, "aff", func() error { return p.CheckPin("aff", "123456") }); !errors.Is(err, payouts.ErrPinLocked) {
		t.Fatalf("locked: %v", err)
	}
	if reqs, _ := e.svc.PayoutRequests(e.ctx, "aff"); len(reqs) != 0 {
		t.Fatalf("locked PIN paid out: %+v", reqs)
	}
}

func TestReferralPinCarriedOver(t *testing.T) {
	e := newQ33(t, false)
	p := q33Payouts(t, e)
	e.fundLocked()
	// A referral PIN set the old way (this package's hash format).
	if err := e.svc.SetPIN(e.ctx, "aff", "654321", ""); err != nil {
		t.Fatal(err)
	}
	if res, err := p.MergeReferralPins(); err != nil || res.Carried != 1 {
		t.Fatalf("merge %+v %v", res, err)
	}
	if a, _ := e.svc.ForUser(e.ctx, "aff"); a.PINHash != nil {
		t.Fatal("referral PIN not cleared")
	}
	rid, err := e.svc.RequestPayoutChecked(e.ctx, "aff", func() error { return p.CheckPin("aff", "654321") })
	if err != nil || rid == 0 {
		t.Fatalf("carried PIN payout %d %v", rid, err)
	}
}
