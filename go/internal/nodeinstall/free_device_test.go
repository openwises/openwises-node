package nodeinstall

import (
	"context"
	"strings"
	"testing"

	"openwises/platform/internal/freebenefit"
	"openwises/platform/internal/licensing"
)

const iid2 = "1b1c2d3e-4f50-4617-8899-aabbccddeeff"

// freeFixture: carol and dave each hold a Free tier license (1 slot);
// erin holds an Annual tier license (3 slots); carol and dave registered
// in the same browser.
func freeFixture(t *testing.T) (*Service, *fakeClaims) {
	t.Helper()
	s, fc, _ := newService(t)
	s.FreeDevice = true
	stmts := append([]string{`CREATE TABLE accounts(id TEXT PRIMARY KEY,email TEXT)`}, freebenefit.Schema...)
	stmts = append(stmts,
		`INSERT INTO accounts VALUES('carol','carol@example.com'),('dave','dave@example.com'),('erin','erin@example.com'),('fay','fay@example.com')`,
		`INSERT INTO central_order_licenses VALUES('t-carol','LC','carol','openwises-tier',1,5000,1,''),('t-dave','LD','dave','openwises-tier',1,5000,1,''),
		 ('t-erin','LE','erin','openwises-tier',3,5000,1,''),('t-fay','LF','fay','openwises-tier',1,5000,1,'')`)
	for _, q := range stmts {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	same := freebenefit.Signals{Device: strings.Repeat("a", 64)}
	for uid, sig := range map[string]freebenefit.Signals{"carol": same, "dave": same, "erin": same, "fay": {Device: strings.Repeat("f", 64)}} {
		if err := freebenefit.RecordSignup(context.Background(), s.DB, uid, sig, 1000); err != nil {
			t.Fatal(err)
		}
	}
	return s, fc
}

func TestFreeSlotOncePerBrowserDevice(t *testing.T) {
	s, _ := freeFixture(t)
	if _, _, err := s.Issue("carol"); err != nil {
		t.Fatalf("first free account refused: %v", err)
	}
	if _, _, err := s.Issue("dave"); CodeOf(err) != "free_device_used" {
		t.Fatalf("second free account on the device: %v", err)
	}
	// Since the tiers were retired (2026-11-21) every sharer license is
	// free: a 3-slot license on the same device is checked too.
	if _, _, err := s.Issue("erin"); CodeOf(err) != "free_device_used" {
		t.Fatalf("3-slot license on a used device: %v", err)
	}
	// Paid (non-tier) licenses are never checked.
	if _, _, err := s.Issue("alice"); err != nil {
		t.Fatalf("paid license refused: %v", err)
	}
}

func TestFreeSlotOncePerMachine(t *testing.T) {
	s, fc := freeFixture(t)
	machine := strings.Repeat("9", 64)
	code, _, err := s.Issue("carol")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExchangeMachine(code, iid, machine); err != nil {
		t.Fatalf("first machine claim: %v", err)
	}
	code, _, err = s.Issue("fay")
	if err != nil {
		t.Fatalf("other browser refused at issue: %v", err)
	}
	if _, err := s.ExchangeMachine(code, iid2, machine); CodeOf(err) != "machine_used" {
		t.Fatalf("second account's free node on the same machine: %v", err)
	}
	if len(fc.calls) != 1 {
		t.Fatalf("refused exchange still claimed: %v", fc.calls)
	}
	// The same account may put another node on its own machine.
	code, _, err = s.Issue("carol")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExchangeMachine(code, "2b1c2d3e-4f50-4617-8899-aabbccddeeff", machine); err != nil {
		t.Fatalf("second node of the same account on its machine: %v", err)
	}
}

func TestFreeTierRefIsTheTierLicense(t *testing.T) {
	if FreeTierProductRef != licensing.TierProductRef || freebenefit.TierProductRef != licensing.TierProductRef {
		t.Fatalf("FreeTierProductRef %q != licensing.TierProductRef %q", FreeTierProductRef, licensing.TierProductRef)
	}
}

func TestFreeExchangeNeedsMachine(t *testing.T) {
	s, fc := freeFixture(t)
	code, _, err := s.Issue("carol")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exchange(code, iid); CodeOf(err) != "machine_required" {
		t.Fatalf("free exchange without machine hash: %v", err)
	}
	if len(fc.calls) != 0 {
		t.Fatalf("claimed without machine hash: %v", fc.calls)
	}
	// Paid (non-tier) licenses need none.
	code, _, err = s.Issue("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exchange(code, iid2); err != nil {
		t.Fatalf("paid exchange without machine hash: %v", err)
	}
}

func TestFreeDeviceOffByDefault(t *testing.T) {
	s, _ := freeFixture(t)
	s.FreeDevice = false
	for _, uid := range []string{"carol", "dave"} {
		if _, _, err := s.Issue(uid); err != nil {
			t.Fatalf("%s: %v", uid, err)
		}
	}
}

func TestParseExchangeMachine(t *testing.T) {
	m := strings.Repeat("ab", 32)
	code := "owi_" + strings.Repeat("0", 32)
	if _, _, err := ParseExchange(map[string]any{"code": code, "instance_id": iid, "machine": m}); err != nil {
		t.Fatalf("machine field refused: %v", err)
	}
	for _, body := range []map[string]any{
		{"code": code, "instance_id": iid, "machine": "short"},
		{"code": code, "instance_id": iid, "machine": strings.ToUpper(m)},
		{"code": code, "instance_id": iid, "other": m},
		{"code": code, "instance_id": iid, "machine": m, "x": 1},
	} {
		if _, _, err := ParseExchange(body); err == nil {
			t.Fatalf("accepted %v", body)
		}
	}
	if MachineOf(map[string]any{"machine": m}) != m || MachineOf(map[string]any{}) != "" {
		t.Fatal("MachineOf")
	}
}
