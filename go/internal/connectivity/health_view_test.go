package connectivity

import (
	"errors"
	"testing"
)

// Node chain health (nodealerts.ChainPass): HealthView and ProofCheck
// read the onboarding row and run the publication's proof check without
// changing anything.
func TestHealthViewAndProofCheck(t *testing.T) {
	rt, tun, _, rec := flapSetup(t)
	v, err := rt.reg.HealthView("instance-A")
	if err != nil || !v.Found || !v.Consent || v.Route != "tunnel" || v.Hostname == "" || v.State != "published" || v.TunnelUnready != 0 {
		t.Fatalf("view = %+v, %v", v, err)
	}
	tun.ready = false
	*rt.clockVal += 5
	rec()
	if v, _ := rt.reg.HealthView("instance-A"); v.TunnelUnready != 1 || v.State != "reserved" {
		t.Fatalf("not-ready view = %+v", v)
	}
	if v, err := rt.reg.HealthView("missing"); err != nil || v.Found {
		t.Fatalf("missing = %+v, %v", v, err)
	}
	before, _ := rt.reg.getRow("instance-A")
	if ok, err := rt.reg.ProofCheck("instance-A", &fakeVerifier{}); err != nil || !ok {
		t.Fatalf("proof ok = %v, %v", ok, err)
	}
	for name, ver := range map[string]ProofVerifierPort{
		"wrong instance": &fakeVerifier{mode: "wrong_instance"},
		"fetch error":    &fakeVerifier{err: errors.New("instance_https_proof_failed")},
		"no verifier":    nil,
	} {
		if ok, err := rt.reg.ProofCheck("instance-A", ver); err != nil || ok {
			t.Fatalf("%s = %v, %v", name, ok, err)
		}
	}
	if ok, _ := rt.reg.ProofCheck("missing", &fakeVerifier{}); ok {
		t.Fatal("proof ok without a row")
	}
	after, _ := rt.reg.getRow("instance-A")
	for k, want := range before {
		if after[k] != want {
			t.Fatalf("proof check changed %s: %v -> %v", k, want, after[k])
		}
	}
}
