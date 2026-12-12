package connectivity

import "openwises/platform/internal/legacybrand"

import "testing"

// Pre-rename proof/health names were removed on 2026-11-13.
func TestBrandWireProofNames(t *testing.T) {
	if !IsInstanceProofPath("/.well-known/openwises-instance") || IsInstanceProofPath("/.well-known/"+legacybrand.Word+"-instance") {
		t.Fatal("proof path")
	}
	if !IsVisitorHealthPath("/.well-known/openwises/health") || IsVisitorHealthPath("/.well-known/"+legacybrand.Word+"/health") {
		t.Fatal("health path")
	}
	if !IsInstanceProofType("openwises-instance-proof+jwt") || IsInstanceProofType(legacybrand.Word+"-instance-proof+jwt") {
		t.Fatal("proof type")
	}
	if proofTypeFor(InstanceProofPath) != InstanceProofType {
		t.Fatal("signed type")
	}
}

func TestBrandWireHealthOldPathPassedOn(t *testing.T) {
	for _, p := range []string{VisitorHealthPath, "/.well-known/" + legacybrand.Word + "/health"} {
		h := &VisitorHealth{Credentials: &AgentCredentials{Origin: "https://openwises.com"}, Enabled: true, Clock: func() float64 { return 1 }}
		out := h.Handle(HealthRequest{Method: "GET", Path: p})
		if out.Fallback != (p != VisitorHealthPath) {
			t.Fatalf("%s: %+v", p, out)
		}
	}
}
