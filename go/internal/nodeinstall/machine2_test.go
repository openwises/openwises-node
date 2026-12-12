package nodeinstall

import (
	"strings"
	"testing"
)

// A full account still gets an install command (it may reinstall one of
// its nodes); install-config decides: a reattach reuses the node's slot,
// a new node is refused slots_full and the code stays unused.
func TestFullAccountReattachNeverSlotsFull(t *testing.T) {
	s, fc, _ := machineFixture(t)
	if _, err := s.DB.Exec(`UPDATE central_order_licenses SET max_instances=1 WHERE owner_id='alice'`); err != nil {
		t.Fatal(err)
	}
	code, _, err := s.Issue("alice")
	if err != nil {
		t.Fatalf("full account got no command: %v", err)
	}
	if _, err := s.ExchangeInstall(ExchangeRequest{Code: code, InstanceID: iidA2, Machine: strings.Repeat("c", 64)}); CodeOf(err) != "slots_full" || !codeUnused(t, s, code) {
		t.Fatalf("new node on a full account: %v", err)
	}
	cfg, err := s.ExchangeInstall(ExchangeRequest{Code: code, InstanceID: iidA2, Machine: machA, Prior: iidA1})
	if err != nil || boundInstance(t, cfg) != iidA1 || fc.calls != 0 {
		t.Fatalf("reattach on a full account: %v", err)
	}
	// Desktop: the reattach answer gets a code, a new node is refused.
	yes, no := true, false
	if code, _, _, err := s.IssueOnMachine("alice", machA, &yes); err != nil || code == "" {
		t.Fatalf("desktop reattach code on a full account: %v", err)
	}
	if _, _, _, err := s.IssueOnMachine("alice", machA, &no); CodeOf(err) != "slots_full" {
		t.Fatalf("desktop new-node code on a full account: %v", err)
	}
}

// The card switch and the 「公开」 consent page read one state.
func TestAutoNetworkOneReading(t *testing.T) {
	s, _, _ := machineFixture(t)
	if _, err := s.DB.Exec(`CREATE TABLE instance_registrations(instance_id TEXT,owner_id TEXT,device_id TEXT)`); err != nil {
		t.Fatal(err)
	}
	s.DB.Exec(`INSERT INTO instance_registrations VALUES(?,?,?)`, iidA1, "alice", "dev-2")
	if s.AutoNetworkOn(iidA1) {
		t.Fatal("no consent, no policy: shown on")
	}
	// The consent page enabled it (hub policy) for an older device: off,
	// exactly as the page showed it; the card switch-on rebinds it.
	s.DB.Exec(`INSERT INTO instance_network_policy VALUES(?,?,?,1,1)`, iidA1, "alice", "dev-1")
	if s.AutoNetworkOn(iidA1) {
		t.Fatal("stale policy shown on")
	}
	if err := s.SetAutoNetwork("alice", iidA1, true); err != nil || !s.AutoNetworkOn(iidA1) {
		t.Fatalf("switch-on did not take: %v", err)
	}
	// The page withdrew it (policy allowed=0): the card shows off, and a
	// bind may not record consent by itself.
	s.DB.Exec(`UPDATE instance_network_policy SET allowed=0 WHERE instance_id=?`, iidA1)
	if s.AutoNetworkOn(iidA1) || s.AutoNetworkAllowed(iidA1) {
		t.Fatal("withdrawn policy still on")
	}
}

// The coordinator's four -16 end-to-end cases (run on KVM by the node
// lane once deployed), at the centre: (a) reinstall on the same VM and
// (b) a container recreated with its volume keep the node (prior +
// same machine key); (c) a fresh VM is a new node; (d) wiped state on
// the same machine is asked 「接回原节点？」.
func TestOneNodePerMachineEndToEndCases(t *testing.T) {
	for _, c := range []struct {
		name, machine, prior, want string
		offer                      bool
	}{
		{"a_same_vm_reinstall", machA, iidA1, iidA1, false},
		{"b_container_recreated_with_volume", machA, iidA1, iidA1, false},
		{"c_fresh_vm", strings.Repeat("f", 64), "", iidA2, false},
		{"d_wiped_state_same_machine", machA, "", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _, _ := machineFixture(t)
			code, _, _ := s.Issue("alice")
			cfg, err := s.ExchangeInstall(ExchangeRequest{Code: code, InstanceID: iidA2, Machine: c.machine, Prior: c.prior})
			if c.offer {
				if CodeOf(err) != "unavailable" || err == nil || err.Error() != "nodeinstall: already_on_this_machine" {
					t.Fatalf("want the reattach question, got %v", err)
				}
				return
			}
			if err != nil || boundInstance(t, cfg) != c.want {
				t.Fatalf("bound %v, want %s", err, c.want)
			}
		})
	}
}
