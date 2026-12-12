package nodeinstall

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"openwises/platform/internal/licensing"
)

// bindingClaims records claims as active bindings, like hub.Claims.
type bindingClaims struct {
	db    *sql.DB
	calls int
}

func (f *bindingClaims) ClaimForOwner(owner, order, iid string) (*licensing.AuthoritySnapshot, error) {
	f.calls++
	if _, err := f.db.Exec(`INSERT INTO license_authority_bindings VALUES(?,?,?,?,1,9999,'active')`, iid, owner, order, "L"+strings.ToUpper(strings.TrimPrefix(order, "o-"))); err != nil {
		return nil, err
	}
	return &licensing.AuthoritySnapshot{Binding: licensing.Binding{OwnerID: owner, OrderID: order, LicenseID: "lic-" + order, InstanceID: iid}, Revision: 1, Status: "active"}, nil
}

const (
	machA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	machB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	iidA1 = "11111111-1111-4111-8111-111111111111"
	iidA2 = "22222222-2222-4222-8222-222222222222"
	iidA3 = "33333333-3333-4333-8333-333333333333"
	iidB1 = "44444444-4444-4444-8444-444444444444"
)

func machineFixture(t *testing.T) (*Service, *bindingClaims, *int64) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, q := range []string{
		`CREATE TABLE central_order_licenses(order_id TEXT PRIMARY KEY,license_id TEXT,owner_id TEXT,product_ref TEXT,max_instances INTEGER,entitlement_end INTEGER,revision INTEGER,context_hash TEXT)`,
		licensing.AuthoritySchema,
		`CREATE TABLE node_numbers(instance_id TEXT PRIMARY KEY,node_no INTEGER NOT NULL UNIQUE,assigned_at INTEGER NOT NULL)`,
		`CREATE TABLE node_owner_labels(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,label TEXT NOT NULL,updated INTEGER NOT NULL)`,
		`CREATE TABLE node_suspensions(instance_id TEXT PRIMARY KEY,reason TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL,prev_listed INTEGER NOT NULL DEFAULT -1,created INTEGER NOT NULL)`,
		`CREATE TABLE instance_network_consent_pending(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,created INTEGER NOT NULL)`,
		`CREATE TABLE instance_network_policy(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,device_id TEXT NOT NULL,allowed INTEGER NOT NULL,updated_at INTEGER NOT NULL)`,
		`CREATE TABLE instance_network_queue(instance_id TEXT PRIMARY KEY,published_sequence INTEGER,published_digest TEXT,next_at INTEGER,queue_state TEXT DEFAULT 'ready',queue_revision INTEGER DEFAULT 1)`,
		`CREATE TABLE auth_audit(actor TEXT,action TEXT,at INTEGER)`,
		`INSERT INTO central_order_licenses VALUES('o-a','LA','alice','p',9,5000,1,''),('o-b','LB','bob','p',9,5000,1,'')`,
		// alice's node #7 「Mac mini」 and bob's node #9, each on its machine
		`INSERT INTO license_authority_bindings VALUES('` + iidA1 + `','alice','o-a','LA',1,9999,'active'),('` + iidB1 + `','bob','o-b','LB',1,9999,'active')`,
		`INSERT INTO node_numbers VALUES('` + iidA1 + `',7,1),('` + iidB1 + `',9,1)`,
		`INSERT INTO node_owner_labels VALUES('` + iidA1 + `','alice','Mac mini',1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := int64(1000)
	fc := &bindingClaims{db: db}
	s := &Service{DB: db, Claims: fc, Origin: "https://openwises.com", SiteID: "site-1", Zone: "openwises.com",
		ReceiptKeys: map[string]*ecdsa.PublicKey{"k": &key.PublicKey}, Now: func() int64 { return now }}
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordMachine("alice", iidA1, machA, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordMachine("bob", iidB1, machB, now); err != nil {
		t.Fatal(err)
	}
	return s, fc, &now
}

func boundInstance(t *testing.T, cfg []byte) string {
	t.Helper()
	var doc struct {
		Binding map[string]string `json:"binding"`
	}
	if err := json.Unmarshal(cfg, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Binding["instance_id"]
}

func codeUnused(t *testing.T, s *Service, code string) bool {
	var used sql.NullInt64
	if err := s.DB.QueryRow(`SELECT used_at FROM node_install_codes WHERE code_hash=?`, hashCode(code)).Scan(&used); err != nil {
		t.Fatal(err)
	}
	return !used.Valid
}

// Same machine, same owner, no prior: already_on_this_machine with the
// node identified; the code stays usable and the owner is asked.
func TestSameMachineSameOwnerIsAlreadyOnThisMachine(t *testing.T) {
	s, fc, _ := machineFixture(t)
	code, _, err := s.Issue("alice")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.ExchangeInstall(ExchangeRequest{Code: code, InstanceID: iidA2, Machine: machA})
	var me *MachineError
	if !errors.As(err, &me) || me.Code() != "already_on_this_machine" || me.NodeNo != 7 || me.Instance != iidA1 {
		t.Fatalf("want already_on_this_machine #7, got %v", err)
	}
	if fc.calls != 0 || !codeUnused(t, s, code) {
		t.Fatal("refused exchange claimed a node or used the code")
	}
	offers, err := s.ReattachOffers("alice")
	if err != nil || len(offers) != 1 || offers[0].NodeNo != 7 || offers[0].Name != "Mac mini" {
		t.Fatalf("offer: %+v %v", offers, err)
	}
	if o, _ := s.ReattachOffers("bob"); len(o) != 0 {
		t.Fatal("offer shown to another account")
	}
	// A fresh machine is a new node.
	code2, _, _ := s.Issue("alice")
	cfg, err := s.ExchangeInstall(ExchangeRequest{Code: code2, InstanceID: iidA3, Machine: strings.Repeat("c", 64)})
	if err != nil || boundInstance(t, cfg) != iidA3 || fc.calls != 1 {
		t.Fatalf("fresh machine: %v", err)
	}
}

// A machine with a live node of another account: no takeover, nothing
// about that account, even with that account's node as prior.
func TestMachineOwnedElsewhere(t *testing.T) {
	s, fc, _ := machineFixture(t)
	code, _, _ := s.Issue("alice")
	for _, q := range []ExchangeRequest{
		{Code: code, InstanceID: iidA2, Machine: machB},
		{Code: code, InstanceID: iidA2, Machine: machB, Prior: iidB1},
	} {
		_, err := s.ExchangeInstall(q)
		if CodeOf(err) != "machine_owned_elsewhere" || strings.Contains(err.Error(), "bob") || strings.Contains(err.Error(), "9") {
			t.Fatalf("want neutral machine_owned_elsewhere, got %v", err)
		}
	}
	if fc.calls != 0 || !codeUnused(t, s, code) {
		t.Fatal("refused exchange claimed a node or used the code")
	}
	var owner string
	s.DB.QueryRow(`SELECT owner_id FROM license_authority_bindings WHERE instance_id=?`, iidB1).Scan(&owner)
	if owner != "bob" {
		t.Fatal("other account's node touched")
	}
	if _, _, offer, err := s.IssueOnMachine("alice", machB, nil); CodeOf(err) != "machine_owned_elsewhere" || offer != nil {
		t.Fatalf("desktop issue on another account's machine: %v %v", offer, err)
	}
}

// prior_instance_id of the owner's node on the same machine reattaches
// it: same instance in the config, no new claim, and the bind that
// follows is a device replacement (ReattachOwner).
func TestPriorInstanceReattaches(t *testing.T) {
	s, fc, now := machineFixture(t)
	code, _, _ := s.Issue("alice")
	cfg, err := s.ExchangeInstall(ExchangeRequest{Code: code, InstanceID: iidA2, Machine: machA, Prior: iidA1})
	if err != nil || boundInstance(t, cfg) != iidA1 || fc.calls != 0 {
		t.Fatalf("reattach: %v calls=%d", err, fc.calls)
	}
	if o, ok := s.ReattachOwner(iidA1); !ok || o != "alice" {
		t.Fatal("reattach not recorded")
	}
	// nodeconfig AutoConfirmOwner finds the code by the instance it bound.
	var bound string
	s.DB.QueryRow(`SELECT instance_id FROM node_install_codes WHERE code_hash=?`, hashCode(code)).Scan(&bound)
	if bound != iidA1 {
		t.Fatal("code not pointed at the reattached instance")
	}
	*now += ReattachWindow + 1
	if _, ok := s.ReattachOwner(iidA1); ok {
		t.Fatal("reattach window did not close")
	}
	// prior on a different recorded machine: not reattached.
	code2, _, _ := s.Issue("alice")
	cfg, err = s.ExchangeInstall(ExchangeRequest{Code: code2, InstanceID: iidA3, Machine: strings.Repeat("d", 64), Prior: iidA1})
	if err != nil || boundInstance(t, cfg) != iidA3 {
		t.Fatalf("prior from another machine reattached: %v", err)
	}
}

// 「接回原节点？」 answered on /account: reattach, then the same command
// reattaches; declined, the same command makes a new node.
func TestReattachOfferAcceptedAndDeclined(t *testing.T) {
	for _, accept := range []bool{true, false} {
		s, fc, _ := machineFixture(t)
		code, _, _ := s.Issue("alice")
		q := ExchangeRequest{Code: code, InstanceID: iidA2, Machine: machA}
		if _, err := s.ExchangeInstall(q); err == nil {
			t.Fatal("no offer")
		}
		offers, _ := s.ReattachOffers("alice")
		if _, err := s.DecideOffer("bob", offers[0].ID, accept); err == nil {
			t.Fatal("another account answered the offer")
		}
		if no, err := s.DecideOffer("alice", offers[0].ID, accept); err != nil || no != 7 {
			t.Fatalf("decide: %d %v", no, err)
		}
		if _, err := s.DecideOffer("alice", offers[0].ID, !accept); err == nil {
			t.Fatal("answered twice")
		}
		cfg, err := s.ExchangeInstall(q)
		if err != nil {
			t.Fatal(err)
		}
		got := boundInstance(t, cfg)
		if accept && (got != iidA1 || fc.calls != 0) {
			t.Fatalf("accepted: bound %s calls %d", got, fc.calls)
		}
		if !accept && (got != iidA2 || fc.calls != 1) {
			t.Fatalf("declined: bound %s calls %d", got, fc.calls)
		}
		if o, _ := s.ReattachOffers("alice"); len(o) != 0 {
			t.Fatal("offer still open after the code was used")
		}
	}
}

// Desktop: host_machine at install-code time gives reattach_offer and no
// code; the answer mints a code that follows it.
func TestDesktopIssueOnMachine(t *testing.T) {
	s, fc, _ := machineFixture(t)
	code, _, offer, err := s.IssueOnMachine("alice", machA, nil)
	if err != nil || code != "" || offer == nil || offer.NodeNo != 7 || offer.Name != "Mac mini" {
		t.Fatalf("offer: %q %+v %v", code, offer, err)
	}
	yes, no := true, false
	code, _, _, err = s.IssueOnMachine("alice", machA, &yes)
	if err != nil || code == "" {
		t.Fatal(err)
	}
	cfg, err := s.ExchangeInstall(ExchangeRequest{Code: code, InstanceID: iidA2, Machine: machA})
	if err != nil || boundInstance(t, cfg) != iidA1 || fc.calls != 0 {
		t.Fatalf("desktop reattach: %v", err)
	}
	code, _, _, _ = s.IssueOnMachine("alice", machA, &no)
	cfg, err = s.ExchangeInstall(ExchangeRequest{Code: code, InstanceID: iidA3, Machine: machA})
	if err != nil || boundInstance(t, cfg) != iidA3 || fc.calls != 1 {
		t.Fatalf("desktop new node: %v", err)
	}
	// The answer is bound to its machine: the code on another machine is
	// an ordinary new install.
	code, _, _, _ = s.IssueOnMachine("alice", machA, &yes)
	cfg, err = s.ExchangeInstall(ExchangeRequest{Code: code, InstanceID: "55555555-5555-4555-8555-555555555555", Machine: strings.Repeat("e", 64)})
	if err != nil || boundInstance(t, cfg) == iidA1 {
		t.Fatalf("answer applied on another machine: %v", err)
	}
}

func pending(t *testing.T, s *Service, iid string) bool {
	var n int
	s.DB.QueryRow(`SELECT count(*) FROM instance_network_consent_pending WHERE instance_id=?`, iid).Scan(&n)
	return n > 0
}

// Automatic networking: on by default for a new node, switched off and
// on again by the owner, never by another account.
func TestAutoNetworkDefaultAndOptOut(t *testing.T) {
	s, _, _ := machineFixture(t)
	code, _, _ := s.Issue("alice")
	if _, err := s.ExchangeInstall(ExchangeRequest{Code: code, InstanceID: iidA2, Machine: strings.Repeat("c", 64)}); err != nil {
		t.Fatal(err)
	}
	if !pending(t, s, iidA2) || !s.AutoNetworkAllowed(iidA2) {
		t.Fatal("new node has no automatic network consent")
	}
	if err := s.SetAutoNetwork("bob", iidA2, false); err != ErrNotOwner {
		t.Fatalf("another account switched it: %v", err)
	}
	if err := s.SetAutoNetwork("alice", iidA2, false); err != nil {
		t.Fatal(err)
	}
	if pending(t, s, iidA2) || !s.AutoNetworkOff(iidA2) || s.AutoNetworkAllowed(iidA2) {
		t.Fatal("switch-off left the consent")
	}
	// A given consent is withdrawn too, and comes back on switch-on.
	s.DB.Exec(`INSERT INTO instance_network_policy VALUES(?,?,?,1,1)`, iidA1, "alice", "dev-1")
	if err := s.SetAutoNetwork("alice", iidA1, false); err != nil {
		t.Fatal(err)
	}
	var allowed int
	s.DB.QueryRow(`SELECT allowed FROM instance_network_policy WHERE instance_id=?`, iidA1).Scan(&allowed)
	if allowed != 0 {
		t.Fatal("policy not withdrawn")
	}
	if err := s.SetAutoNetwork("alice", iidA1, true); err != nil {
		t.Fatal(err)
	}
	s.DB.QueryRow(`SELECT allowed FROM instance_network_policy WHERE instance_id=?`, iidA1).Scan(&allowed)
	if allowed != 1 {
		t.Fatal("policy not restored")
	}
	if err := s.SetAutoNetwork("alice", iidA2, true); err != nil || !pending(t, s, iidA2) {
		t.Fatalf("switch-on: %v", err)
	}
	// The deploy step's 「不公开」 is the switch, off.
	code, _, _ = s.Issue("alice")
	if err := s.MarkDeployHints(code, "", "", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExchangeInstall(ExchangeRequest{Code: code, InstanceID: iidA3, Machine: strings.Repeat("d", 64)}); err != nil {
		t.Fatal(err)
	}
	if pending(t, s, iidA3) || !s.AutoNetworkOff(iidA3) {
		t.Fatal("不公开 did not opt out")
	}
}

// An administrator's suspension (also written by bans) is not undone by
// automatic networking, a reattach, or the owner's switch.
func TestSuspensionStaysAuthoritative(t *testing.T) {
	s, _, _ := machineFixture(t)
	if _, err := s.DB.Exec(`INSERT INTO node_suspensions(instance_id,reason,actor,created) VALUES(?,?,?,1)`, iidA1, "abuse", "admin"); err != nil {
		t.Fatal(err)
	}
	if s.AutoNetworkAllowed(iidA1) {
		t.Fatal("suspended node allowed automatic networking")
	}
	if err := s.SetAutoNetwork("alice", iidA1, true); err != ErrNodeSuspended {
		t.Fatalf("owner switched a suspended node on: %v", err)
	}
	code, _, _ := s.Issue("alice")
	cfg, err := s.ExchangeInstall(ExchangeRequest{Code: code, InstanceID: iidA2, Machine: machA, Prior: iidA1})
	if err != nil || boundInstance(t, cfg) != iidA1 {
		t.Fatalf("reattach: %v", err)
	}
	if pending(t, s, iidA1) {
		t.Fatal("reattach re-enabled networking of a suspended node")
	}
	var n int
	s.DB.QueryRow(`SELECT count(*) FROM node_suspensions WHERE instance_id=?`, iidA1).Scan(&n)
	if n != 1 {
		t.Fatal("suspension lifted")
	}
	// Switching off stays possible.
	if err := s.SetAutoNetwork("alice", iidA1, false); err != nil {
		t.Fatal(err)
	}
}

func TestParseExchangePriorInstance(t *testing.T) {
	ok := map[string]any{"code": "owi_" + strings.Repeat("a", 32), "instance_id": iidA2, "machine": machA, "prior_instance_id": iidA1}
	q, err := ParseExchangeRequest(ok)
	if err != nil || q.Prior != iidA1 || q.Machine != machA {
		t.Fatalf("%+v %v", q, err)
	}
	for _, bad := range []map[string]any{
		{"code": ok["code"], "instance_id": iidA2, "prior_instance_id": "nope"},
		{"code": ok["code"], "instance_id": iidA2, "prior_instance_id": iidA1, "x": 1},
	} {
		if _, err := ParseExchangeRequest(bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	if _, _, err := ParseExchange(map[string]any{"code": ok["code"], "instance_id": iidA2, "prior_instance_id": iidA1}); err != nil {
		t.Fatal("prior without machine refused")
	}
}
