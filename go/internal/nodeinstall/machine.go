package nodeinstall

// machine.go — one node per machine (-16, coordinator 2026-11-23, node
// 1.0.18). The installer sends the machine key it always sent for the
// Free tier rule ("machine": sha256 hex of "openwises-node-machine:" +
// machine-id + ":" + DMI uuid; the container edition sends the host's
// hash from OPENWISES_HOST_MACHINE) and, when its state still holds a
// binding the centre did not remove, "prior_instance_id". The centre
// keeps the key per node (node_host_machines; never an IP) and decides
// at the code exchange:
//
//   - another account holds a live node on this machine -> 403
//     machine_owned_elsewhere (no takeover, nothing about that account);
//   - prior_instance_id is a live node of the code's owner on this
//     machine (or one with no key recorded yet) -> reattach: the agent
//     config carries that node's binding (same instance, same #) and the
//     fresh agent's bind is confirmed as a device replacement
//     (hub InstanceRecovery.ReattachFor through hubroutes autoConfirm);
//   - the owner already has a live node on this machine and the install
//     says nothing about it -> 409 already_on_this_machine with that
//     node's number; the code stays unused and the owner is asked
//     「接回原节点？」 (on /account 分享者, ReattachOffers; Desktop asks
//     before it gets a code: IssueOnMachine -> reattach_offer). The
//     answer is stored on the code: reattach, or install as a new node.
//     Running the same command again then follows the answer.
//
// Nodes installed before -16 have no key until they reinstall; they are
// matched only through prior_instance_id.

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"log"
	"regexp"
	"strconv"

	"openwises/platform/internal/licensing"
)

// MachineSchema is the additive DDL (applied by Initialize with Schema).
var MachineSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_host_machines(instance_id TEXT PRIMARY KEY,owner_id TEXT NOT NULL,machine TEXT NOT NULL,
    created INTEGER NOT NULL,updated INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS node_host_machines_machine ON node_host_machines(machine)`,
	// One row per install code that met a node of its owner on the same
	// machine: the offer and its answer (choice -1 open, 1 reattach
	// target, 0 new node). offer_id is the public handle of the row.
	`CREATE TABLE IF NOT EXISTS node_install_reattach(code_hash TEXT PRIMARY KEY,offer_id TEXT NOT NULL UNIQUE,owner_id TEXT NOT NULL,
    machine TEXT NOT NULL,target TEXT NOT NULL,choice INTEGER NOT NULL DEFAULT -1,created INTEGER NOT NULL,decided_at INTEGER NOT NULL DEFAULT 0)`,
	// Exchanges that reattached a node (the bind that follows replaces
	// the node's device, within ReattachWindow).
	`CREATE TABLE IF NOT EXISTS node_reattached(code_hash TEXT PRIMARY KEY,instance_id TEXT NOT NULL,owner_id TEXT NOT NULL,at INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS node_reattached_instance ON node_reattached(instance_id,at)`,
}

func init() { Schema = append(Schema, MachineSchema...) }

// ReattachWindow is how long after a reattaching exchange the node's
// new bind is confirmed as a device replacement (the life of a code).
const ReattachWindow = CodeTTL

var (
	// ErrMachineElsewhere: another account holds a live node on this
	// machine. The refusal names nobody.
	ErrMachineElsewhere = &Error{"machine_owned_elsewhere"}
	// ErrOfferUnknown: no open 「接回原节点？」 offer of this account.
	ErrOfferUnknown = &Error{"offer_unknown"}
)

// MachineError is already_on_this_machine: the owner's node NodeNo is
// live on this machine (Name: the owner's label, "" = none).
type MachineError struct {
	NodeNo   int64
	Name     string
	Instance string
}

func (e *MachineError) Error() string { return "nodeinstall: already_on_this_machine" }

// Code is the wire code.
func (e *MachineError) Code() string { return "already_on_this_machine" }

// ReattachOffer is the 「接回原节点？」 question for one machine.
type ReattachOffer struct {
	NodeNo int64  `json:"node_no"`
	Name   string `json:"name"`
}

// ExchangeRequest is a parsed install-config body.
type ExchangeRequest struct {
	Code, InstanceID, Machine, Prior string
}

// ParseExchangeRequest validates the exchange body: code and
// instance_id, plus the optional machine hash and prior_instance_id
// (node 1.0.18); any other key, or a malformed optional one, refuses.
func ParseExchangeRequest(body map[string]any) (ExchangeRequest, error) {
	var q ExchangeRequest
	n := 2
	if _, ok := body["machine"]; ok {
		if q.Machine = MachineOf(body); q.Machine == "" {
			return q, ErrInvalidCode
		}
		n++
	}
	if v, ok := body["prior_instance_id"]; ok {
		p, _ := v.(string)
		if !uuidRe.MatchString(p) {
			return q, ErrInvalidCode
		}
		q.Prior = p
		n++
	}
	if len(body) != n {
		return q, ErrInvalidCode
	}
	code, ok1 := body["code"].(string)
	iid, ok2 := body["instance_id"].(string)
	if !ok1 || !ok2 || !codeRe.MatchString(code) || !uuidRe.MatchString(iid) {
		return q, ErrInvalidCode
	}
	q.Code, q.InstanceID = code, iid
	return q, nil
}

type machineNode struct {
	instance, owner string
}

// machineNodes lists the live nodes (active binding) recorded on machine.
func (s *Service) machineNodes(machine string) ([]machineNode, error) {
	rows, err := s.DB.Query(`SELECT h.instance_id,h.owner_id FROM node_host_machines h
 JOIN license_authority_bindings b ON b.instance_id=h.instance_id AND b.status='active' AND b.owner_id=h.owner_id
 WHERE h.machine=? ORDER BY h.updated DESC,h.instance_id`, machine)
	if err != nil {
		if missingTableErr(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []machineNode
	for rows.Next() {
		var m machineNode
		if err := rows.Scan(&m.instance, &m.owner); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// liveOrder is the licence order of owner's most recent live node ("" =
// none).
func (s *Service) liveOrder(owner string) string {
	var order string
	_ = s.DB.QueryRow(`SELECT b.order_id FROM license_authority_bindings b LEFT JOIN node_host_machines h ON h.instance_id=b.instance_id
 WHERE b.owner_id=? AND b.status='active' ORDER BY COALESCE(h.updated,0) DESC,b.instance_id LIMIT 1`, owner).Scan(&order)
	return order
}

// liveBinding is instanceID's active binding when owner holds it.
func (s *Service) liveBinding(owner, instanceID string) (licensing.Binding, bool) {
	b := licensing.Binding{InstanceID: instanceID}
	var status string
	err := s.DB.QueryRow(`SELECT owner_id,order_id,license_id,status FROM license_authority_bindings WHERE instance_id=?`, instanceID).
		Scan(&b.OwnerID, &b.OrderID, &b.LicenseID, &status)
	if err != nil || status != "active" || b.OwnerID != owner || owner == "" {
		return b, false
	}
	return b, true
}

// recordedMachine is the key stored for instanceID ("" = none).
func (s *Service) recordedMachine(instanceID string) string {
	var m string
	_ = s.DB.QueryRow(`SELECT machine FROM node_host_machines WHERE instance_id=?`, instanceID).Scan(&m)
	return m
}

// RecordMachine stores machine as instanceID's key (owner's node).
func (s *Service) RecordMachine(owner, instanceID, machine string, now int64) error {
	if !machineRe.MatchString(machine) || owner == "" || instanceID == "" {
		return nil
	}
	_, err := s.DB.Exec(`INSERT INTO node_host_machines(instance_id,owner_id,machine,created,updated) VALUES(?,?,?,?,?)
 ON CONFLICT(instance_id) DO UPDATE SET owner_id=excluded.owner_id,machine=excluded.machine,updated=excluded.updated`,
		instanceID, owner, machine, now, now)
	return err
}

// nodeFacts are the number and owner label of instanceID.
func (s *Service) nodeFacts(owner, instanceID string) (int64, string) {
	var no int64
	var name string
	_ = s.DB.QueryRow(`SELECT node_no FROM node_numbers WHERE instance_id=?`, instanceID).Scan(&no)
	_ = s.DB.QueryRow(`SELECT label FROM node_owner_labels WHERE instance_id=? AND owner_id=?`, instanceID, owner).Scan(&name)
	return no, name
}

// mineOn splits the live nodes on machine into the owner's and reports
// whether another account holds one.
func (s *Service) mineOn(owner, machine string) (mine []string, elsewhere bool, err error) {
	nodes, err := s.machineNodes(machine)
	if err != nil {
		return nil, false, err
	}
	for _, n := range nodes {
		if n.owner == owner {
			mine = append(mine, n.instance)
		} else {
			elsewhere = true
		}
	}
	return mine, elsewhere, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func newOfferID() (string, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// decide is the machine rule of one exchange of codeHash (owner's code):
// the node to reattach ("" = a new node) or the refusal.
func (s *Service) decide(codeHash, owner string, q ExchangeRequest, now int64) (string, error) {
	if q.Machine == "" {
		// No key (older installer, or a server without ids): only a prior
		// node of the owner that has no key on record can come back.
		if q.Prior != "" && s.recordedMachine(q.Prior) == "" {
			if _, ok := s.liveBinding(owner, q.Prior); ok {
				return q.Prior, nil
			}
		}
		return "", nil
	}
	mine, elsewhere, err := s.mineOn(owner, q.Machine)
	if err != nil {
		return "", err
	}
	if elsewhere {
		return "", ErrMachineElsewhere
	}
	if q.Prior != "" {
		if _, ok := s.liveBinding(owner, q.Prior); ok {
			if rec := s.recordedMachine(q.Prior); rec == "" || rec == q.Machine {
				return q.Prior, nil
			}
		}
	}
	var target, machine string
	choice := int64(-1)
	err = s.DB.QueryRow(`SELECT target,choice,machine FROM node_install_reattach WHERE code_hash=?`, codeHash).Scan(&target, &choice, &machine)
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !missingTableErr(err) {
		return "", err
	}
	if machine == q.Machine {
		switch {
		case choice == 0:
			return "", nil
		case choice == 1 && contains(mine, target):
			return target, nil
		}
	}
	if len(mine) == 0 {
		return "", nil
	}
	no, name := s.nodeFacts(owner, mine[0])
	if choice == -1 || machine != q.Machine || !contains(mine, target) {
		id, err := newOfferID()
		if err != nil {
			return "", err
		}
		if _, err := s.DB.Exec(`INSERT INTO node_install_reattach(code_hash,offer_id,owner_id,machine,target,choice,created) VALUES(?,?,?,?,?,-1,?)
 ON CONFLICT(code_hash) DO UPDATE SET machine=excluded.machine,target=excluded.target,choice=-1,decided_at=0`,
			codeHash, id, owner, q.Machine, mine[0], now); err != nil {
			return "", err
		}
	}
	return "", &MachineError{NodeNo: no, Name: name, Instance: mine[0]}
}

// codeOwner reads an unused, unexpired code's owner and order.
func (s *Service) codeOwner(codeHash string, now int64) (string, string, error) {
	var owner, order string
	err := s.DB.QueryRow(`SELECT owner_id,order_id FROM node_install_codes WHERE code_hash=? AND used_at IS NULL AND expires>?`, codeHash, now).Scan(&owner, &order)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrInvalidCode
	}
	return owner, order, err
}

// ExchangeInstall is the install-config exchange with the -16 machine
// rule: ExchangeMachine for a new node, or the reattached node's config.
func (s *Service) ExchangeInstall(q ExchangeRequest) ([]byte, error) {
	if !codeRe.MatchString(q.Code) || !uuidRe.MatchString(q.InstanceID) {
		return nil, ErrInvalidCode
	}
	now := s.Now()
	h := hashCode(q.Code)
	owner, _, err := s.codeOwner(h, now)
	if err != nil {
		return nil, err
	}
	if err := s.banGuard(owner, q.Machine); err != nil {
		return nil, err
	}
	target, err := s.decide(h, owner, q, now)
	if err != nil {
		return nil, err
	}
	if target == "" {
		// A new node needs a free slot now (the code may have been issued
		// on a full account for a reattach): pick the licence again.
		order, err := s.license(owner, now)
		if err != nil {
			return nil, err
		}
		if _, err := s.DB.Exec(`UPDATE node_install_codes SET order_id=? WHERE code_hash=? AND used_at IS NULL`, order, h); err != nil {
			return nil, err
		}
		cfg, err := s.ExchangeMachine(q.Code, q.InstanceID, q.Machine)
		if err == nil {
			if err := s.RecordMachine(owner, q.InstanceID, q.Machine, now); err != nil {
				log.Printf("nodeinstall: machine key not stored")
			}
		}
		return cfg, err
	}
	b, ok := s.liveBinding(owner, target)
	if !ok {
		return nil, ErrInvalidCode
	}
	res, err := s.DB.Exec(`UPDATE node_install_codes SET used_at=?,instance_id=? WHERE code_hash=? AND used_at IS NULL AND expires>?`, now, target, h, now)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrInvalidCode
	}
	if _, err := s.DB.Exec(`INSERT INTO node_reattached(code_hash,instance_id,owner_id,at) VALUES(?,?,?,?) ON CONFLICT(code_hash) DO NOTHING`, h, target, owner, now); err != nil {
		return nil, err
	}
	if err := s.RecordMachine(owner, target, q.Machine, now); err != nil {
		log.Printf("nodeinstall: machine key not stored")
	}
	_, _ = s.DB.Exec(`INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, owner, "node.reattached:"+target, now)
	if err := s.applyDeployHints(h, target, owner, now); err != nil {
		log.Printf("nodeinstall: deploy hints not applied")
	}
	return s.agentConfig(b)
}

// ReattachOwner reports the owner of a reattaching exchange of
// instanceID within ReattachWindow (its next bind replaces the device).
func (s *Service) ReattachOwner(instanceID string) (string, bool) {
	var owner string
	if err := s.DB.QueryRow(`SELECT owner_id FROM node_reattached WHERE instance_id=? AND at>? ORDER BY at DESC LIMIT 1`,
		instanceID, s.Now()-ReattachWindow).Scan(&owner); err != nil || owner == "" {
		return "", false
	}
	if _, ok := s.liveBinding(owner, instanceID); !ok {
		return "", false
	}
	return owner, true
}

// IssueOnMachine is Issue for the Desktop deploy step, which knows the
// computer's machine key (host_machine) before it makes a code. With a
// live node of owner on that machine and no answer yet it returns the
// 「接回原节点？」 offer and no code; reattach true mints a code that
// reattaches that node (no free slot needed), false one for a new node.
func (s *Service) IssueOnMachine(owner, machine string, reattach *bool) (string, int64, *ReattachOffer, error) {
	if !machineRe.MatchString(machine) {
		code, exp, err := s.Issue(owner)
		return code, exp, nil, err
	}
	if owner == "" {
		return "", 0, nil, ErrNoLicense
	}
	if err := s.banGuard(owner, machine); err != nil {
		return "", 0, nil, err
	}
	mine, elsewhere, err := s.mineOn(owner, machine)
	if err != nil {
		return "", 0, nil, err
	}
	if elsewhere {
		return "", 0, nil, ErrMachineElsewhere
	}
	if len(mine) == 0 {
		if _, err := s.license(owner, s.Now()); err != nil {
			return "", 0, nil, err
		}
		code, exp, err := s.Issue(owner)
		return code, exp, nil, err
	}
	if reattach == nil {
		no, name := s.nodeFacts(owner, mine[0])
		return "", 0, &ReattachOffer{NodeNo: no, Name: name}, nil
	}
	var code string
	var exp int64
	if *reattach {
		b, ok := s.liveBinding(owner, mine[0])
		if !ok {
			return "", 0, nil, ErrInvalidCode
		}
		code, exp, err = s.mint(owner, b.OrderID)
	} else {
		if _, err := s.license(owner, s.Now()); err != nil {
			return "", 0, nil, err
		}
		code, exp, err = s.Issue(owner)
	}
	if err != nil {
		return "", 0, nil, err
	}
	id, err := newOfferID()
	if err != nil {
		return "", 0, nil, err
	}
	choice, now := 0, s.Now()
	if *reattach {
		choice = 1
	}
	if _, err := s.DB.Exec(`INSERT INTO node_install_reattach(code_hash,offer_id,owner_id,machine,target,choice,created,decided_at) VALUES(?,?,?,?,?,?,?,?)`,
		hashCode(code), id, owner, machine, mine[0], choice, now, now); err != nil {
		return "", 0, nil, err
	}
	return code, exp, nil, nil
}

// OpenOffer is one unanswered 「接回原节点？」 of an owner.
type OpenOffer struct {
	ID       string
	Instance string
	NodeNo   int64
	Name     string
	Expires  int64
}

// ReattachOffers lists owner's open offers whose code can still be used.
func (s *Service) ReattachOffers(owner string) ([]OpenOffer, error) {
	rows, err := s.DB.Query(`SELECT r.offer_id,r.target,c.expires FROM node_install_reattach r
 JOIN node_install_codes c ON c.code_hash=r.code_hash AND c.used_at IS NULL AND c.expires>?
 WHERE r.owner_id=? AND r.choice=-1 ORDER BY r.created DESC LIMIT 5`, s.Now(), owner)
	if err != nil {
		if missingTableErr(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []OpenOffer
	for rows.Next() {
		var o OpenOffer
		if err := rows.Scan(&o.ID, &o.Instance, &o.Expires); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].NodeNo, out[i].Name = s.nodeFacts(owner, out[i].Instance)
	}
	return out, nil
}

var offerRe = regexp.MustCompile(`^[0-9a-f]{24}$`)

// DecideOffer stores owner's answer to an open offer: reattach the
// original node, or keep the install as a new node. It returns the
// original node's number.
func (s *Service) DecideOffer(owner, offerID string, reattach bool) (int64, error) {
	if !offerRe.MatchString(offerID) || owner == "" {
		return 0, ErrOfferUnknown
	}
	now := s.Now()
	choice := 0
	if reattach {
		choice = 1
	}
	res, err := s.DB.Exec(`UPDATE node_install_reattach SET choice=?,decided_at=? WHERE offer_id=? AND owner_id=? AND choice=-1
 AND code_hash IN (SELECT code_hash FROM node_install_codes WHERE used_at IS NULL AND expires>?)`, choice, now, offerID, owner, now)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, ErrOfferUnknown
	}
	var target string
	_ = s.DB.QueryRow(`SELECT target FROM node_install_reattach WHERE offer_id=?`, offerID).Scan(&target)
	_, _ = s.DB.Exec(`INSERT INTO auth_audit(actor,action,at) VALUES(?,?,?)`, owner, "node.reattach_answer:"+target+":"+strconv.Itoa(choice), now)
	no, _ := s.nodeFacts(owner, target)
	return no, nil
}
