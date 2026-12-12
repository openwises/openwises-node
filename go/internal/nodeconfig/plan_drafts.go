package nodeconfig

// plan_drafts.go — -15t 「代建套餐草稿」: an administrator drafts a plan for
// a node; the owner reviews it and publishes it (「查看并上架」). Direct
// publish by the administrator only when the owner switched on 「允许平台
// 代管套餐」 (node_plan_delegation, default off) or the administrator owns
// the node. A draft always becomes a NEW plan through SavePlan (the same
// validation and Claude seat rule as the sharer side), so publishing never
// changes the price of a live plan or of its current subscribers.

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// PlanDraftSchema is additive DDL (customer plane).
var PlanDraftSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_plan_drafts(id TEXT PRIMARY KEY,instance_id TEXT NOT NULL,plan TEXT NOT NULL,note TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',created INTEGER NOT NULL,decided_at INTEGER NOT NULL DEFAULT 0,decided_by TEXT NOT NULL DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS node_plan_delegation(instance_id TEXT PRIMARY KEY,enabled INTEGER NOT NULL,updated INTEGER NOT NULL)`,
}

func init() { Schema = append(Schema, PlanDraftSchema...) }

// Plan draft errors.
var (
	ErrDraftNotFound = &Error{"draft_not_found", "找不到这份套餐草稿，或它已处理。", "This plan draft was not found or is already handled."}
	ErrDelegationOff = &Error{"delegation_off", "所有者没有开启「允许平台代管套餐」，草稿需要所有者查看并上架。", "The owner has not allowed the platform to manage plans; the owner must review and publish the draft."}
	// MaxPendingDrafts bounds the open drafts of one node.
	ErrTooManyDrafts = &Error{"too_many_drafts", "这个节点的待处理草稿太多。", "This node has too many open drafts."}
)

// MaxPendingDrafts is the most open drafts one node can have.
const MaxPendingDrafts = 10

// PlanDraft is one stored draft.
type PlanDraft struct {
	ID, InstanceID, Note, Actor, State string
	Plan                               Plan
	Created                            int64
}

type draftDoc struct {
	Name          string `json:"name"`
	AICategory    string `json:"ai_category"`
	Seats         int64  `json:"seats"`
	PriceMinor    int64  `json:"price_minor"`
	Currency      string `json:"currency"`
	Period        string `json:"period"`
	MaxSeatsTotal int64  `json:"max_seats_total"`
}

// CreatePlanDraft validates p with the sharer rules (Normalize) and stores
// it as a pending draft (never on sale by itself).
func (s *Service) CreatePlanDraft(instanceID, actor string, p Plan, note string) (string, error) {
	p.Ref, p.Enabled = "", false
	if err := p.Normalize(); err != nil {
		return "", err
	}
	note = cleanText(note)
	if len([]rune(note)) > 300 {
		note = string([]rune(note)[:300])
	}
	raw, _ := json.Marshal(draftDoc{p.Name, p.AICategory, p.Seats, p.PriceMinor, p.Currency, p.Period, p.MaxSeatsTotal})
	id := "pd_" + randHex(8)
	err := s.tx(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM node_plan_drafts WHERE instance_id=? AND state='pending'`, instanceID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxPendingDrafts {
			return ErrTooManyDrafts
		}
		_, err := tx.Exec(`INSERT INTO node_plan_drafts(id,instance_id,plan,note,actor,state,created) VALUES(?,?,?,?,?,'pending',?)`, id, instanceID, string(raw), note, actor, s.now())
		return err
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// PlanDrafts lists the node's drafts, newest first (at most 20).
func (s *Service) PlanDrafts(instanceID string) []PlanDraft {
	out := []PlanDraft{}
	rows, err := s.DB.Query(`SELECT id,plan,note,actor,state,created FROM node_plan_drafts WHERE instance_id=? ORDER BY created DESC LIMIT 20`, instanceID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var d PlanDraft
		var raw string
		if rows.Scan(&d.ID, &raw, &d.Note, &d.Actor, &d.State, &d.Created) != nil {
			continue
		}
		var doc draftDoc
		if json.Unmarshal([]byte(raw), &doc) != nil {
			continue
		}
		d.InstanceID = instanceID
		d.Plan = Plan{Name: doc.Name, AICategory: doc.AICategory, Seats: doc.Seats, PriceMinor: doc.PriceMinor, Currency: doc.Currency, Period: doc.Period, MaxSeatsTotal: doc.MaxSeatsTotal}
		out = append(out, d)
	}
	return out
}

// PlanDelegation reports the owner's 「允许平台代管套餐」 (default off).
func (s *Service) PlanDelegation(instanceID string) bool {
	var on int64
	_ = s.DB.QueryRow(`SELECT enabled FROM node_plan_delegation WHERE instance_id=?`, instanceID).Scan(&on)
	return on == 1
}

// SetPlanDelegation is the owner's switch.
func (s *Service) SetPlanDelegation(owner, instanceID string, on bool) error {
	if err := s.mustOwn(owner, instanceID); err != nil {
		return err
	}
	v := map[bool]int64{true: 1, false: 0}[on]
	_, err := s.DB.Exec(`INSERT INTO node_plan_delegation(instance_id,enabled,updated) VALUES(?,?,?) ON CONFLICT(instance_id) DO UPDATE SET enabled=excluded.enabled,updated=excluded.updated`, instanceID, v, s.now())
	return err
}

// PublishPlanDraft puts a pending draft on sale as a new plan of the node.
// by is "owner" (the owner's review) or an administrator id; an
// administrator may publish only with delegation on or as the node's
// owner (adminUID == owner).
func (s *Service) PublishPlanDraft(owner, instanceID, draftID, by string, byAdmin bool) error {
	if byAdmin && !s.PlanDelegation(instanceID) && by != owner {
		return ErrDelegationOff
	}
	var d *PlanDraft
	for _, x := range s.PlanDrafts(instanceID) {
		if x.ID == draftID && x.State == "pending" {
			x := x
			d = &x
		}
	}
	if d == nil {
		return ErrDraftNotFound
	}
	p := d.Plan
	p.Enabled = true
	if err := s.SavePlan(owner, instanceID, p); err != nil {
		return err
	}
	res, err := s.DB.Exec(`UPDATE node_plan_drafts SET state='published',decided_at=?,decided_by=? WHERE id=? AND instance_id=? AND state='pending'`, s.now(), by, draftID, instanceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("nodeconfig: draft changed while publishing")
	}
	return nil
}

// DiscardPlanDraft closes a pending draft without publishing it.
func (s *Service) DiscardPlanDraft(instanceID, draftID, by string) error {
	res, err := s.DB.Exec(`UPDATE node_plan_drafts SET state='discarded',decided_at=?,decided_by=? WHERE id=? AND instance_id=? AND state='pending'`, s.now(), by, draftID, instanceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrDraftNotFound
	}
	return nil
}
