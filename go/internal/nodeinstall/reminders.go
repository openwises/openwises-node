package nodeinstall

// reminders.go — -16b, the coordinator's 11-23 reminders a–d for a
// sharer who stopped half-way. Each step is reminded once, as a notice
// on /account and one e-mail (portal node_reminders.go, from the
// worker's account-mail ticker), and stops as soon as the step is done:
//
//	(a) install_unused  the newest install command is still unused 30 min
//	                    after it was made (it lives 1 h) -> 重新复制
//	(b) install_expired that command expired unused -> 一键重新生成
//	(c) no_plan_24h / no_plan_72h  a bound node has no plan on sale 24 h
//	                    and again 72 h after it got its number -> 设置套餐
//	(d) node_offline    a node has sent nothing for 24 h -> 查看原因
//
// node_reminders is the dedupe ledger (one row per step: rkey) and the
// notice list (done_at = 0 while the step is open). A step fires only
// inside its window (so old states never cause a burst on the first
// pass) and only while its condition holds; a row closes when the
// condition ends (code used or replaced, plan on sale, node back).

import (
	"strconv"
	"strings"
)

// ReminderSchema is the additive DDL (applied by Initialize with Schema).
var ReminderSchema = []string{
	`CREATE TABLE IF NOT EXISTS node_reminders(rkey TEXT PRIMARY KEY,owner_id TEXT NOT NULL,kind TEXT NOT NULL,ref TEXT NOT NULL,
    created INTEGER NOT NULL,done_at INTEGER NOT NULL DEFAULT 0)`,
	`CREATE INDEX IF NOT EXISTS node_reminders_owner ON node_reminders(owner_id,done_at)`,
}

func init() { Schema = append(Schema, ReminderSchema...) }

// Reminder kinds.
const (
	RemindInstallUnused  = "install_unused"
	RemindInstallExpired = "install_expired"
	RemindNoPlan24       = "no_plan_24h"
	RemindNoPlan72       = "no_plan_72h"
	RemindOffline        = "node_offline"
)

// Reminder windows (seconds).
const (
	RemindUnusedAfter = 1800
	RemindNoPlanFirst = 86400
	RemindNoPlanAgain = 3 * 86400
	RemindOfflineFor  = 86400
	// remindFireWindow: a step older than this never fires (first pass,
	// old states); remindShowFor: an open notice ages out after it.
	remindFireWindow = 86400
	remindShowFor    = 7 * 86400
)

// MaxRemindersPerPass bounds one pass.
const MaxRemindersPerPass = 50

// Reminder is one step to remind (or an open notice).
type Reminder struct {
	Key, Owner, Kind, Ref string
	// Instance, NodeNo, Name: the node of (c) and (d).
	Instance string
	NodeNo   int64
	Name     string
	Created  int64
}

func ignoreMissing(err error) error {
	if err != nil && missingTableErr(err) {
		return nil
	}
	return err
}

// newestCodes is each owner's newest install code: {created, expires,
// used} and its hash.
func (s *Service) newestCodes() (map[string][4]int64, map[string]string, error) {
	rows, err := s.DB.Query(`SELECT c.owner_id,c.code_hash,c.created,c.expires,c.used_at IS NOT NULL FROM node_install_codes c
 WHERE c.created=(SELECT max(created) FROM node_install_codes x WHERE x.owner_id=c.owner_id)`)
	if err != nil {
		return nil, nil, ignoreMissing(err)
	}
	defer rows.Close()
	info, hash := map[string][4]int64{}, map[string]string{}
	for rows.Next() {
		var owner, h string
		var created, expires int64
		var used bool
		if err := rows.Scan(&owner, &h, &created, &expires, &used); err != nil {
			return nil, nil, err
		}
		u := int64(0)
		if used {
			u = 1
		}
		if old, ok := hash[owner]; ok && old > h {
			continue // same second: one per owner, stable
		}
		info[owner], hash[owner] = [4]int64{created, expires, u, 0}, h
	}
	return info, hash, rows.Err()
}

// codeReminders are the (a) and (b) steps due now (fire) or open (show).
func (s *Service) codeReminders(now int64, fire bool) ([]Reminder, error) {
	info, hash, err := s.newestCodes()
	if err != nil {
		return nil, err
	}
	var out []Reminder
	for owner, c := range info {
		created, expires, used := c[0], c[1], c[2] == 1
		if used {
			continue
		}
		h := hash[owner]
		switch {
		case expires > now && now-created >= RemindUnusedAfter:
			out = append(out, Reminder{Key: RemindInstallUnused + ":" + h, Owner: owner, Kind: RemindInstallUnused, Ref: h})
		case expires <= now && (now-expires < remindFireWindow || !fire && now-expires < remindShowFor):
			out = append(out, Reminder{Key: RemindInstallExpired + ":" + h, Owner: owner, Kind: RemindInstallExpired, Ref: h})
		}
	}
	return out, nil
}

// lastSeen is the node's newest heartbeat (0 = never).
func (s *Service) lastSeen(instanceID string) int64 {
	var seen int64
	_ = s.DB.QueryRow(`SELECT COALESCE(max(last_issued_at),0) FROM instance_registrations WHERE instance_id=?`, instanceID).Scan(&seen)
	var m int64
	if s.DB.QueryRow(`SELECT seen FROM instance_market WHERE instance_id=?`, instanceID).Scan(&m) == nil && m > seen {
		seen = m
	}
	return seen
}

type liveNode struct {
	instance, owner string
	numbered        int64
}

func (s *Service) liveNodes() ([]liveNode, error) {
	rows, err := s.DB.Query(`SELECT b.instance_id,b.owner_id,COALESCE(n.assigned_at,0) FROM license_authority_bindings b
 LEFT JOIN node_numbers n ON n.instance_id=b.instance_id WHERE b.status='active' ORDER BY b.instance_id`)
	if err != nil {
		return nil, ignoreMissing(err)
	}
	defer rows.Close()
	var out []liveNode
	for rows.Next() {
		var n liveNode
		if err := rows.Scan(&n.instance, &n.owner, &n.numbered); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// planOnSale reports whether the node has an enabled plan (ok=false: no
// plan table, nothing is known).
func (s *Service) planOnSale(instanceID string) (bool, bool) {
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM node_plans WHERE instance_id=? AND enabled=1`, instanceID).Scan(&n); err != nil {
		return false, false
	}
	return n > 0, true
}

// nodeReminders are the (c) and (d) steps due now (fire) or open (show).
func (s *Service) nodeReminders(now int64, fire bool) ([]Reminder, error) {
	nodes, err := s.liveNodes()
	if err != nil {
		return nil, err
	}
	var out []Reminder
	for _, n := range nodes {
		if onSale, known := s.planOnSale(n.instance); known && !onSale && n.numbered > 0 {
			age := now - n.numbered
			for _, step := range []struct {
				kind  string
				after int64
			}{{RemindNoPlan72, RemindNoPlanAgain}, {RemindNoPlan24, RemindNoPlanFirst}} {
				if age < step.after {
					continue
				}
				if fire && age-step.after >= remindFireWindow*2 {
					break // too old to start reminding now
				}
				out = append(out, Reminder{Key: step.kind + ":" + n.instance, Owner: n.owner, Kind: step.kind, Ref: n.instance, Instance: n.instance})
				break // the latest step only
			}
		}
		if seen := s.lastSeen(n.instance); seen > 0 && now-seen >= RemindOfflineFor {
			if fire && now-seen-RemindOfflineFor >= remindFireWindow || !fire && now-seen >= remindShowFor {
				continue
			}
			ref := n.instance + ":" + strconv.FormatInt(seen, 10)
			out = append(out, Reminder{Key: RemindOffline + ":" + ref, Owner: n.owner, Kind: RemindOffline, Ref: ref, Instance: n.instance})
		}
	}
	return out, nil
}

func (s *Service) withFacts(list []Reminder) []Reminder {
	for i := range list {
		if list[i].Instance != "" {
			list[i].NodeNo, list[i].Name = s.nodeFacts(list[i].Owner, list[i].Instance)
		}
	}
	return list
}

// current is every step whose condition holds now (fire: also inside
// its window).
func (s *Service) current(now int64, fire bool) ([]Reminder, error) {
	a, err := s.codeReminders(now, fire)
	if err != nil {
		return nil, err
	}
	b, err := s.nodeReminders(now, fire)
	if err != nil {
		return nil, err
	}
	return append(a, b...), nil
}

// DueReminders lists the steps to remind now that were never reminded
// (at most MaxRemindersPerPass).
func (s *Service) DueReminders(now int64) ([]Reminder, error) {
	all, err := s.current(now, true)
	if err != nil {
		return nil, err
	}
	var out []Reminder
	for _, r := range all {
		var n int
		if err := s.DB.QueryRow(`SELECT count(*) FROM node_reminders WHERE rkey=?`, r.Key).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			out = append(out, r)
		}
		if len(out) >= MaxRemindersPerPass {
			break
		}
	}
	return s.withFacts(out), nil
}

// RecordReminder claims r's step (false = already reminded).
func (s *Service) RecordReminder(r Reminder, now int64) (bool, error) {
	res, err := s.DB.Exec(`INSERT INTO node_reminders(rkey,owner_id,kind,ref,created) VALUES(?,?,?,?,?) ON CONFLICT(rkey) DO NOTHING`,
		r.Key, r.Owner, r.Kind, r.Ref, now)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// CloseDoneReminders closes the open notices whose step is done.
func (s *Service) CloseDoneReminders(now int64) (int, error) {
	open, err := s.openRows("")
	if err != nil {
		return 0, err
	}
	live, err := s.liveKeys(now)
	if err != nil {
		return 0, err
	}
	closed := 0
	for _, r := range open {
		if live[r.Key] {
			continue
		}
		if _, err := s.DB.Exec(`UPDATE node_reminders SET done_at=? WHERE rkey=? AND done_at=0`, now, r.Key); err != nil {
			return closed, err
		}
		closed++
	}
	return closed, nil
}

func (s *Service) liveKeys(now int64) (map[string]bool, error) {
	all, err := s.current(now, false)
	if err != nil {
		return nil, err
	}
	live := map[string]bool{}
	for _, r := range all {
		live[r.Key] = true
	}
	return live, nil
}

func (s *Service) openRows(owner string) ([]Reminder, error) {
	q := `SELECT rkey,owner_id,kind,ref,created FROM node_reminders WHERE done_at=0`
	args := []any{}
	if owner != "" {
		q += ` AND owner_id=?`
		args = append(args, owner)
	}
	rows, err := s.DB.Query(q+` ORDER BY created DESC,rkey LIMIT 200`, args...)
	if err != nil {
		return nil, ignoreMissing(err)
	}
	defer rows.Close()
	var out []Reminder
	for rows.Next() {
		var r Reminder
		if err := rows.Scan(&r.Key, &r.Owner, &r.Kind, &r.Ref, &r.Created); err != nil {
			return nil, err
		}
		if r.Kind == RemindNoPlan24 || r.Kind == RemindNoPlan72 {
			r.Instance = r.Ref
		} else if r.Kind == RemindOffline {
			r.Instance, _, _ = strings.Cut(r.Ref, ":")
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// OpenReminders are owner's notices whose step is still open now (one
// no-plan notice per node: the latest step).
func (s *Service) OpenReminders(owner string, now int64) ([]Reminder, error) {
	if owner == "" {
		return nil, nil
	}
	open, err := s.openRows(owner)
	if err != nil || len(open) == 0 {
		return nil, err
	}
	live, err := s.liveKeys(now)
	if err != nil {
		return nil, err
	}
	var out []Reminder
	for _, r := range open {
		if live[r.Key] {
			out = append(out, r)
		}
	}
	return s.withFacts(out), nil
}
