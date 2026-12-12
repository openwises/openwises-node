package freebenefit

import (
	"context"
	"database/sql"
	"errors"
)

// ListLimit is the most reviews one channel page carries.
const ListLimit = 100

// Review is one queued case on the admin review page.
type Review struct {
	UID        string
	Email      string
	Benefit    string
	Reason     string
	OtherEmail string
	Created    int64
	Country    string // registration country, "" when unknown
	SameIP     bool   // registered from the same network as the holder
}

// Manager serves the configuration-channel operations
//
//	freebenefit.list   {}                                  -> {"reviews": [...], "total": n}
//	freebenefit.count  {}                                  -> {"count": n}
//	freebenefit.decide {"uid","benefit","approve": bool}   -> {"state": "approved"|"denied"}
//
// over the customer accounts DB (pending reviews only).
type Manager struct {
	DB  func() *sql.DB
	Now func() int64
}

var errRequest = errors.New("Invalid free benefit review request")

// Perform runs one operation (without the "freebenefit." prefix).
func (m Manager) Perform(operation string, payload map[string]any, actor string) (map[string]any, error) {
	if m.DB == nil || m.Now == nil {
		return nil, errRequest
	}
	db := m.DB()
	ctx := context.Background()
	switch operation {
	case "count", "list":
		if len(payload) != 0 {
			return nil, errRequest
		}
		if err := Purge(ctx, db, m.Now()); err != nil {
			return nil, err
		}
		var total int64
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM free_benefit_reviews WHERE state=?`, StatePending).Scan(&total); err != nil {
			return nil, err
		}
		if operation == "count" {
			return map[string]any{"count": total}, nil
		}
		list, err := pending(ctx, db)
		if err != nil {
			return nil, err
		}
		out := make([]any, 0, len(list))
		for _, r := range list {
			out = append(out, ToMap(r))
		}
		return map[string]any{"reviews": out, "total": total}, nil
	case "decide":
		uid, ok1 := payload["uid"].(string)
		benefit, ok2 := payload["benefit"].(string)
		approve, ok3 := payload["approve"].(bool)
		if len(payload) != 3 || !ok1 || !ok2 || !ok3 || uid == "" || benefit != BenefitFreeNode || actor == "" {
			return nil, errRequest
		}
		state := StateDenied
		if approve {
			state = StateApproved
		}
		res, err := db.ExecContext(ctx, `UPDATE free_benefit_reviews SET state=?,decided_at=?,decided_by=? WHERE uid=? AND benefit=? AND state=?`,
			state, m.Now(), actor, uid, benefit, StatePending)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil, errors.New("This review was already decided or no longer exists")
		}
		return map[string]any{"state": state}, nil
	}
	return nil, errRequest
}

func pending(ctx context.Context, db *sql.DB) ([]Review, error) {
	rows, err := db.QueryContext(ctx, `SELECT r.uid,COALESCE(a.email,''),r.benefit,r.reason,COALESCE(o.email,''),r.created,
 COALESCE(s.country,''),CASE WHEN s.ip_hash<>'' AND s.ip_hash=os.ip_hash THEN 1 ELSE 0 END
 FROM free_benefit_reviews r
 LEFT JOIN accounts a ON a.id=r.uid LEFT JOIN accounts o ON o.id=r.other_uid
 LEFT JOIN signup_devices s ON s.uid=r.uid LEFT JOIN signup_devices os ON os.uid=r.other_uid
 WHERE r.state=? ORDER BY r.created DESC,r.uid LIMIT ?`, StatePending, ListLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Review
	for rows.Next() {
		var r Review
		var same int64
		if err := rows.Scan(&r.UID, &r.Email, &r.Benefit, &r.Reason, &r.OtherEmail, &r.Created, &r.Country, &same); err != nil {
			return nil, err
		}
		r.SameIP = same == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// ToMap / FromMap are the configuration-channel wire form of a review.
func ToMap(r Review) map[string]any {
	return map[string]any{"uid": r.UID, "email": r.Email, "benefit": r.Benefit, "reason": r.Reason,
		"other_email": r.OtherEmail, "created": r.Created, "country": r.Country, "same_ip": r.SameIP}
}

// FromMap validates one wire review (exact keys, typed values).
func FromMap(m map[string]any) (Review, bool) {
	if len(m) != 8 {
		return Review{}, false
	}
	var r Review
	var ok bool
	str := func(k string, dst *string) bool { v, ok := m[k].(string); *dst = v; return ok }
	if !str("uid", &r.UID) || !str("email", &r.Email) || !str("benefit", &r.Benefit) || !str("reason", &r.Reason) ||
		!str("other_email", &r.OtherEmail) || !str("country", &r.Country) {
		return Review{}, false
	}
	if r.SameIP, ok = m["same_ip"].(bool); !ok {
		return Review{}, false
	}
	switch n := m["created"].(type) {
	case int64:
		r.Created = n
	case int:
		r.Created = int64(n)
	case float64:
		r.Created = int64(n)
	default:
		return Review{}, false
	}
	if r.UID == "" {
		return Review{}, false
	}
	return r, true
}
