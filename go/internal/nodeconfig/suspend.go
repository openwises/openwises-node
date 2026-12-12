package nodeconfig

import (
	"context"
	"database/sql"
	"errors"
)

// Node suspension (issue #45): an administrator stops a node's service for
// buyers. While a row exists the centre issues no buyer sign-in to the node
// and sells no seat on it; the directory listing is hidden and restored on
// resume (prev_listed). Removing the row resumes the node.
const SuspendSchema = `CREATE TABLE IF NOT EXISTS node_suspensions(instance_id TEXT PRIMARY KEY,reason TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL,prev_listed INTEGER NOT NULL DEFAULT -1,created INTEGER NOT NULL)`

// DeletionSchema records soft-deleted nodes (issue #45 node removal).
const DeletionSchema = `CREATE TABLE IF NOT EXISTS node_deletions(instance_id TEXT PRIMARY KEY,hostname TEXT NOT NULL DEFAULT '',owner_id TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL,seats INTEGER NOT NULL DEFAULT 0,buyers INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL)`

var ErrNodeSuspended = &Error{"node_suspended", "这个节点已被平台暂停服务，暂时无法进入或购买。", "This node is suspended by the platform. Sign-in and purchases are unavailable for now."}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Suspended reports whether instanceID is suspended. A store without the
// table (older schema) has no suspensions.
func Suspended(ctx context.Context, q rowQuerier, instanceID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM node_suspensions WHERE instance_id=?`, instanceID).Scan(&n)
	if err != nil {
		if isMissingTable(err) {
			return false, nil
		}
		return false, err
	}
	return n > 0, nil
}

func isMissingTable(err error) bool {
	var s string
	if err != nil {
		s = err.Error()
	}
	return errors.Is(err, sql.ErrNoRows) || containsAny(s, "no such table", "does not exist")
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		for i := 0; i+len(x) <= len(s); i++ {
			if s[i:i+len(x)] == x {
				return true
			}
		}
	}
	return false
}

func (s *Service) refuseSuspended(instanceID string) error {
	suspended, err := Suspended(context.Background(), s.DB, instanceID)
	if err != nil {
		return err
	}
	if suspended {
		return ErrNodeSuspended
	}
	return nil
}

// SaleHeldCtx reports whether instanceID is a pilot node on sale-hold
// (nodeinstall/salehold.go): no checkout until an administrator allows it.
func SaleHeldCtx(ctx context.Context, q rowQuerier, instanceID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM node_sale_hold WHERE instance_id=? AND released_at=0`, instanceID).Scan(&n)
	if err != nil {
		if isMissingTable(err) {
			return false, nil
		}
		return false, err
	}
	return n > 0, nil
}
