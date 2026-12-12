package seatcheckout

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// Billing pause for suspended nodes (issue #45, owner 2026-11-20): while a
// node is suspended its active seat subscriptions carry Stripe
// pause_collection[behavior]=void; resume clears it. seat_collection_pause
// holds the wanted state per seat; a failed call stays pending and is
// retried by ProcessActions (the administrator's retry button).
const PauseSchema = `CREATE TABLE IF NOT EXISTS seat_collection_pause(seat_ref TEXT PRIMARY KEY,subscription_id TEXT NOT NULL,instance_id TEXT NOT NULL,want TEXT NOT NULL,applied INTEGER NOT NULL DEFAULT 0,attempts INTEGER NOT NULL DEFAULT 0,error TEXT NOT NULL DEFAULT '',updated INTEGER NOT NULL)`

// CollectionPauser is implemented by clients that can pause collection.
type CollectionPauser interface {
	SetPauseCollection(ctx context.Context, key, id string, pause bool, idem string) error
}

// SetPauseCollection sets (void) or clears pause_collection on subscription id.
func (h HTTPClient) SetPauseCollection(ctx context.Context, key, id string, pause bool, idem string) error {
	if !subIDRe.MatchString(id) {
		return errors.New("stripe: invalid subscription id")
	}
	form := url.Values{"pause_collection": {""}}
	if pause {
		form = url.Values{"pause_collection[behavior]": {"void"}}
	}
	status, kind, err := h.call(ctx, key, http.MethodPost, "/v1/subscriptions/"+id, form, idem)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("stripe status %d %s", status, kind)
	}
	return nil
}

// PauseResult counts one node's billing pause rows.
type PauseResult struct{ Applied, Pending, Failed int }

// SetNodeCollectionPaused records the wanted state for every live seat
// subscription of instance, then tries the Stripe calls once.
func (s *Service) SetNodeCollectionPaused(ctx context.Context, instance string, pause bool) (PauseResult, error) {
	want := map[bool]string{true: "pause", false: "resume"}[pause]
	now := s.Now()
	err := s.Run(true, func(c *sql.Conn) error {
		if pause {
			rows, err := c.QueryContext(ctx, `SELECT seat_ref,subscription_id FROM seat_subscriptions WHERE instance_id=? AND subscription_id<>'' AND revoked_at=0 AND status IN ('active','past_due','trialing','incomplete')`, instance)
			if err != nil {
				return err
			}
			type sub struct{ seat, id string }
			var subs []sub
			for rows.Next() {
				var x sub
				if err := rows.Scan(&x.seat, &x.id); err != nil {
					rows.Close()
					return err
				}
				subs = append(subs, x)
			}
			rows.Close()
			for _, x := range subs {
				if _, err := c.ExecContext(ctx, `DELETE FROM seat_collection_pause WHERE seat_ref=?`, x.seat); err != nil {
					return err
				}
				if _, err := c.ExecContext(ctx, `INSERT INTO seat_collection_pause(seat_ref,subscription_id,instance_id,want,applied,attempts,error,updated) VALUES(?,?,?,?,0,0,'',?)`, x.seat, x.id, instance, want, now); err != nil {
					return err
				}
			}
			return nil
		}
		_, err := c.ExecContext(ctx, `UPDATE seat_collection_pause SET want='resume',applied=0,attempts=0,error='',updated=? WHERE instance_id=? AND want='pause'
AND seat_ref NOT IN (SELECT seat_ref FROM seat_ban_pause WHERE resumed_at=0)`, now, instance)
		return err
	})
	if err != nil {
		return PauseResult{}, err
	}
	if _, err := s.processPauses(ctx); err != nil {
		return PauseResult{}, err
	}
	return s.NodePauseState(ctx, instance, want)
}

// NodePauseState counts rows of instance with the wanted state.
func (s *Service) NodePauseState(ctx context.Context, instance, want string) (PauseResult, error) {
	var out PauseResult
	err := s.Run(false, func(c *sql.Conn) error {
		return c.QueryRowContext(ctx, `SELECT COALESCE(sum(CASE WHEN applied=1 THEN 1 ELSE 0 END),0),COALESCE(sum(CASE WHEN applied=0 AND error='' THEN 1 ELSE 0 END),0),COALESCE(sum(CASE WHEN applied=0 AND error<>'' THEN 1 ELSE 0 END),0) FROM seat_collection_pause WHERE instance_id=? AND want=?`, instance, want).Scan(&out.Applied, &out.Pending, &out.Failed)
	})
	return out, err
}

// processPauses makes the pending pause/resume calls; applied resume rows
// are removed. It returns how many calls succeeded.
func (s *Service) processPauses(ctx context.Context) (int, error) {
	key, ok := LoadKey(s.Root)
	pauser, can := s.client().(CollectionPauser)
	if !ok || !can {
		return 0, nil
	}
	type job struct {
		seat, sub, want string
		attempts        int64
	}
	var jobs []job
	if err := s.Run(false, func(c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, `SELECT seat_ref,subscription_id,want,attempts FROM seat_collection_pause WHERE applied=0 AND attempts<? ORDER BY updated LIMIT 100`, MaxActionAttempts)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var j job
			if err := rows.Scan(&j.seat, &j.sub, &j.want, &j.attempts); err != nil {
				return err
			}
			jobs = append(jobs, j)
		}
		return rows.Err()
	}); err != nil {
		return 0, err
	}
	done := 0
	for _, j := range jobs {
		err := pauser.SetPauseCollection(ctx, key, j.sub, j.want == "pause", fmt.Sprintf("ow-pause-%s-%s-%d", j.seat, j.want, j.attempts))
		now := s.Now()
		werr := s.Run(true, func(c *sql.Conn) error {
			if err != nil {
				_, e := c.ExecContext(ctx, `UPDATE seat_collection_pause SET attempts=attempts+1,error=?,updated=? WHERE seat_ref=? AND want=?`, truncateRunes(err.Error(), 300), now, j.seat, j.want)
				return e
			}
			if j.want == "resume" {
				_, e := c.ExecContext(ctx, `DELETE FROM seat_collection_pause WHERE seat_ref=? AND want='resume'`, j.seat)
				return e
			}
			_, e := c.ExecContext(ctx, `UPDATE seat_collection_pause SET applied=1,error='',updated=? WHERE seat_ref=? AND want=?`, now, j.seat, j.want)
			return e
		})
		if werr != nil {
			return done, werr
		}
		if err == nil {
			done++
		}
	}
	return done, nil
}
