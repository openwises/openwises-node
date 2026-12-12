package instanceweb

// seat_activity.go — per-seat activity for the centre's seat picker
// (node 1.0.24; 「上次使用 … · N 个对话」, sorting by last use). Derived
// from what the node already records, never content and never paths:
//
//   - last_active: the latest of the seat's workspace channel opens
//     (audit_log market.channel_opened, target = seat_ref: terminals and
//     the Desktop's SSH sessions) and its last metered Claude/Codex call
//     (metering_ledger.created_at for the seat's user); 0 = never.
//   - conv_24h: Claude/Codex conversations started or resumed in the last
//     24 hours: the seat's metered calls grouped into runs, a gap of more
//     than conversationGap starting a new one; a run counts when it
//     starts inside the 24 hours.

import (
	"context"
)

const (
	conversationGap   = 30 * 60 // seconds of silence that end a conversation
	activityWindow    = 24 * 3600
	activityMaxRows   = 20000 // bound on the calls read per seat
	activityMaxConv   = 10000 // the centre's bound
	channelOpenAction = "market.channel_opened"
)

func (a *App) seatActivity(ctx context.Context, seatRef string, uid, now int64) (last, conv int64, err error) {
	if ok, e := usrTableExists(ctx, a.Store.DB, "audit_log"); e != nil {
		return 0, 0, e
	} else if ok {
		rows, e := a.Store.Rows(ctx, `SELECT MAX(created_at) AS t FROM audit_log WHERE action=? AND target=?`, channelOpenAction, seatRef)
		if e != nil {
			return 0, 0, e
		}
		if len(rows) == 1 {
			if t, ok := toInt64(rows[0]["t"]); ok && t > last {
				last = t
			}
		}
	}
	ok, e := usrTableExists(ctx, a.Store.DB, "metering_ledger")
	if e != nil || !ok || uid <= 0 {
		return last, 0, e
	}
	rows, e := a.Store.Rows(ctx, `SELECT MAX(created_at) AS t FROM metering_ledger WHERE user_id=?`, uid)
	if e != nil {
		return 0, 0, e
	}
	if len(rows) == 1 {
		if t, ok := toInt64(rows[0]["t"]); ok && t > last {
			last = t
		}
	}
	// one gap of history before the window, so a run that began before it
	// and goes on inside it is not counted as a new conversation
	since := now - activityWindow - conversationGap
	calls, e := a.Store.Rows(ctx, `SELECT created_at AS t FROM metering_ledger WHERE user_id=? AND created_at>=? AND created_at<=?
 ORDER BY created_at LIMIT ?`, uid, since, now, activityMaxRows)
	if e != nil {
		return 0, 0, e
	}
	prev := int64(-1)
	for _, r := range calls {
		t, ok := toInt64(r["t"])
		if !ok {
			continue
		}
		if (prev < 0 || t-prev > conversationGap) && t >= now-activityWindow {
			conv++
		}
		prev = t
	}
	if conv > activityMaxConv {
		conv = activityMaxConv
	}
	if last > now {
		last = now
	}
	return last, conv, nil
}
