package instanceweb

import (
	"context"
	"testing"

	"openwises/platform/internal/metering"
)

// Seat activity (1.0.24): last use from channel opens and metered calls,
// conversations = runs of calls split by > 30 min of silence that start
// inside the last 24 h.
func TestSeatActivity(t *testing.T) {
	a := publicOffersApp(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.Store.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	const ref = "sco_0123456789abcdef0123456789abcdef"
	now := int64(2_000_000_000)
	// nothing recorded yet: 0 / 0
	if last, conv, err := a.seatActivity(ctx, ref, 1, now); err != nil || last != 0 || conv != 0 {
		t.Fatalf("empty: %d %d %v", last, conv, err)
	}
	if err := (metering.Ledger{DB: a.Store.DB}).EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	call := func(id string, at int64) {
		exec(`INSERT INTO metering_ledger(request_id,user_id,model,input_tokens,output_tokens,cache_read_tokens,cache_write_5m_tokens,
cache_write_1h_tokens,cost_micros,final,outcome,status,created_at) VALUES(?,1,'claude-sonnet-4-5',1,1,0,0,0,1,1,'complete',200,?)`, id, at)
	}
	// a run that began before the window and goes on inside it (not new)
	call("m0", now-activityWindow-600)
	call("m1", now-activityWindow+600)
	// conversation 1: three calls 5 min apart
	call("m2", now-10*3600)
	call("m3", now-10*3600+300)
	call("m4", now-10*3600+600)
	// conversation 2 after > 30 min of silence
	call("m5", now-2*3600)
	// conversation 3, the latest call
	call("m6", now-600)
	// another user's calls never count
	exec(`INSERT INTO metering_ledger(request_id,user_id,model,input_tokens,output_tokens,cache_read_tokens,cache_write_5m_tokens,
cache_write_1h_tokens,cost_micros,final,outcome,status,created_at) VALUES('o1',2,'x',1,1,0,0,0,1,1,'complete',200,?)`, now-60)
	last, conv, err := a.seatActivity(ctx, ref, 1, now)
	if err != nil || last != now-600 || conv != 3 {
		t.Fatalf("calls: last %d conv %d err %v", last-now, conv, err)
	}
	// a later terminal/SSH channel open moves last_active, not the count
	exec(`INSERT INTO audit_log(actor,action,target,detail,created_at) VALUES('market:x',?,?, 'opened', ?)`, channelOpenAction, ref, now-60)
	exec(`INSERT INTO audit_log(actor,action,target,detail,created_at) VALUES('market:y',?,'sco_ffffffffffffffffffffffffffffffff', 'opened', ?)`, channelOpenAction, now-5)
	last, conv, err = a.seatActivity(ctx, ref, 1, now)
	if err != nil || last != now-60 || conv != 3 {
		t.Fatalf("channel: last %d conv %d err %v", last-now, conv, err)
	}
}
