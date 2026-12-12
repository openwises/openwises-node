package nodeconfig

import (
	"context"
	"strings"
	"testing"
)

func autoConfirmTables(t *testing.T, s *Service) *int64 {
	t.Helper()
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS auth_audit(actor TEXT,action TEXT,at INTEGER)`,
		`CREATE TABLE IF NOT EXISTS node_install_codes(code_hash TEXT PRIMARY KEY,owner_id TEXT NOT NULL,order_id TEXT NOT NULL,
    created INTEGER NOT NULL,expires INTEGER NOT NULL,used_at INTEGER,instance_id TEXT)`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	now := new(int64)
	*now = testNow
	s.Now = func() int64 { return *now }
	return now
}

func auditCount(t *testing.T, s *Service, like string) int {
	t.Helper()
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM auth_audit WHERE action LIKE ?`, like).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// -15c1 自动绑定: always on, only for the bound account's own install code.
func TestAutoConfirmRules(t *testing.T) {
	s := testService(t)
	now := autoConfirmTables(t, s)
	ctx := context.Background()
	code := func(hash, owner, iid string) {
		if _, err := s.DB.Exec(`INSERT INTO node_install_codes VALUES(?,?,?,?,?,?,?)`, hash, owner, "o", *now-60, *now+3600, *now-30, iid); err != nil {
			t.Fatal(err)
		}
	}
	code("h-a", "owner", "inst-a") // inst-a is bound to owner
	// No switch: the account's own code binds at once.
	if o, ok := s.AutoConfirmOwner("inst-a"); !ok || o != "owner" {
		t.Fatalf("own code: %q %v", o, ok)
	}
	// The old switch is not read any more: clearing it changes nothing.
	if _, err := s.ClearAutoConfirm(ctx, "owner", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.AutoConfirmOwner("inst-a"); !ok {
		t.Fatal("switch still read")
	}
	// Another account's code (inst-b bound to other, code of owner): no.
	code("h-b", "owner", "inst-b")
	if _, ok := s.AutoConfirmOwner("inst-b"); ok {
		t.Fatal("code owner is not the bound owner, still confirmed")
	}
	// No install code at all: no.
	if _, ok := s.AutoConfirmOwner("inst-x"); ok {
		t.Fatal("no code confirmed")
	}
	// Code used more than 1 h ago: a bind left pending (never registered)
	// still confirms on its next check-in; a re-bind of a node registered
	// before does not.
	*now += AutoConfirmCodeWindow + 1
	if o, ok := s.AutoConfirmOwner("inst-a"); !ok || o != "owner" {
		t.Fatalf("pending own-code bind after the window: %q %v", o, ok)
	}
	if _, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS instance_registrations(instance_id TEXT,device_id TEXT)`); err != nil {
		t.Fatal(err)
	}
	if o, ok := s.AutoConfirmOwner("inst-a"); !ok || o != "owner" {
		t.Fatalf("empty registrations: %q %v", o, ok)
	}
	if _, err := s.DB.Exec(`INSERT INTO instance_registrations VALUES('inst-a','dev')`); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.AutoConfirmOwner("inst-a"); ok {
		t.Fatal("re-bind with an old code confirmed")
	}
	// The log and audit of one confirmation.
	if err := s.RecordAutoConfirmed(ctx, "owner", "inst-a", "req-1"); err != nil {
		t.Fatal(err)
	}
	_ = s.RecordAutoConfirmed(ctx, "owner", "inst-a", "req-1")
	rows, err := AutoConfirmedSince(ctx, s.DB, *now-1, 10)
	if err != nil || len(rows) != 1 || rows[0].Owner != "owner" || rows[0].InstanceID != "inst-a" {
		t.Fatalf("log %+v %v", rows, err)
	}
	if auditCount(t, s, "node.autoconfirmed:inst-a:request=req-1") != 1 {
		t.Fatal("confirmation not audited once")
	}
}

// -15c1 「这不是我的机器」: 7 days, once, removes the node, audited.
func TestUseUnbind(t *testing.T) {
	s := testService(t)
	now := autoConfirmTables(t, s)
	ctx := context.Background()
	if _, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS instance_registrations(instance_id TEXT,device_id TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UseUnbind(ctx, "req-none"); err != ErrUnbindUnknown {
		t.Fatalf("unknown: %v", err)
	}
	if err := s.RecordAutoConfirmed(ctx, "owner", "inst-a", "req-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordAutoConfirmed(ctx, "owner", "inst-a", "req-old"); err != nil {
		t.Fatal(err)
	}
	*now += UnbindWindow - 10
	if _, err := s.DB.Exec(`UPDATE node_autoconfirm_log SET created=created-20 WHERE request_id='req-old'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UseUnbind(ctx, "req-old"); err != ErrUnbindExpired {
		t.Fatalf("expired: %v", err)
	}
	a, err := s.UseUnbind(ctx, "req-1")
	if err != nil || a.Owner != "owner" || a.InstanceID != "inst-a" {
		t.Fatalf("use: %+v %v", a, err)
	}
	if !s.Removed("inst-a") || auditCount(t, s, "node.unbind_by_mail:inst-a:request=req-1") != 1 || auditCount(t, s, "node.owner_removed:inst-a") != 1 {
		t.Fatal("not removed / not audited")
	}
	if _, err := s.UseUnbind(ctx, "req-1"); err != ErrUnbindUsed {
		t.Fatalf("second use: %v", err)
	}
}

// -14b: 席位上限（覆盖） — validated, audited, read by ClaudeLimit.
func TestClaudeLimitOverride(t *testing.T) {
	s := testService(t)
	autoConfirmTables(t, s)
	ctx := context.Background()
	base := s.ClaudeLimit("inst-a")
	for _, bad := range []int64{0, -1, 401} {
		if err := s.SetClaudeLimitOverride(ctx, "inst-a", bad, "x", "admin-plane:root"); err != ErrOverrideLimit {
			t.Fatalf("%d: %v", bad, err)
		}
	}
	if err := s.SetClaudeLimitOverride(ctx, "inst-a", 4, "  ", "admin-plane:root"); err != ErrOverrideNote {
		t.Fatalf("empty note: %v", err)
	}
	if err := s.SetClaudeLimitOverride(ctx, "inst-a", 4, "x", ""); err != ErrOverrideActor {
		t.Fatalf("no actor: %v", err)
	}
	if err := s.SetClaudeLimitOverride(ctx, "bad id", 4, "x", "a"); err != ErrOverrideNode {
		t.Fatalf("bad id: %v", err)
	}
	if auditCount(t, s, "node.seat_override%") != 0 || s.ClaudeLimit("inst-a") != base {
		t.Fatal("refused change applied")
	}
	if err := s.SetClaudeLimitOverride(ctx, "inst-a", 12, "Ultra 升级后保持", "admin-plane:root"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetClaudeLimitOverride(ctx, "inst-a", 400, "max", "admin-plane:root"); err != nil {
		t.Fatal(err)
	}
	o := s.ClaudeLimitOverrideOf("inst-a")
	if s.ClaudeLimit("inst-a") != 400 || o.Limit != 400 || o.Note != "max" || o.Actor != "admin-plane:root" || s.ReportedClaudeLimit("inst-a") != base {
		t.Fatalf("override %+v limit %d", o, s.ClaudeLimit("inst-a"))
	}
	if auditCount(t, s, "node.seat_override:inst-a:%") != 2 || auditCount(t, s, "node.seat_override:inst-a:12:Ultra%") != 1 {
		t.Fatal("set not audited")
	}
	if _, err := s.ClearClaudeLimitOverride(ctx, "inst-a", "", "admin-plane:root"); err != ErrOverrideNote {
		t.Fatalf("clear without note: %v", err)
	}
	if removed, err := s.ClearClaudeLimitOverride(ctx, "inst-a", "back to accounts", "admin-plane:root"); err != nil || !removed || s.ClaudeLimit("inst-a") != base {
		t.Fatalf("clear: %v %v", removed, err)
	}
	if removed, _ := s.ClearClaudeLimitOverride(ctx, "inst-a", "again", "admin-plane:root"); removed || auditCount(t, s, "node.seat_override_cleared:%") != 1 {
		t.Fatal("clear audited twice")
	}
	var actor string
	_ = s.DB.QueryRow(`SELECT actor FROM auth_audit WHERE action LIKE 'node.seat_override_cleared:%'`).Scan(&actor)
	if !strings.HasPrefix(actor, "admin-plane:") {
		t.Fatalf("actor %q", actor)
	}
}

// -15c1 review: binds not from the account's own code are asked by mail
// once; 「是我的」 approves (BindApproved), 「不是我的」 removes the node;
// each link works 7 days, once, audited.
func TestBindAsk(t *testing.T) {
	s := testService(t)
	now := autoConfirmTables(t, s)
	ctx := context.Background()
	if _, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS instance_registrations(instance_id TEXT,device_id TEXT)`); err != nil {
		t.Fatal(err)
	}
	if got := s.BoundOwner("inst-a"); got != "owner" {
		t.Fatalf("bound owner %q", got)
	}
	if added, err := s.RecordBindAsk(ctx, "owner", "inst-a", "req-1"); err != nil || !added {
		t.Fatalf("ask: %v %v", added, err)
	}
	// The node asks again (new request): no second row, no second mail.
	if added, err := s.RecordBindAsk(ctx, "owner", "inst-a", "req-2"); err != nil || added {
		t.Fatalf("second ask: %v %v", added, err)
	}
	rows, err := BindAsksSince(ctx, s.DB, *now-1, 10)
	if err != nil || len(rows) != 1 || rows[0].RequestID != "req-1" || rows[0].Owner != "owner" {
		t.Fatalf("asks %+v %v", rows, err)
	}
	if auditCount(t, s, "node.bind_asked:inst-a:request=req-1") != 1 {
		t.Fatal("ask not audited")
	}
	if _, ok := s.BindApproved("inst-a"); ok {
		t.Fatal("approved before the answer")
	}
	if _, err := s.AnswerBindAsk(ctx, "req-1", "maybe"); err != ErrBindAskAnswer {
		t.Fatalf("bad answer: %v", err)
	}
	if _, err := s.AnswerBindAsk(ctx, "req-2", BindAskMine); err != ErrBindAskUnknown {
		t.Fatalf("unknown: %v", err)
	}
	a, err := s.AnswerBindAsk(ctx, "req-1", BindAskMine)
	if err != nil || a.Answer != BindAskMine {
		t.Fatalf("mine: %+v %v", a, err)
	}
	if o, ok := s.BindApproved("inst-a"); !ok || o != "owner" || auditCount(t, s, "node.bind_ask_mine:inst-a:request=req-1") != 1 {
		t.Fatalf("approval: %q %v", o, ok)
	}
	if _, err := s.AnswerBindAsk(ctx, "req-1", BindAskNot); err != ErrBindAskAnswered {
		t.Fatalf("second answer: %v", err)
	}
	if s.Removed("inst-a") {
		t.Fatal("mine removed the node")
	}

	// 「不是我的」 removes the node; an expired ask does nothing.
	if _, err := s.RecordBindAsk(ctx, "owner", "inst-b", "req-b"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordBindAsk(ctx, "owner", "inst-c", "req-c"); err != nil {
		t.Fatal(err)
	}
	*now += UnbindWindow - 10
	if _, err := s.DB.Exec(`UPDATE node_bind_ask SET created=created-20 WHERE request_id='req-c'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AnswerBindAsk(ctx, "req-c", BindAskNot); err != ErrBindAskExpired {
		t.Fatalf("expired: %v", err)
	}
	if _, err := s.AnswerBindAsk(ctx, "req-b", BindAskNot); err != nil {
		t.Fatalf("not mine: %v", err)
	}
	if auditCount(t, s, "node.bind_ask_not:inst-b:request=req-b") != 1 {
		t.Fatal("not mine not audited")
	}
	if _, ok := s.BindApproved("inst-b"); ok {
		t.Fatal("not mine approved")
	}
}
