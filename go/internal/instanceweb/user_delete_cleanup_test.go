package instanceweb

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Python goldens record the old delete: IDE removal through an unwired
// seam (user.delete.ide_failed) and the account delete only with SSH, the
// row going whatever happened on the server. The new delete is covered by
// the tests below.
func init() {
	goldenSuperseded["golden_usr.json"] = append(goldenSuperseded["golden_usr.json"],
		"delete_alice_billed", "delete_frank_unbilled_en", "delete_erin_ide")
}

// deleteHost records DeleteSystemUser and fails while fail is set.
type deleteHost struct {
	usrUnwiredHost
	calls []string
	fail  error
}

func (h *deleteHost) DeleteSystemUser(_ context.Context, username string) error {
	h.calls = append(h.calls, username)
	return h.fail
}

func deleteApp(t *testing.T) *App {
	t.Helper()
	a := publicOffersApp(t)
	ctx := context.Background()
	for _, q := range []string{
		"INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(41,'probe','','active',1,9999999999,'x',1)",
		"INSERT INTO users(id,username,email,status,plan_id,expires_at,password_hash,created_at) VALUES(42,'keeper','','active',1,9999999999,'x',1)",
		"CREATE TABLE IF NOT EXISTS api_origin_counts(user_id INTEGER, key_fp TEXT, origin TEXT, day TEXT, requests INTEGER, refused INTEGER, last_at INTEGER, last_country TEXT)",
		"CREATE TABLE IF NOT EXISTS metering_family_windows(user_id INTEGER, family TEXT, window TEXT, started_at INTEGER)",
		"INSERT INTO api_origin_counts VALUES(41,'fp','ide','2026-11-12',3,0,1,''),(42,'fp','ide','2026-11-12',5,0,1,'')",
		"INSERT INTO metering_family_windows VALUES(41,'claude','5h',1),(42,'claude','5h',1)",
		"INSERT INTO usage_snapshots(user_id,window,tokens_used,cost_used,recorded_at) VALUES(41,'day',1,0,1),(42,'day',1,0,1)",
		"INSERT INTO ide_access(user_id,port,pw_hash,temp,updated_at) VALUES(41,18141,'x',0,1),(42,18142,'x',0,1)",
	} {
		if _, err := a.Store.DB.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return a
}

func countRows(t *testing.T, a *App, q string, args ...any) int {
	t.Helper()
	var n int
	if err := a.Store.DB.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func deleteAudit(t *testing.T, a *App, target string) []string {
	t.Helper()
	rows, err := a.Store.DB.Query("SELECT action FROM audit_log WHERE target=? AND action LIKE 'user.delete%' ORDER BY id", target)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

// A delete removes the server account (through the worker seam), the IDE
// route and the user's statistics, and leaves every other user alone.
func TestUserDeleteRemovesWorkspace(t *testing.T) {
	a := deleteApp(t)
	dir := t.TempDir()
	a.PlatformOrdersDir = dir
	h := &deleteHost{}
	UsrSetHostOps(a, h)
	ctx := context.Background()
	if _, err := a.usrDeleteUser(ctx, 41, "admin"); err != nil {
		t.Fatal(err)
	}
	if len(h.calls) != 1 || h.calls[0] != "probe" {
		t.Fatalf("worker calls %v", h.calls)
	}
	if n := countRows(t, a, "SELECT count(*) FROM users WHERE id=41"); n != 0 {
		t.Fatal("user row left")
	}
	for _, tb := range []string{"ide_access", "api_origin_counts", "metering_family_windows", "usage_snapshots"} {
		if n := countRows(t, a, "SELECT count(*) FROM "+tb+" WHERE user_id=41"); n != 0 {
			t.Errorf("%s rows left for the deleted user", tb)
		}
		if n := countRows(t, a, "SELECT count(*) FROM "+tb+" WHERE user_id=42"); n != 1 {
			t.Errorf("%s: other user's rows touched", tb)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ideHostsName)); err != nil {
		t.Errorf("ide-hosts.json not rewritten: %v", err)
	}
	want := "user.delete.started user.delete.account_removed user.delete.ide_route_removed user.delete.stats_cleared user.delete"
	if got := strings.Join(deleteAudit(t, a, "probe"), " "); got != want {
		t.Fatalf("audit %q\nwant %q", got, want)
	}
}

// A worker failure stops the delete with the user disabled ('deleting',
// no sign-in) and its route in place; running the delete again finishes
// it without a second "started".
func TestUserDeleteRetriesAfterWorkerFailure(t *testing.T) {
	a := deleteApp(t)
	h := &deleteHost{fail: errors.New("account operation result unknown (worker_timeout); inspect before retrying")}
	UsrSetHostOps(a, h)
	ctx := context.Background()
	_, err := a.usrDeleteUser(ctx, 41, "admin")
	if err == nil || !usrIsUserErr(err) {
		t.Fatalf("want a user error, got %v", err)
	}
	var status string
	a.Store.DB.QueryRow("SELECT status FROM users WHERE id=41").Scan(&status)
	if status != "deleting" {
		t.Fatalf("status %q", status)
	}
	if n := countRows(t, a, "SELECT count(*) FROM ide_access WHERE user_id=41"); n != 1 {
		t.Fatal("route removed before the account was")
	}
	h.fail = nil
	if _, err := a.usrDeleteUser(ctx, 41, "admin"); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, a, "SELECT count(*) FROM users WHERE id=41"); n != 0 {
		t.Fatal("user row left after retry")
	}
	want := "user.delete.started user.delete.account_failed user.delete.account_removed user.delete.ide_route_removed user.delete.stats_cleared user.delete"
	if got := strings.Join(deleteAudit(t, a, "probe"), " "); got != want {
		t.Fatalf("audit %q\nwant %q", got, want)
	}
	if len(h.calls) != 2 {
		t.Fatalf("worker calls %v", h.calls)
	}
}

// A node without the account worker has nothing of the user's on the
// server: the step is skipped (audited) and the delete completes.
func TestUserDeleteWithoutWorker(t *testing.T) {
	a := deleteApp(t)
	UsrSetHostOps(a, usrUnwiredHost{})
	if _, err := a.usrDeleteUser(context.Background(), 41, "admin"); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(deleteAudit(t, a, "probe"), " ")
	if !strings.HasPrefix(got, "user.delete.started user.delete.account_skipped ") || !strings.HasSuffix(got, " user.delete") {
		t.Fatalf("audit %q", got)
	}
	if n := countRows(t, a, "SELECT count(*) FROM ide_access WHERE user_id=41"); n != 0 {
		t.Fatal("route left")
	}
}
