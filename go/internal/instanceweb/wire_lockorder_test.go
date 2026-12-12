//go:build linux

package instanceweb

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"openwises/platform/internal/runtimes"
)

// lockTestGateway is a usrGateway whose RemoveKey always succeeds.
type lockTestGateway struct{ usrUnwiredGateway }

func (lockTestGateway) RemoveKey(context.Context, string) error { return nil }

// recordingHost records LockUser calls and the user's status at that moment.
type recordingHost struct {
	usrHostOps
	a      *App
	status []string
}

func (h *recordingHost) LockUser(ctx context.Context, username string) error {
	row, _ := h.a.Store.Row(ctx, "SELECT status FROM users WHERE username=?", username)
	h.status = append(h.status, pyStr(row["status"]))
	return nil
}

func lockTestApp(t *testing.T) *App {
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "base")
	UsrSetGateway(a, lockTestGateway{usrUnwiredGateway{a}})
	a.Mail = nil // no real mail attempts in these tests
	return a
}

func auditActions(t *testing.T, a *App, target string) []string {
	rows, err := a.Store.Rows(context.Background(), "SELECT action FROM audit_log WHERE target=? ORDER BY id", target)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, pyStr(r["action"]))
	}
	return out
}

// Worker off: Python's order, lock while still active, then mark (RC2).
func TestLockOrderWorkerOffKeepsPythonOrder(t *testing.T) {
	a := lockTestApp(t)
	if wireMarkThenLock(a) {
		t.Fatal("mark-then-lock must be off by default")
	}
	h := &recordingHost{usrHostOps: a.usrHost(), a: a}
	UsrSetHostOps(a, h)
	if err := a.usrSuspend(context.Background(), 1, "r", "admin"); err != nil {
		t.Fatal(err)
	}
	if len(h.status) != 1 || h.status[0] != "active" {
		t.Fatalf("lock saw status %v, want [active] (lock before mark)", h.status)
	}
}

// Worker on, lock succeeds: status committed before the worker runs.
func TestLockOrderWorkerOnLockSucceeds(t *testing.T) {
	a := lockTestApp(t)
	w, rec := fakeWorker(t, "okstatus")
	w.Launcher = append(w.Launcher, "OPENWISES_FAKE_OPS_DB="+a.Settings.DBPath())
	if err := WireOpsWorker(a, w, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.usrSuspend(context.Background(), 1, "r", "admin"); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(rec)
	if !strings.Contains(string(got), "status=suspended") || !strings.Contains(string(got), `"action":"lock"`) {
		t.Fatalf("worker record %q (want lock after status=suspended)", got)
	}
	if _, ok, _ := a.Store.KVGet(context.Background(), "ops_lock_pending_1"); ok {
		t.Fatal("pending marker set after a successful lock")
	}
	acts := strings.Join(auditActions(t, a, "alice"), ",")
	if !strings.Contains(acts, "user.suspend") || strings.Contains(acts, "user.ssh.lock_pending") {
		t.Fatalf("audit %v", acts)
	}
}

// Worker on, lock refused: audited, flashed, retried by the reassert pass.
func TestLockOrderWorkerOnLockFailsThenReassertFixes(t *testing.T) {
	a := lockTestApp(t)
	g := loadGolden(t)
	w, _ := fakeWorker(t, "refuse")
	if err := WireOpsWorker(a, w, nil); err != nil {
		t.Fatal(err)
	}
	// no live subscription: the plain suspend flash path
	if _, err := a.Store.DB.Exec("DELETE FROM payment_subscriptions"); err != nil {
		t.Fatal(err)
	}
	sess := NewOMap()
	sess.Set("role", "admin")
	sess.Set("admin_id", int64(1))
	sess.Set("admin_user", "admin")
	sess.Set("admin_rev", int64(0))
	sess.Set("seen", g.T0)
	sess.Set("csrf", "c")
	cookie, _ := a.Signer.Dumps(sess, g.T0)
	f := url.Values{"csrf": {"c"}, "reason": {"r"}}
	req := httptest.NewRequest("POST", "https://node.example.invalid/admin/users/1/suspend", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", "apl_session="+cookie+"; lang=zh")
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != 303 {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
	var flash string
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			v, err := a.Signer.Loads(c.Value, -1, g.T0)
			if err != nil {
				t.Fatal(err)
			}
			flash = v.(*OMap).Str("flash")
			if flash == "" {
				t.Logf("session %v / location %s", v.(*OMap).Map(), rec.Header().Get("Location"))
			}
		}
	}
	if !strings.HasPrefix(flash, "已暂停：key 已删除") || !strings.Contains(flash, "SSH 锁定未完成") || !strings.Contains(flash, "existing_root_context_required") {
		t.Fatalf("flash %q", flash)
	}
	row, _ := a.Store.Row(context.Background(), "SELECT status FROM users WHERE id=1")
	if pyStr(row["status"]) != "suspended" {
		t.Fatalf("status %v", row["status"])
	}
	acts := auditActions(t, a, "alice")
	if j := strings.Join(acts, ","); !strings.Contains(j, "user.suspend") || !strings.Contains(j, "user.ssh.lock_pending") {
		t.Fatalf("audit %v", acts)
	}
	if _, ok, _ := a.Store.KVGet(context.Background(), "ops_lock_pending_1"); !ok {
		t.Fatal("pending marker missing")
	}
	// reassert pass while the worker still refuses: stays pending
	if done, pending, err := RetryPendingLocks(context.Background(), a); err != nil || done != 0 || pending != 1 {
		t.Fatalf("retry (refusing): %d %d %v", done, pending, err)
	}
	// the worker now succeeds: the next pass completes and clears it
	ok, _ := fakeWorker(t, "ok")
	if err := WireOpsWorker(a, ok, nil); err != nil {
		t.Fatal(err)
	}
	if done, pending, err := RetryPendingLocks(context.Background(), a); err != nil || done != 1 || pending != 0 {
		t.Fatalf("retry (ok): %d %d %v", done, pending, err)
	}
	if _, ok, _ := a.Store.KVGet(context.Background(), "ops_lock_pending_1"); ok {
		t.Fatal("pending marker not cleared")
	}
	acts = auditActions(t, a, "alice")
	if acts[len(acts)-1] != "user.ssh.locked" {
		t.Fatalf("audit %v", acts)
	}
}

func TestProfileWriterSeam(t *testing.T) {
	a := lockTestApp(t)
	var got runtimes.GatewayProfileRequest
	h := wireProfileHost{usrHostOps: a.usrHost(), a: a, euid: func() int { return 1000 },
		lookup: func(string) (string, int, int, error) { return "/home/u_alice", 1001, 1001, nil },
		apply:  func(r runtimes.GatewayProfileRequest) error { got = r; return nil }}
	ctx := context.Background()
	// no root execution context: fail closed with the existing seam text
	err := h.WriteGatewayEnv(ctx, "alice", "sk-apl-x")
	var ie *I18nError
	if !errors.As(err, &ie) || ie.Kind != "ProvisionError" || ie.Template != "system account provisioning is unavailable" {
		t.Fatalf("non-root: %v", err)
	}
	// root context: the request carries the account and gateway settings
	h.euid = func() int { return 0 }
	if err := h.WriteGatewayEnv(ctx, "alice", "sk-apl-x"); err != nil {
		t.Fatal(err)
	}
	if got.Home != "/home/u_alice" || got.OwnerUID != 1001 || got.BaseURL != a.seatGatewayBase() || got.OwnKey != "sk-apl-x" {
		t.Fatalf("request %#v", got)
	}
	h.apply = func(runtimes.GatewayProfileRequest) error { return errors.New("x") }
	if err := h.WriteGatewayEnv(ctx, "alice", "k"); err == nil || !strings.Contains(err.Error(), "Private shell environment update failed") {
		t.Fatalf("apply failure: %v", err)
	}
	h.lookup = func(string) (string, int, int, error) { return "", 0, 0, errors.New("no") }
	if err := h.WriteGatewayEnv(ctx, "alice", "k"); err == nil || !strings.Contains(err.Error(), "system user u_alice does not exist") {
		t.Fatalf("missing account: %v", err)
	}
	if err := h.WriteGatewayEnv(ctx, "Bad Name", "k"); err == nil || !strings.Contains(err.Error(), "bad username") {
		t.Fatalf("bad username: %v", err)
	}
	// wiring: WireProfileWriter installs it; non-root test process on CI is
	// covered by euid injection above.
	WireProfileWriter(a)
	if _, ok := a.usrHost().(wireProfileHost); !ok {
		t.Fatalf("host %T", a.usrHost())
	}
}

// Seat buyers can hold SSH as a user grant on a plan without the flag
// (owner 2026-11-14 plan A): the seat end still removes their key, and
// renewal puts the recorded key back.
type unlockRecorder struct {
	recordingHost
	unlocked []string
}

func (h *unlockRecorder) UnlockUser(_ context.Context, username, pubkey string) error {
	h.unlocked = append(h.unlocked, username+"|"+pubkey)
	return nil
}

func TestUserLevelSSHIsLockedAndRestored(t *testing.T) {
	a := lockTestApp(t)
	ctx := context.Background()
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x"
	if _, err := a.Store.DB.Exec("UPDATE plans SET ssh_access=0 WHERE id=(SELECT plan_id FROM users WHERE id=1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store.DB.Exec("UPDATE users SET ssh_access=1, ssh_pubkey=?, expires_at=? WHERE id=1", key, a.nowUnix()+86400); err != nil {
		t.Fatal(err)
	}
	h := &unlockRecorder{recordingHost: recordingHost{usrHostOps: a.usrHost(), a: a}}
	UsrSetHostOps(a, h)
	if err := a.usrSuspend(ctx, 1, "r", "admin"); err != nil {
		t.Fatal(err)
	}
	if len(h.status) != 1 {
		t.Fatalf("user-level SSH not locked at the end: %v", h.status)
	}
	// the gateway side of the restore is not under test here
	if _, err := a.Store.DB.Exec("UPDATE gateway_keys SET key_id='k-restored' WHERE user_id=1"); err != nil {
		t.Fatal(err)
	}
	_ = a.usrRestore(ctx, 1, "admin") // the plan push to the gateway after the unlock is not wired in tests
	if len(h.unlocked) != 1 || !strings.HasSuffix(h.unlocked[0], "|"+key) {
		t.Fatalf("renewal did not restore the recorded key: %v", h.unlocked)
	}
}
