package instanceweb

import (
	"strings"
	"testing"
)

// The server-terminal admin recovery (cmd/instance -admins / -admin-reset /
// -turnstile-disable) that replaces python -m app.admin.
func TestAdminCLIResetListTurnstile(t *testing.T) {
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "base")
	ctx := t.Context()
	if err := a.admCreateAdmin(ctx, "ops2", "OldPassword1234", false); err != nil {
		t.Fatal(err)
	}
	lines, err := AdminCLIList(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range lines {
		f := strings.Split(l, "\t")
		if len(f) != 4 || !strings.HasPrefix(f[3], "must_change=") {
			t.Fatalf("bad line %q", l)
		}
		found = found || (f[1] == "ops2" && f[2] == "active" && f[3] == "must_change=0")
	}
	if !found {
		t.Fatalf("ops2 missing from %q", lines)
	}

	// Chosen password: works at once, change forced, old one dead.
	gen, err := AdminCLIReset(ctx, a, "ops2", "NewPassword5678")
	if err != nil || gen != "" {
		t.Fatalf("reset: %q %v", gen, err)
	}
	if row, why, err := a.admAuthenticate(ctx, "ops2", "OldPassword1234"); err != nil || row != nil || why != "bad" {
		t.Fatalf("old password still works: %v %q %v", row, why, err)
	}
	row, why, err := a.admAuthenticate(ctx, "ops2", "NewPassword5678")
	if err != nil || row == nil || why != "" || !truthy(row["must_change"]) {
		t.Fatalf("new password: %v %q %v", row, why, err)
	}

	// Empty = generated temporary password, returned once.
	gen, err = AdminCLIReset(ctx, a, "ops2", "")
	if err != nil || len(gen) != 20 || !admHasAlphaDigit(gen) {
		t.Fatalf("generated %q %v", gen, err)
	}
	if row, _, _ := a.admAuthenticate(ctx, "ops2", gen); row == nil {
		t.Fatal("generated password does not sign in")
	}

	// Policy, unknown name: nothing changes.
	if _, err := AdminCLIReset(ctx, a, "ops2", "short1"); err == nil || !strings.Contains(err.Error(), "at least 12") {
		t.Fatalf("weak password accepted: %v", err)
	}
	if _, err := AdminCLIReset(ctx, a, "nobody", ""); err == nil || !strings.Contains(err.Error(), "no administrator") {
		t.Fatalf("unknown admin: %v", err)
	}
	if row, _, _ := a.admAuthenticate(ctx, "ops2", gen); row == nil {
		t.Fatal("failed reset changed the password")
	}

	// A disabled administrator stays disabled.
	if _, err := a.Store.DB.ExecContext(ctx, "UPDATE admins SET status='disabled' WHERE username='ops2'"); err != nil {
		t.Fatal(err)
	}
	if _, err := AdminCLIReset(ctx, a, "ops2", "Another12345678"); err != nil {
		t.Fatal(err)
	}
	if _, why, _ := a.admAuthenticate(ctx, "ops2", "Another12345678"); why != "disabled" {
		t.Fatalf("disabled admin: %q", why)
	}
	n, _ := a.Store.Row(ctx, "SELECT COUNT(*) AS n FROM audit_log WHERE action='admin.password_reset_local' AND target='ops2'")
	if c, _ := toInt64(n["n"]); c != 3 {
		t.Fatalf("audit rows %v", n)
	}

	if err := AdminCLITurnstileDisable(ctx, a); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := a.Store.KVGet(ctx, "turnstile_enabled"); v != "0" {
		t.Fatalf("turnstile_enabled %q", v)
	}
}
