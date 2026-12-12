//go:build linux

package instanceweb

import (
	"context"
	"errors"
	"os/user"
	"testing"

	"openwises/platform/internal/ops"
)

func TestWireEnforcerAccounts(t *testing.T) {
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "base")
	e := WireEnforcer(a, EnforceWiring{})
	if e.Accounts == nil || e.DB == nil {
		t.Fatal("enforcer not wired")
	}
	if _, ok := e.Accounts.(*ops.AccountLocker); !ok {
		t.Fatalf("Accounts is %T", e.Accounts)
	}
	if _, err := user.Lookup("u_alice"); err == nil {
		t.Skip("u_alice exists on this machine; refusing to run a real cutoff")
	}
	ctx := context.Background()
	// still active: the locker refuses (binding), nothing runs
	if err := e.Accounts.LockUser(ctx, 1, "alice"); !errors.Is(err, ops.ErrAccountLockBinding) {
		t.Fatalf("active user: %v", err)
	}
	// marked suspended, OS account u_alice absent: complete, no command
	if _, err := a.Store.DB.Exec("UPDATE users SET status='suspended' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if err := e.Accounts.LockUser(ctx, 1, "alice"); err != nil {
		t.Fatalf("absent account: %v", err)
	}
}
