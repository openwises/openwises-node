//go:build linux

package instanceweb

import (
	"context"
	"io"
	"strings"
	"testing"
)

type keyRunner struct {
	args  []string
	stdin string
	fail  bool
}

func (k *keyRunner) Run(_ context.Context, args []string, in io.Reader, _ io.Writer) error {
	k.args = args
	if in != nil {
		b, _ := io.ReadAll(in)
		k.stdin = string(b)
	}
	if k.fail {
		return &WorkspaceFilesError{"refused"}
	}
	return nil
}

func TestSubmitPubkeyGoesThroughFilesJob(t *testing.T) {
	a := publicOffersApp(t)
	k := &keyRunner{}
	a.WorkspaceFiles = k
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl laptop"
	if err := a.ideSubmitOwnPubkey(context.Background(), 1, key, "market:x"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(k.args, " ") != "--os-user u_alice --op ssh-key" || k.stdin != key {
		t.Fatalf("%v %q", k.args, k.stdin)
	}
	row, _ := a.Store.Row(context.Background(), "SELECT ssh_pubkey FROM users WHERE id=1")
	if pyStr(row["ssh_pubkey"]) != key {
		t.Fatal("key not recorded")
	}
	k.fail = true
	if err := a.ideSubmitOwnPubkey(context.Background(), 1, key, "market:x"); err == nil {
		t.Fatal("failed install reported success")
	}
}
