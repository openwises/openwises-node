package instanceweb

import (
	"context"
	"strings"
	"testing"
)

// Node 1.0.29 (Desktop 0.3.46 compatibility): a seat whose ~/workspace is the
// bind mount of the account directory still reports ~/workspace. The account
// directory (/var/lib/openwises/ws/<key>, 0711 root) is not readable by the
// seat's Desktop helpers; ~/workspace shows the same files through the mount.
func TestSharedWorkspaceReportsHomeWorkspace(t *testing.T) {
	a, _ := marketApp(t)
	ctx := context.Background()
	now := a.nowUnix()
	seat := seatRefN("7")
	if state, err := a.ApplyPlatformOrder(ctx, marketGrant(seatRefN("b1"), seat, now+30*86400)); err != nil || state != "applied" {
		t.Fatalf("grant: %q %v", state, err)
	}
	a.Settings.SSHEnabled = true
	a.Settings.SSHHost = "ssh.node.example"
	a.Settings.SSHPort = 2222
	a.LookupHome = func(name string) (string, bool) { return "/home/" + name, true }
	f := readWorkspaces(t, a)
	if len(f.Seats) != 1 {
		t.Fatalf("seats %+v", f.Seats)
	}
	user := a.Settings.SSHUserPrefix + "mk_" + seat[4:16]
	if ws := f.Seats[0].Workspace; ws != "/home/"+user+"/workspace" || strings.Contains(ws, "/var/lib/openwises/ws") {
		t.Fatalf("workspace %q, want the seat home workspace", ws)
	}
}
