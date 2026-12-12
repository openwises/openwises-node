package connectivity

import (
	"encoding/json"
	"strings"
	"testing"
)

// Node 1.0.32: the optional per-seat "storage" and per-node "disk" keys go
// to the centre in exactly the shape of centre nodeconfig/ws_storage.go
// (parseSeatStorage, parseWorkspaceDisk); absent = keys not sent.
func TestSeatWorkspacesStorageAndDiskOnTheWire(t *testing.T) {
	seat := "sco_" + strings.Repeat("4", 32)
	w := &SeatWorkspaces{HostKeys: []HostKey{}, Seats: []SeatWorkspace{
		{SeatRef: seat, Workspace: "/home/u/workspace", Missing: []string{},
			Storage: &SeatStorage{Used: 10, Trash: 2, Quota: 100, Level: "ok"}},
		{SeatRef: "sco_" + strings.Repeat("5", 32), Missing: []string{}}},
		Disk: &WorkspaceDisk{Total: 1000, Free: 10, NearlyFull: true}}
	if !ValidSeatWorkspaces(w) {
		t.Fatal("valid report refused")
	}
	raw, _ := json.Marshal(w.payload())
	var got map[string]any
	_ = json.Unmarshal(raw, &got)
	disk, _ := got["disk"].(map[string]any)
	if len(got) != 3 || len(disk) != 3 || disk["total"] != 1000.0 || disk["free"] != 10.0 || disk["nearly_full"] != true {
		t.Fatalf("disk %s", raw)
	}
	seats := got["seats"].([]any)
	st, _ := seats[0].(map[string]any)["storage"].(map[string]any)
	if len(st) != 4 || st["used"] != 10.0 || st["trash"] != 2.0 || st["quota"] != 100.0 || st["level"] != "ok" {
		t.Fatalf("storage %s", raw)
	}
	if _, ok := seats[1].(map[string]any)["storage"]; ok || len(seats[1].(map[string]any)) != 5 {
		t.Fatalf("seat without storage %s", raw)
	}
	// Without disk: the key is not sent.
	w.Disk = nil
	raw, _ = json.Marshal(w.payload())
	if strings.Contains(string(raw), "disk") {
		t.Fatalf("disk sent %s", raw)
	}
	// The centre rules.
	for _, bad := range []func(*SeatWorkspaces){
		func(w *SeatWorkspaces) { w.Seats[0].Storage.Level = "full" },
		func(w *SeatWorkspaces) { w.Seats[0].Storage.Used = -1 },
		func(w *SeatWorkspaces) { w.Seats[0].Storage.Quota = 1<<53 + 1 },
		func(w *SeatWorkspaces) { w.Disk = &WorkspaceDisk{Total: 5, Free: 6} },
		func(w *SeatWorkspaces) { w.Disk = &WorkspaceDisk{Total: -1} },
	} {
		c := &SeatWorkspaces{HostKeys: []HostKey{}, Seats: []SeatWorkspace{{SeatRef: seat, Missing: []string{},
			Storage: &SeatStorage{Used: 1, Level: "warn"}}}}
		bad(c)
		if ValidSeatWorkspaces(c) {
			t.Fatalf("accepted %+v %+v", c.Seats[0].Storage, c.Disk)
		}
	}
}
