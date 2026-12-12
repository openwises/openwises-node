package nodealerts

import (
	"strings"
	"testing"
)

// A refused transfer ask is an admin alert (not an owner one) for 7 days,
// mailed to the administrators once.
func TestTransferRefusedAlert(t *testing.T) {
	db := fixture(t)
	node(t, db, "inst-r", "u1", now-60)
	exec(t, db, `CREATE TABLE node_transfer_confirms(id TEXT PRIMARY KEY,instance_id TEXT NOT NULL,from_uid TEXT NOT NULL,to_uid TEXT NOT NULL,reason TEXT NOT NULL,
 actor TEXT NOT NULL,move_seats INTEGER NOT NULL,allow_suspended INTEGER NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,used_at INTEGER NOT NULL DEFAULT 0,transfer_id TEXT NOT NULL DEFAULT '')`)
	exec(t, db, `INSERT INTO node_transfer_confirms VALUES('xcf_1','inst-r','u1','u2','r','admin-1',0,0,?,?,?,'refused')`, now-7200, now+86400, now-600)
	exec(t, db, `INSERT INTO node_transfer_confirms VALUES('xcf_2','inst-r','u1','u2','r','admin-1',0,0,?,?,?,'xfer_1')`, now-7200, now+86400, now-300)
	find := func(owner string) []Alert {
		all, err := Scan(db, now, owner)
		if err != nil {
			t.Fatal(err)
		}
		var out []Alert
		for _, a := range all {
			if a.Kind == KindTransferRefused {
				out = append(out, a)
			}
		}
		return out
	}
	got := find("")
	if len(got) != 1 || got[0].InstanceID != "inst-r" || got[0].Since != now-600 || got[0].Detail != "owner_refused" {
		t.Fatalf("admin alerts %+v", got)
	}
	if back, ok := FromMap(ToMap(got[0])); !ok || back.Kind != KindTransferRefused {
		t.Fatal("wire round trip")
	}
	if len(find("u1")) != 0 {
		t.Fatal("owner sees the refusal alert")
	}
	box := &adminBox{}
	if n, err := TransferRefusedMailPass(db, now, "https://admin.example.com", []string{"ops@example.com"}, box.send); err != nil || n != 1 {
		t.Fatalf("first pass %d %v", n, err)
	}
	if m := box.sent[0]; !strings.Contains(m.subject, "refused a transfer") || !strings.Contains(m.body, "/admin/nodes/detail?") || strings.Contains(m.subject, "inst-r") {
		t.Fatalf("mail %+v", m)
	}
	if n, _ := TransferRefusedMailPass(db, now+300, "https://admin.example.com", []string{"ops@example.com"}, box.send); n != 0 {
		t.Fatal("mailed twice")
	}
	// After 7 days the alert ends.
	if all, _ := Scan(db, now+TransferRefusedAlertFor, ""); len(all) > 0 {
		for _, a := range all {
			if a.Kind == KindTransferRefused {
				t.Fatal("refusal alert past 7 days")
			}
		}
	}
}
