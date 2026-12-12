package nodeinstall

import (
	"testing"
)

func reminderFixture(t *testing.T) (*Service, *int64) {
	t.Helper()
	s, _, now := machineFixture(t)
	for _, q := range []string{
		`CREATE TABLE node_plans(ref TEXT PRIMARY KEY,instance_id TEXT NOT NULL,enabled INTEGER NOT NULL)`,
		`CREATE TABLE instance_registrations(instance_id TEXT,owner_id TEXT,device_id TEXT,last_issued_at INTEGER)`,
		// bob's node has a plan on sale and a fresh heartbeat: never reminded
		`INSERT INTO node_plans VALUES('p-b','` + iidB1 + `',1)`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return s, now
}

func dueKinds(t *testing.T, s *Service, now int64) map[string]Reminder {
	t.Helper()
	due, err := s.DueReminders(now)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Reminder{}
	for _, r := range due {
		out[r.Kind] = r
	}
	return out
}

func openKinds(t *testing.T, s *Service, owner string, now int64) map[string]bool {
	t.Helper()
	if _, err := s.CloseDoneReminders(now); err != nil {
		t.Fatal(err)
	}
	list, err := s.OpenReminders(owner, now)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, r := range list {
		out[r.Kind] = true
	}
	return out
}

func fire(t *testing.T, s *Service, r Reminder, now int64) {
	t.Helper()
	if ok, err := s.RecordReminder(r, now); err != nil || !ok {
		t.Fatalf("record %s: %v %v", r.Key, ok, err)
	}
	if ok, _ := s.RecordReminder(r, now); ok {
		t.Fatalf("%s recorded twice", r.Key)
	}
}

// (a) unused after 30 min, once; stops when the command is used.
func TestReminderInstallUnused(t *testing.T) {
	s, now := reminderFixture(t)
	s.DB.Exec(`UPDATE node_numbers SET assigned_at=?`, *now) // nodes just bound: (c) quiet
	code, _, _ := s.Issue("alice")
	if _, ok := dueKinds(t, s, *now+RemindUnusedAfter-1)[RemindInstallUnused]; ok {
		t.Fatal("fired before 30 min")
	}
	*now += RemindUnusedAfter
	r, ok := dueKinds(t, s, *now)[RemindInstallUnused]
	if !ok || r.Owner != "alice" {
		t.Fatal("not due after 30 min")
	}
	fire(t, s, r, *now)
	if _, ok := dueKinds(t, s, *now+60)[RemindInstallUnused]; ok {
		t.Fatal("fired twice")
	}
	if !openKinds(t, s, "alice", *now)[RemindInstallUnused] || len(openKinds(t, s, "bob", *now)) != 0 {
		t.Fatal("notice not shown to its owner only")
	}
	s.DB.Exec(`UPDATE node_install_codes SET used_at=? WHERE code_hash=?`, *now, hashCode(code))
	if openKinds(t, s, "alice", *now+60)[RemindInstallUnused] {
		t.Fatal("notice stayed after the command was used")
	}
	if len(dueKinds(t, s, *now+3600)) != 0 {
		t.Fatal("a used command was reminded")
	}
}

// (b) expired unused, once; stops when a new command is made.
func TestReminderInstallExpired(t *testing.T) {
	s, now := reminderFixture(t)
	s.DB.Exec(`UPDATE node_numbers SET assigned_at=?`, *now)
	s.Issue("alice")
	*now += CodeTTL
	r, ok := dueKinds(t, s, *now)[RemindInstallExpired]
	if !ok {
		t.Fatal("expired command not reminded")
	}
	fire(t, s, r, *now)
	if _, ok := dueKinds(t, s, *now+60)[RemindInstallExpired]; ok {
		t.Fatal("fired twice")
	}
	*now += 60
	s.Issue("alice")
	if openKinds(t, s, "alice", *now)[RemindInstallExpired] {
		t.Fatal("notice stayed after a new command")
	}
	// An old expiry never starts reminding (first pass after a deploy).
	s2, now2 := reminderFixture(t)
	s2.DB.Exec(`UPDATE node_numbers SET assigned_at=?`, *now2+10*86400)
	s2.Issue("alice")
	if _, ok := dueKinds(t, s2, *now2+CodeTTL+remindFireWindow)[RemindInstallExpired]; ok {
		t.Fatal("old expiry reminded")
	}
}

// (c) no plan 24 h after binding, again at 72 h; stops with a plan on sale.
func TestReminderNoPlan(t *testing.T) {
	s, now := reminderFixture(t)
	s.DB.Exec(`UPDATE node_numbers SET assigned_at=?`, *now)
	if _, ok := dueKinds(t, s, *now+RemindNoPlanFirst-1)[RemindNoPlan24]; ok {
		t.Fatal("fired before 24 h")
	}
	*now += RemindNoPlanFirst
	r, ok := dueKinds(t, s, *now)[RemindNoPlan24]
	if !ok || r.Instance != iidA1 || r.NodeNo != 7 {
		t.Fatalf("24 h step: %+v %v", r, ok)
	}
	if _, ok := dueKinds(t, s, *now)[RemindNoPlan72]; ok {
		t.Fatal("72 h step early")
	}
	fire(t, s, r, *now)
	*now += RemindNoPlanAgain - RemindNoPlanFirst
	r72, ok := dueKinds(t, s, *now)[RemindNoPlan72]
	if !ok {
		t.Fatal("72 h step missing")
	}
	fire(t, s, r72, *now)
	open := openKinds(t, s, "alice", *now)
	if !open[RemindNoPlan72] || open[RemindNoPlan24] {
		t.Fatalf("open notices %v", open)
	}
	if len(openKinds(t, s, "bob", *now)) != 0 {
		t.Fatal("node with a plan on sale reminded")
	}
	s.DB.Exec(`INSERT INTO node_plans VALUES('p-a',?,1)`, iidA1)
	if openKinds(t, s, "alice", *now)[RemindNoPlan72] {
		t.Fatal("notice stayed after a plan went on sale")
	}
	if _, ok := dueKinds(t, s, *now+60)[RemindNoPlan72]; ok {
		t.Fatal("reminded with a plan on sale")
	}
}

// (d) offline for 24 h, once per outage; stops when the node is back.
func TestReminderOffline(t *testing.T) {
	s, now := reminderFixture(t)
	s.DB.Exec(`INSERT INTO node_plans VALUES('p-a',?,1)`, iidA1)
	seen := *now
	s.DB.Exec(`INSERT INTO instance_registrations VALUES(?,?,?,?),(?,?,?,?)`, iidA1, "alice", "d1", seen, iidB1, "bob", "d2", seen+RemindOfflineFor)
	*now = seen + RemindOfflineFor
	r, ok := dueKinds(t, s, *now)[RemindOffline]
	if !ok || r.Owner != "alice" || r.Instance != iidA1 {
		t.Fatalf("offline: %+v %v", r, ok)
	}
	fire(t, s, r, *now)
	if _, ok := dueKinds(t, s, *now+3600)[RemindOffline]; ok {
		t.Fatal("fired twice in one outage")
	}
	if !openKinds(t, s, "alice", *now)[RemindOffline] {
		t.Fatal("no notice")
	}
	s.DB.Exec(`UPDATE instance_registrations SET last_issued_at=? WHERE instance_id=?`, *now+60, iidA1)
	if openKinds(t, s, "alice", *now+120)[RemindOffline] {
		t.Fatal("notice stayed after the node came back")
	}
}
