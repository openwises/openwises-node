package nodealerts

import (
	"database/sql"
	"strings"
	"testing"
)

// healthRig fakes the live probes: every link is healthy unless set.
type healthRig struct {
	ok   map[string]map[string]bool // instance -> link ("row" = onboarding row) -> healthy
	host map[string]string
}

func (h *healthRig) healthy(iid, link string) bool {
	if v, set := h.ok[iid][link]; set {
		return v
	}
	return true
}

func (h *healthRig) set(iid, link string, v bool) {
	if h.ok[iid] == nil {
		h.ok[iid] = map[string]bool{}
	}
	h.ok[iid][link] = v
}

func (h *healthRig) probes() ChainProbes {
	return ChainProbes{
		Registry: func(iid string) (RegistryView, error) {
			if !h.healthy(iid, "row") {
				return RegistryView{}, nil
			}
			v := RegistryView{Found: true, Route: "tunnel", Hostname: strings.ToUpper(h.host[iid]), TunnelUsable: true}
			if !h.healthy(iid, LinkTunnel) {
				v.TunnelUnready = 2
			}
			return v, nil
		},
		Proof: func(iid string) bool { return h.healthy(iid, LinkProof) },
		Entry: func(iid string) bool { return h.healthy(iid, LinkEntry) },
		Listed: func() (map[string]bool, error) {
			out := map[string]bool{}
			for iid, host := range h.host {
				if h.healthy(iid, LinkListed) {
					out[host] = true
				}
			}
			return out, nil
		},
	}
}

func chainFixture(t *testing.T) (*sql.DB, *healthRig) {
	t.Helper()
	db := fixture(t)
	for _, q := range []string{
		`CREATE TABLE instance_network_policy(instance_id TEXT PRIMARY KEY,owner_id TEXT,device_id TEXT,allowed INTEGER,updated_at INTEGER)`,
		`CREATE TABLE instance_network_queue(instance_id TEXT PRIMARY KEY,seen_at INTEGER)`,
		`ALTER TABLE partner_sites ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1`,
	} {
		exec(t, db, q)
	}
	return db, &healthRig{ok: map[string]map[string]bool{}, host: map[string]string{}}
}

// chainNode adds a bound, consented, listed node with fresh heartbeat
// and report at `at`.
func chainNode(t *testing.T, db *sql.DB, rig *healthRig, iid string, at int64) {
	t.Helper()
	node(t, db, iid, "u1", at-30)
	exec(t, db, `INSERT INTO instance_network_policy VALUES(?,'u1','dev',1,0)`, iid)
	exec(t, db, `INSERT INTO instance_network_queue VALUES(?,?)`, iid, at-30)
	rig.host[iid] = iid + ".example.com"
	exec(t, db, `INSERT INTO partner_sites(id,domain) VALUES(?,?)`, "site-"+iid, rig.host[iid])
	exec(t, db, `INSERT INTO instance_directory_links VALUES(?,?)`, iid, "site-"+iid)
}

func TestChainEachLinkAndRecovery(t *testing.T) {
	for _, link := range ChainLinks {
		t.Run(link, func(t *testing.T) {
			db, rig := chainFixture(t)
			iid := "n-" + link
			chainNode(t, db, rig, iid, now)
			pass := func(at int64) {
				t.Helper()
				// Heartbeat and report stay fresh unless this link is the
				// broken one.
				if link != LinkHeartbeat || len(rig.ok) == 0 && at == now {
					exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id=? AND last_issued_at IS NOT NULL`, at-30, iid)
				}
				if link != LinkReports {
					exec(t, db, `UPDATE instance_network_queue SET seen_at=? WHERE instance_id=?`, at-30, iid)
				}
				if n, err := ChainPass(db, at, rig.probes()); err != nil || n != 1 {
					t.Fatalf("pass at %d: %d %v", at, n, err)
				}
			}
			// Healthy: every link passes, no alert.
			pass(now)
			rows, _ := ChainRows(db, now)
			if len(rows) != 1 || rows[0].Broken != "" || EncodeLinks(rows[0].Links) != "heartbeat:1,reports:1,tunnel:1,proof:1,entry:1,listed:1" {
				t.Fatalf("healthy rows %+v", rows)
			}
			// Break this link.
			start := now + 300
			switch link {
			case LinkHeartbeat:
				// Never sent one (a node that never sent a heartbeat has
				// no STALE alert; the chain names it).
				exec(t, db, `UPDATE instance_registrations SET last_issued_at=NULL WHERE instance_id=?`, iid)
			case LinkReports:
				exec(t, db, `UPDATE instance_network_queue SET seen_at=? WHERE instance_id=?`, start-ChainReportWindow-1, iid)
			default:
				rig.set(iid, link, false)
			}
			pass(start)
			pass(start + 300)
			if alerts, _ := Scan(db, start+300, ""); len(alerts) != 0 {
				t.Fatalf("alert before 10 min: %v", kinds(alerts))
			}
			pass(start + 601)
			alerts, err := Scan(db, start+601, "u1")
			if err != nil || len(alerts) != 1 || alerts[0].Kind != KindChain || alerts[0].Detail != link ||
				alerts[0].Since != start || alerts[0].Hostname != rig.host[iid] {
				t.Fatalf("chain alert: %+v %v", alerts, err)
			}
			rows, _ = ChainRows(db, start+601)
			if len(rows) != 1 || rows[0].Broken != link || rows[0].Links[link] || rows[0].OwnerEmail != "u1@example.com" {
				t.Fatalf("row %+v", rows)
			}
			// Wire round trip (admin plane).
			wire, ok := FromMap(ToMap(alerts[0]))
			wire.OwnerID = alerts[0].OwnerID
			if !ok || wire != alerts[0] {
				t.Fatalf("alert wire %+v", wire)
			}
			if r, ok := ChainRowFromMap(ChainRowToMap(rows[0])); !ok || r.Broken != link || r.Links[link] || r.BrokenSince != start {
				t.Fatalf("row wire %+v", r)
			}
			// One mail per break, naming the problem and the fix.
			var mails []string
			send := func(to, subject, body string) error { mails = append(mails, subject+"\n"+body); return nil }
			if n, err := MailPass(db, start+601, "https://openwises.com", true, send); err != nil || n != 1 {
				t.Fatalf("mail %d %v", n, err)
			}
			pzh, fzh, pen, _ := ChainFix(link, iid, "https://openwises.com")
			if !strings.Contains(mails[0], pzh) || !strings.Contains(mails[0], fzh) || !strings.Contains(mails[0], pen) ||
				!strings.Contains(mails[0], "public access to node") || strings.Contains(mails[0], rig.host[iid]) {
				t.Fatalf("mail body %s", mails[0])
			}
			if n, _ := MailPass(db, start+900, "https://openwises.com", true, send); n != 0 {
				t.Fatal("mailed twice for one break")
			}
			// Recovery clears the alert and re-arms the mail.
			rig.ok = map[string]map[string]bool{}
			exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id=?`, start+870, iid)
			exec(t, db, `UPDATE instance_network_queue SET seen_at=? WHERE instance_id=?`, start+870, iid)
			if n, err := ChainPass(db, start+900, rig.probes()); err != nil || n != 1 {
				t.Fatalf("recovery pass %d %v", n, err)
			}
			if alerts, _ := Scan(db, start+900, ""); len(alerts) != 0 {
				t.Fatalf("alert after recovery: %v", kinds(alerts))
			}
			if rows, _ := ChainRows(db, start+900); rows[0].Broken != "" || rows[0].BrokenSince != 0 {
				t.Fatalf("row after recovery %+v", rows[0])
			}
			MailPass(db, start+900, "", true, send)
			var left int
			db.QueryRow(`SELECT count(*) FROM node_alert_chain_mail`).Scan(&left)
			if left != 0 {
				t.Fatal("mail record not cleared after recovery")
			}
		})
	}
}

func TestChainFirstBrokenLinkAndScope(t *testing.T) {
	db, rig := chainFixture(t)
	chainNode(t, db, rig, "multi", now)
	rig.set("multi", LinkProof, false)
	rig.set("multi", LinkListed, false)
	// No onboarding row: tunnel and everything after it fail; the
	// first broken link is the tunnel.
	chainNode(t, db, rig, "norow", now)
	rig.set("norow", "row", false)
	// Owner switched the listing off: the listed link passes.
	chainNode(t, db, rig, "hidden", now)
	rig.set("hidden", LinkListed, false)
	exec(t, db, `UPDATE partner_sites SET enabled=0 WHERE id='site-hidden'`)
	// Stale node: the STALE alert, not CHAIN.
	chainNode(t, db, rig, "stale", now)
	exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id='stale'`, now-3600)
	// Not consented / not bound: not checked.
	chainNode(t, db, rig, "noconsent", now)
	exec(t, db, `UPDATE instance_network_policy SET allowed=0 WHERE instance_id='noconsent'`)
	chainNode(t, db, rig, "expired", now)
	exec(t, db, `UPDATE license_authority_bindings SET entitlement_end=? WHERE instance_id='expired'`, now-1000)
	exec(t, db, `INSERT INTO node_chain_health VALUES('expired',?, 'heartbeat:0,reports:0,tunnel:0,proof:0,entry:0,listed:0','heartbeat',?)`, now-60, now-3000)

	for _, at := range []int64{now - 900, now - 300, now} {
		exec(t, db, `UPDATE instance_network_queue SET seen_at=?`, at-30)
		exec(t, db, `UPDATE instance_registrations SET last_issued_at=? WHERE instance_id<>'stale'`, at-30)
		if n, err := ChainPass(db, at, rig.probes()); err != nil || n != 4 {
			t.Fatalf("pass %d: %d %v", at, n, err)
		}
	}
	got := map[string]string{}
	rows, _ := ChainRows(db, now)
	for _, r := range rows {
		got[r.InstanceID] = r.Broken
	}
	if len(got) != 4 || got["multi"] != LinkProof || got["norow"] != LinkTunnel || got["hidden"] != "" || got["stale"] != LinkHeartbeat {
		t.Fatalf("broken links %v", got)
	}
	alerts, _ := Scan(db, now, "")
	k := kinds(alerts)
	if k["multi"] != KindChain+";" || k["norow"] != KindChain+";" || k["hidden"] != "" || k["stale"] != KindStale+";" || len(k) != 3 {
		t.Fatalf("alerts %v", k)
	}
	// A stopped worker leaves old rows: ignored after ChainFreshFor.
	if alerts, _ := Scan(db, now+ChainFreshFor+1, ""); strings.Contains(kinds(alerts)["multi"], KindChain) {
		t.Fatal("stale chain row still alerts")
	}
	// The break time is kept while it stays broken and restarts after a
	// gap longer than ChainFreshFor.
	if n, _ := ChainPass(db, now+ChainFreshFor+60, rig.probes()); n != 4 {
		t.Fatal("pass after gap")
	}
	rows, _ = ChainRows(db, now+ChainFreshFor+60)
	for _, r := range rows {
		if r.InstanceID == "multi" && r.BrokenSince != now+ChainFreshFor+60 {
			t.Fatalf("since after gap %d", r.BrokenSince)
		}
	}
}

func TestChainWireValidation(t *testing.T) {
	good := ChainRowToMap(ChainRow{InstanceID: "i", Links: map[string]bool{LinkHeartbeat: true}, Broken: LinkReports, BrokenSince: 5, CheckedAt: 9})
	if _, ok := ChainRowFromMap(good); !ok {
		t.Fatal("good row refused")
	}
	for name, mutate := range map[string]func(m map[string]any){
		"bad link":     func(m map[string]any) { m["broken"] = "dns" },
		"bad links":    func(m map[string]any) { m["links"] = "heartbeat:1" },
		"reordered":    func(m map[string]any) { m["links"] = "reports:1,heartbeat:1,tunnel:1,proof:1,entry:1,listed:1" },
		"extra key":    func(m map[string]any) { m["x"] = 1 },
		"typed number": func(m map[string]any) { m["checked_at"] = "9" },
	} {
		m := ChainRowToMap(ChainRow{InstanceID: "i", Links: map[string]bool{}, CheckedAt: 9})
		mutate(m)
		if _, ok := ChainRowFromMap(m); ok {
			t.Fatalf("%s accepted", name)
		}
	}
	a := ToMap(Alert{InstanceID: "i", Kind: KindChain, Detail: "nonsense"})
	if _, ok := FromMap(a); ok {
		t.Fatal("chain alert with an unknown link accepted")
	}
	m := Manager{DB: func() *sql.DB { db, _ := chainFixture(t); return db }, Now: func() int64 { return now }}
	if out, err := m.Perform("chain", map[string]any{}); err != nil || out["total"] != int64(0) || len(out["nodes"].([]any)) != 0 {
		t.Fatalf("manager chain %v %v", out, err)
	}
}
