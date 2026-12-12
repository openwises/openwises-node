package configchannel_test

// go-centre-89: the ow-adminop operator (actor "operator-<name>: <reason>")
// may grant, extend and revoke manual seats and run manualseats.share_grant
// (assign-only plan + grant), only within the node's owner rules, always
// audited as "operator:<name>" with the reason.

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"openwises/platform/internal/adminop"
	"openwises/platform/internal/configchannel"
	"openwises/platform/internal/licensing"
	"openwises/platform/internal/nodeconfig"
	"openwises/platform/internal/seatcheckout"
)

type opEnv struct {
	f    *fixture
	tr   *configchannel.UnixTransport
	op   string
	now  int64
	node *nodeconfig.Service
}

func newOpEnv(t *testing.T, seats int) *opEnv {
	t.Helper()
	f := newFixture(t)
	db := f.a.DB()
	if _, err := db.Exec(licensing.AuthoritySchema); err != nil {
		t.Fatal(err)
	}
	now := f.a.Now()
	if _, err := db.Exec(`INSERT INTO license_authority_bindings VALUES('manual-node','u_alice','ord','lic',1,?,'active')`, now+86400*400); err != nil {
		t.Fatal(err)
	}
	offers := `[{"id":2,"plan_id":2,"name":"Manual","ai_category":"Claude","seats":` + strconv.Itoa(seats) + `,"price_minor":2250,"currency":"USD","period":"month","enabled":true}]`
	if _, err := db.Exec(`INSERT INTO instance_public_offers VALUES('manual-node','u_alice','dev',?,1,?)`, offers, now); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"bob", "carol", "dan", "erin", "gina", "hank", "frank"} {
		if _, err := db.Exec(`INSERT INTO accounts VALUES(?,?,'x','buyer',1,0,1999910000)`, "u_"+u, u+"@example.com"); err != nil {
			t.Fatal(err)
		}
	}
	nc := &nodeconfig.Service{DB: db, Now: f.a.Now, Origin: "https://openwises.com", Official: func() *nodeconfig.RateTable { return nodeconfig.BuiltinRates() }}
	if err := nc.Initialize(); err != nil {
		t.Fatal(err)
	}
	f.business.ManualSeats = seatcheckout.ManualManager{DB: db, S: func() *seatcheckout.Service { return f.a.SeatCheckout(nil) },
		Authorize: configchannel.AuthorizeManagementActor, NodeConfig: nc}
	_, path := f.serve(t, "op-seats.sock", f.uid)
	op, err := adminop.Actor("coordinator-claude", "Kris order test")
	if err != nil {
		t.Fatal(err)
	}
	return &opEnv{f: f, tr: configchannel.NewUnixTransport(path, f.uid), op: op, now: now, node: nc}
}

func (e *opEnv) grant(email string) (map[string]any, error) {
	return e.tr.Request(context.Background(), "manualseats.grant", map[string]any{"instance": "manual-node", "offer": "2", "email": email,
		"start": strconv.FormatInt(e.now, 10), "end": strconv.FormatInt(e.now+30*86400, 10), "note": "test seat"}, e.op)
}

func TestManualSeatsOperatorGrantAudited(t *testing.T) {
	e := newOpEnv(t, 2)
	out, err := e.grant("bob@example.com")
	if err != nil || out["seat"] == nil {
		t.Fatalf("operator grant: %v %v", out, err)
	}
	ref := out["seat"].(string)
	db := e.f.a.DB()
	var actor, note string
	if err := db.QueryRow(`SELECT actor,note FROM seat_manual WHERE seat_ref=?`, ref).Scan(&actor, &note); err != nil {
		t.Fatal(err)
	}
	if actor != "operator:coordinator-claude" || !strings.Contains(note, "test seat") || !strings.Contains(note, "Kris order test") {
		t.Fatalf("seat actor/note: %q %q", actor, note)
	}
	var logActor, logNote string
	if err := db.QueryRow(`SELECT actor,note FROM seat_manual_log WHERE seat_ref=? AND action='manual_grant'`, ref).Scan(&logActor, &logNote); err != nil {
		t.Fatal(err)
	}
	if logActor != "operator:coordinator-claude" || !strings.Contains(logNote, "Kris order test") {
		t.Fatalf("log: %q %q", logActor, logNote)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM auth_audit WHERE actor='operator:coordinator-claude' AND action=?`, "seat.manual_grant:"+ref).Scan(&n); err != nil || n != 1 {
		t.Fatalf("auth_audit: %d %v", n, err)
	}
	var status, mode string
	if err := db.QueryRow(`SELECT status,mode FROM seat_orders WHERE order_ref=?`, ref).Scan(&status, &mode); err != nil || status != "paid" || mode != "manual" {
		t.Fatalf("order: %s %s %v", status, mode, err)
	}
	// The bare legacy operator actor (no reason) is refused.
	if _, err := e.tr.Request(context.Background(), "manualseats.grant", map[string]any{"instance": "manual-node", "offer": "2", "email": "carol@example.com",
		"start": strconv.FormatInt(e.now, 10), "end": strconv.FormatInt(e.now+86400, 10), "note": ""}, "operator-claude"); err == nil {
		t.Fatal("operator without a reason granted")
	}
	// Operators never exceed the node limit (no over_limit).
	if out, err := e.tr.Request(context.Background(), "manualseats.grant", map[string]any{"instance": "manual-node", "offer": "2", "email": "carol@example.com",
		"start": strconv.FormatInt(e.now, 10), "end": strconv.FormatInt(e.now+86400, 10), "note": "", "over_limit": "because"}, e.op); err == nil && out["seat"] != nil {
		t.Fatal("operator over_limit accepted")
	}
}

func TestManualSeatsOperatorFullNodeRefused(t *testing.T) {
	// The node-wide Claude limit (no seat report: 6 seats per node).
	e := newOpEnv(t, 1)
	for _, u := range []string{"bob", "carol", "dan", "erin", "gina", "hank"} {
		if out, err := e.grant(u + "@example.com"); err != nil || out["seat"] == nil {
			t.Fatalf("grant %s: %v %v", u, out, err)
		}
	}
	out, err := e.grant("frank@example.com")
	if err != nil || out["error"] != seatcheckout.ErrManualFull.Code {
		t.Fatalf("full node: %v %v", out, err)
	}
}

func TestManualSeatsOperatorRevoke(t *testing.T) {
	e := newOpEnv(t, 2)
	out, err := e.grant("bob@example.com")
	if err != nil || out["seat"] == nil {
		t.Fatalf("grant: %v %v", out, err)
	}
	ref := out["seat"].(string)
	if _, err := e.tr.Request(context.Background(), "manualseats.revoke", map[string]any{"seat": ref, "note": "done"}, e.op); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	db := e.f.a.DB()
	var status string
	if err := db.QueryRow(`SELECT status FROM seat_subscriptions WHERE seat_ref=?`, ref).Scan(&status); err != nil || status != "revoked" {
		t.Fatalf("status %q %v", status, err)
	}
	var actor, note string
	if err := db.QueryRow(`SELECT actor,note FROM seat_manual_log WHERE seat_ref=? AND action='manual_revoke'`, ref).Scan(&actor, &note); err != nil ||
		actor != "operator:coordinator-claude" || !strings.Contains(note, "Kris order test") {
		t.Fatalf("revoke log %q %q %v", actor, note, err)
	}
	// extend on a revoked seat is the normal refusal, not a denial.
	if out, err := e.tr.Request(context.Background(), "manualseats.extend", map[string]any{"seat": ref, "end": strconv.FormatInt(e.now+60*86400, 10), "note": ""}, e.op); err != nil || out["error"] == seatcheckout.ErrManualDenied.Code {
		t.Fatalf("extend: %v %v", out, err)
	}
}

func TestManualSeatsOperatorShareGrant(t *testing.T) {
	e := newOpEnv(t, 2)
	payload := map[string]any{"instance_id": "manual-node", "email": "bob@example.com", "share_name": "Claude 30%", "share_ai": "claude",
		"limits": map[string]any{"claude": map[string]any{"h5": 180000000, "week": 180000000}}, "legacy_usd": true, "months": 1, "note": "win test"}
	out, err := e.tr.Request(context.Background(), "manualseats.share_grant", payload, e.op)
	if err != nil || out["seat"] == nil || out["status"] != "pending" || out["plan_name"] != "Claude 30%" {
		t.Fatalf("share_grant: %v %v", out, err)
	}
	ref := out["seat"].(string)
	st, err := e.node.Load("u_alice", "manual-node")
	if err != nil {
		t.Fatal(err)
	}
	var plan *nodeconfig.Plan
	for i := range st.Plans {
		if st.Plans[i].Name == "Claude 30%" {
			plan = &st.Plans[i]
		}
	}
	if plan == nil || !plan.AssignOnly() || plan.AICategory != "Claude" || plan.Limits["claude"].H5 != 180000000 || plan.Limits["claude"].Week != 180000000 {
		t.Fatalf("plan: %+v", plan)
	}
	db := e.f.a.DB()
	var actor, note, owner string
	if err := db.QueryRow(`SELECT actor,note,owner_uid FROM seat_manual_pending WHERE seat_ref=?`, ref).Scan(&actor, &note, &owner); err != nil ||
		actor != "operator:coordinator-claude" || owner != "u_alice" || !strings.Contains(note, "Kris order test") {
		t.Fatalf("pending row %q %q %q %v", actor, note, owner, err)
	}
	// The node publishes the share; the worker pass activates it with the operator's actor.
	if _, err := db.Exec(`UPDATE instance_public_offers SET offers=? WHERE instance_id='manual-node'`,
		`[{"id":2,"plan_id":2,"name":"Manual","ai_category":"Claude","seats":2,"price_minor":2250,"currency":"USD","period":"month","enabled":true},`+
			`{"id":9,"plan_id":9,"name":"Claude 30%","ai_category":"Claude","seats":1,"price_minor":0,"currency":"USD","period":"month","enabled":false}]`); err != nil {
		t.Fatal(err)
	}
	if n, err := e.f.a.SeatCheckout(nil).ActivatePendingManual(context.Background(), "manual-node"); err != nil || n != 1 {
		t.Fatalf("activation %d %v", n, err)
	}
	if err := db.QueryRow(`SELECT actor FROM seat_manual WHERE seat_ref=?`, ref).Scan(&actor); err != nil || actor != "operator:coordinator-claude" {
		t.Fatalf("active seat actor %q %v", actor, err)
	}
	// A plain owner-less string actor still cannot use the operator path.
	if _, err := e.tr.Request(context.Background(), "manualseats.share_grant", payload, "separate-admin"); err == nil {
		t.Fatal("share_grant for a non-operator actor")
	}
	// Bad payloads are refused.
	bad := map[string]any{"instance_id": "manual-node", "email": "bob@example.com", "share_name": "X", "share_ai": "claude", "limits": map[string]any{"gpt": map[string]any{"h5": 1}}, "legacy_usd": true, "months": 1}
	if out, err := e.tr.Request(context.Background(), "manualseats.share_grant", bad, e.op); err == nil && out["seat"] != nil {
		t.Fatal("bad limits accepted")
	}
}
