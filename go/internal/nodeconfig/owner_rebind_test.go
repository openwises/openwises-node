package nodeconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/licensing"
)

// Every transition of the owner rebind state machine, allowed or not.
func TestOwnerRebindStateMachine(t *testing.T) {
	states := []string{RebindPending, RebindAcked, RebindApplied, RebindDone, RebindFailed, RebindExpired}
	events := []string{RebindEvAccepted, RebindEvApplied, RebindEvConfigApplied, RebindEvFailed, RebindEvExpired, RebindEvRedeployed}
	want := map[[2]string]string{
		{RebindPending, RebindEvAccepted}: RebindAcked, {RebindPending, RebindEvFailed}: RebindFailed,
		{RebindPending, RebindEvExpired}: RebindExpired, {RebindPending, RebindEvRedeployed}: RebindDone,
		{RebindAcked, RebindEvAccepted}: RebindAcked, {RebindAcked, RebindEvApplied}: RebindApplied, {RebindAcked, RebindEvFailed}: RebindFailed,
		{RebindAcked, RebindEvExpired}: RebindExpired, {RebindAcked, RebindEvRedeployed}: RebindDone,
		{RebindApplied, RebindEvApplied}: RebindApplied, {RebindApplied, RebindEvConfigApplied}: RebindDone, {RebindApplied, RebindEvFailed}: RebindFailed,
		{RebindApplied, RebindEvExpired}: RebindExpired, {RebindApplied, RebindEvRedeployed}: RebindDone,
	}
	for _, s := range states {
		for _, e := range events {
			got, ok := RebindNext(s, e)
			w, allowed := want[[2]string{s, e}]
			if ok != allowed || got != w {
				t.Errorf("%s --%s--> %q %v, want %q %v", s, e, got, ok, w, allowed)
			}
		}
		if open := RebindOpen(s); open != (s == RebindPending || s == RebindAcked || s == RebindApplied) {
			t.Errorf("open %s = %v", s, open)
		}
	}
	// Applied cannot be reached without the agent's accepted ack.
	if _, ok := RebindNext(RebindPending, RebindEvApplied); ok {
		t.Fatal("pending -> applied skipped the ack")
	}
}

type rebindWorld struct {
	t     *testing.T
	db    *sql.DB
	s     *Service
	store *identity.Store
	trust *licensing.ReceiptTrust
	now   int64
}

func newRebindWorld(t *testing.T) *rebindWorld {
	t.Helper()
	path := t.TempDir() + "/rb.db"
	factory := func() (*sql.DB, error) { return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)") }
	db, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	w := &rebindWorld{t: t, db: db, now: testNow}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const kid, iss = "receipt-test", "https://openwises.com"
	if w.trust, err = licensing.NewReceiptTrust(iss, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}); err != nil {
		t.Fatal(err)
	}
	w.s = &Service{DB: db, Now: func() int64 { return w.now }, Origin: iss, Official: func() *RateTable { return BuiltinRates() },
		RebindSigner: func(r licensing.OwnerRebind) (string, error) { return licensing.IssueOwnerRebind(key, kid, iss, r) }}
	if err := w.s.Initialize(); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS auth_audit(actor TEXT,action TEXT,at INTEGER)`); err != nil {
		t.Fatal(err)
	}
	w.store, err = identity.NewStore(identity.StoreConfig{DB: factory, Now: func() int64 { return w.now },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) { return nil, nil },
		Audit:       func(c *identity.Conn, kind, device string, userID any) error { return nil },
		Origin:      iss, SiteID: "a2fdd6c4-455f-4bb4-8c50-e4e6cee2adc5", RateKey: []byte("synthetic-rate-key-only-32-bytes!!"), Profile: identity.InstanceProfile})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

var (
	rbFrom = licensing.Binding{OwnerID: "uid-old", OrderID: "order-old-0000000", LicenseID: "lic-old", InstanceID: "inst-rb"}
	rbTo   = licensing.Binding{OwnerID: "uid-new", OrderID: "order-new-0000000", LicenseID: "lic-new", InstanceID: "inst-rb"}
)

func (w *rebindWorld) insert(id string, issued int64) {
	w.t.Helper()
	r := RebindRow{ID: id, TransferID: "xfer_1", InstanceID: "inst-rb", DeviceID: "dev-1", From: rbFrom, To: rbTo, Revision: 4,
		Nonce: "nonce-" + id + "-0123456789", Reason: licensing.RebindReasonAdmin, IssuedAt: issued, Expires: issued + RebindTTL}
	if err := InsertOwnerRebind(context.Background(), w.db, r, issued); err != nil {
		w.t.Fatal(err)
	}
}

func (w *rebindWorld) exchange(req *Request) map[string]any {
	w.t.Helper()
	if req.InstanceID == "" {
		req.InstanceID = "inst-rb"
	}
	if req.AuthOwner == "" {
		req.AuthOwner, req.AuthDevice = rbTo.OwnerID, "dev-1"
	}
	var out map[string]any
	if err := w.store.WithConn(func(c *identity.Conn) error {
		var e error
		out, e = w.s.Exchange(c, req, w.now)
		return e
	}); err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *rebindWorld) state(id string) (state, code string) {
	w.t.Helper()
	if err := w.db.QueryRow(`SELECT state,code FROM node_owner_rebinds WHERE id=?`, id).Scan(&state, &code); err != nil {
		w.t.Fatal(err)
	}
	return
}

func (w *rebindWorld) audits(like string) int {
	var n int
	_ = w.db.QueryRow(`SELECT count(*) FROM auth_audit WHERE action LIKE ?`, like).Scan(&n)
	return n
}

var rebindCaps = []string{CapOwnerRebind}

// The node-config exchange carries a signed rebind the agent's verifier
// accepts, then follows the agent's acks to done; only an agent with
// the capability sees any of it.
func TestOwnerRebindExchangeToDone(t *testing.T) {
	w := newRebindWorld(t)
	const id = "rb_000000000000000000000001"
	w.insert(id, w.now)
	// An agent without the capability: reply unchanged.
	out := w.exchange(&Request{AppliedRev: 0})
	if _, ok := out["owner_rebind"]; ok || out["accepts"] != nil {
		t.Fatalf("rebind sent to an old agent: %v", out)
	}
	out = w.exchange(&Request{AppliedRev: 0, Caps: rebindCaps})
	tok, _ := out["owner_rebind"].(string)
	acc, _ := out["accepts"].([]any)
	if tok == "" || len(acc) != 1 || acc[0] != CapOwnerRebind {
		t.Fatalf("no rebind: %v", out)
	}
	got, err := licensing.VerifyOwnerRebind(tok, w.trust, &rbFrom, 3, nil, w.now)
	if err != nil || got.To != rbTo || got.Revision != 4 || got.RebindID != id || !got.SignatureVerified {
		t.Fatalf("verify %+v %v", got, err)
	}
	if strings.Contains(tok, "dev-1") {
		t.Fatal("device id in the token")
	}
	// A wrong rebind id is ignored.
	w.exchange(&Request{Caps: rebindCaps, RebindAck: &RebindAck{RebindID: "rb_999999999999999999999999", Status: RebindEvAccepted}})
	if s, _ := w.state(id); s != RebindPending {
		t.Fatalf("state %s", s)
	}
	out = w.exchange(&Request{Caps: rebindCaps, RebindAck: &RebindAck{RebindID: id, Status: RebindEvAccepted}})
	if a, _ := out["owner_rebind_ack"].(map[string]any); a["state"] != RebindAcked || out["owner_rebind"] == nil {
		t.Fatalf("accepted ack: %v", out)
	}
	before := w.exchange(&Request{Caps: rebindCaps})["rev"].(int64)
	out = w.exchange(&Request{AppliedRev: before, Caps: rebindCaps, RebindAck: &RebindAck{RebindID: id, Status: RebindEvApplied}})
	rev := out["rev"].(int64)
	if s, _ := w.state(id); s != RebindApplied || rev != before+1 || out["config"] == nil || out["owner_rebind"] != nil {
		t.Fatalf("applied: state %s rev %d->%d %v", s, before, rev, out)
	}
	w.exchange(&Request{AppliedRev: rev, Caps: rebindCaps})
	if s, _ := w.state(id); s != RebindDone {
		t.Fatalf("not done: %s", s)
	}
	if out := w.exchange(&Request{AppliedRev: rev, Caps: rebindCaps}); out["owner_rebind"] != nil {
		t.Fatal("rebind sent after done")
	}
	for _, a := range []string{"sent", "acked", "applied", "done"} {
		if w.audits("node.owner_rebind."+a+":inst-rb:"+id) != 1 {
			t.Fatalf("audit %s missing", a)
		}
	}
	var leak int
	_ = w.db.QueryRow(`SELECT count(*) FROM auth_audit WHERE action LIKE ? OR action LIKE '%nonce-%'`, "%"+tok[:20]+"%").Scan(&leak)
	if leak != 0 {
		t.Fatal("token or nonce in the audit")
	}
}

// A failed ack and an expiry are final and listed as alerts; a
// redeploy by the new owner finishes the rebind without an alert.
func TestOwnerRebindFailedExpiredRedeployed(t *testing.T) {
	w := newRebindWorld(t)
	const a, b, c = "rb_00000000000000000000000a", "rb_00000000000000000000000b", "rb_00000000000000000000000c"
	w.insert(a, w.now)
	w.exchange(&Request{Caps: rebindCaps, RebindAck: &RebindAck{RebindID: a, Status: RebindEvFailed, Code: "signature"}})
	if s, code := w.state(a); s != RebindFailed || code != "signature" {
		t.Fatalf("failed: %s %s", s, code)
	}
	if out := w.exchange(&Request{Caps: rebindCaps}); out["owner_rebind"] != nil {
		t.Fatal("failed rebind still sent")
	}
	// Expiry during an exchange, and through the alert pass.
	w.insert(b, w.now)
	w.now += RebindTTL
	if out := w.exchange(&Request{Caps: rebindCaps}); out["owner_rebind"] != nil {
		t.Fatal("expired rebind sent")
	}
	if s, _ := w.state(b); s != RebindExpired {
		t.Fatalf("expired: %s", s)
	}
	w.insert(c, w.now)
	w.now += RebindTTL + 1
	alerts, err := OwnerRebindAlerts(context.Background(), w.db, w.now)
	if err != nil || len(alerts) != 3 {
		t.Fatalf("alerts %+v %v", alerts, err)
	}
	if OpenOwnerRebind(context.Background(), w.db, "inst-rb", w.now) {
		t.Fatal("still open")
	}
	// Redeploy: the request comes from another device.
	const d = "rb_00000000000000000000000d"
	w.insert(d, w.now)
	if !OpenOwnerRebind(context.Background(), w.db, "inst-rb", w.now) {
		t.Fatal("not open")
	}
	w.exchange(&Request{Caps: rebindCaps, AuthOwner: rbTo.OwnerID, AuthDevice: "dev-2"})
	if s, code := w.state(d); s != RebindDone || code != "redeployed" {
		t.Fatalf("redeployed: %s %s", s, code)
	}
	if w.audits("node.owner_rebind.failed:%") != 1 || w.audits("node.owner_rebind.expired:%") != 2 {
		t.Fatal("alert audits")
	}
}

// The ack is optional and strict; a malformed one is dropped, never an
// invalid request.
func TestOwnerRebindAckParse(t *testing.T) {
	base := map[string]any{"schema_version": int64(1), "instance_id": "inst-rb", "applied_rev": int64(1)}
	with := func(v any) map[string]any {
		m := map[string]any{"owner_rebind_ack": v}
		for k, x := range base {
			m[k] = x
		}
		return m
	}
	req, err := Parse(with(map[string]any{"rebind_id": "rb_000000000000000000000001", "status": "accepted", "code": ""}))
	if err != nil || req.RebindAck == nil || req.RebindAck.Status != "accepted" {
		t.Fatalf("%+v %v", req, err)
	}
	for _, bad := range []any{"x", map[string]any{"rebind_id": "short", "status": "accepted", "code": ""},
		map[string]any{"rebind_id": "rb_000000000000000000000001", "status": "done", "code": ""},
		map[string]any{"rebind_id": "rb_000000000000000000000001", "status": "failed", "code": "Bad Code"}} {
		req, err := Parse(with(bad))
		if err != nil || req.RebindAck != nil {
			t.Fatalf("%v: %+v %v", bad, req, err)
		}
	}
	if _, err := Parse(base); err != nil {
		t.Fatal(err)
	}
	if req, _ := Parse(base); req.RebindAck != nil || req.AuthOwner != "" {
		t.Fatal("ack or auth from nothing")
	}
	var e *licensing.RebindError
	if !errors.As(licensing.ErrRebindStale, &e) || e.Code != "stale" {
		t.Fatal("error code")
	}
}
