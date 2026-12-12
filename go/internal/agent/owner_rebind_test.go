package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/nodeconnectivity"
	"openwises/platform/internal/nodelicensing"
)

const (
	rbOrigin = "https://openwises.com"
	rbSite   = "6f1c2d3e-4a5b-4c6d-8e7f-901234567890"
	rbKID    = "receipt-1"
	rbID     = "rb_000000000000000000000001"
)

var (
	rbFrom = licensing.Binding{OwnerID: "uid-old-000000000001", OrderID: "order-old", LicenseID: "lic-old", InstanceID: "inst-rb"}
	rbTo   = licensing.Binding{OwnerID: "uid-new-000000000001", OrderID: "order-new", LicenseID: "lic-new", InstanceID: "inst-rb"}
)

type rbEnv struct {
	t       *testing.T
	dir     string
	cfg     string
	key     *ecdsa.PrivateKey
	trust   *licensing.ReceiptTrust
	journal *licensing.StateJournal
	now     float64
	restart int
}

func newRBEnv(t *testing.T) *rbEnv {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "agent")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &rbEnv{t: t, dir: dir, cfg: filepath.Join(dir, "config.json"), now: 2_000_000_000}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e.key = k
	if e.trust, err = licensing.NewReceiptTrust(rbOrigin, map[string]*ecdsa.PublicKey{rbKID: &k.PublicKey}); err != nil {
		t.Fatal(err)
	}
	if e.journal, err = licensing.NewStateJournal(filepath.Join(dir, "heartbeat.sqlite")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.journal.Close() })
	cfg := `{"origin":"` + rbOrigin + `","site_id":"` + rbSite + `","binding":{"owner_id":"uid-old-000000000001","order_id":"order-old","license_id":"lic-old","instance_id":"inst-rb"},"receipt_keys":{},"orders_dir":"/x"}`
	if err := os.WriteFile(e.cfg, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c := e.creds(rbFrom)
	if _, err := c.Initialize(); err != nil {
		t.Fatal(err)
	}
	e.setTokens(c, "uid-old-000000000001", int64(e.now*1000)+200000)
	return e
}

func (e *rbEnv) clock() float64 { return e.now }

func (e *rbEnv) creds(b licensing.Binding) *connectivity.AgentCredentials {
	c, err := connectivity.NewAgentCredentials(filepath.Join(e.dir, "credentials.json"), rbOrigin, rbSite, &b, e.clock)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *rbEnv) setTokens(c *connectivity.AgentCredentials, _ string, exp int64) {
	err := c.Locked(func() error {
		rec, err := c.Read()
		if err != nil {
			return err
		}
		rec.Set("phase", "ready")
		rec.Set("access", "wi_at_"+strings.Repeat("a", 40))
		rec.Set("refresh", "wi_rt_"+strings.Repeat("b", 40))
		rec.Set("access_expires_at", exp)
		return c.Write(rec)
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *rbEnv) rebinder(b licensing.Binding) *OwnerRebinder {
	bb := b
	return &OwnerRebinder{StateDir: e.dir, ConfigPath: e.cfg, Binding: &bb, Trust: e.trust, Journal: e.journal,
		Creds: e.creds(b), Clock: e.clock, Restart: func() { e.restart++ }}
}

func (e *rbEnv) token(mut func(*licensing.OwnerRebind)) string {
	m := licensing.OwnerRebind{RebindID: rbID, Nonce: "0123456789abcdef0123456789abcdef", From: rbFrom, To: rbTo,
		Revision: 4, IssuedAt: int64(e.now), Expires: int64(e.now) + 7*licensing.Day, Reason: licensing.RebindReasonAdmin}
	if mut != nil {
		mut(&m)
	}
	tok, err := licensing.IssueOwnerRebind(e.key, rbKID, rbOrigin, m)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *rbEnv) state() *rebindState {
	st, err := readRebindState(e.dir)
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func (e *rbEnv) configOwner() string {
	raw, _ := os.ReadFile(e.cfg)
	var c struct {
		Binding struct {
			OwnerID string `json:"owner_id"`
		} `json:"binding"`
	}
	json.Unmarshal(raw, &c)
	return c.Binding.OwnerID
}

// The whole flow: verify + stage + ack accepted, centre acked -> switch +
// restart; on the new binding: journal moved, fresh new-owner grant ->
// applied.
func TestOwnerRebindFlow(t *testing.T) {
	e := newRBEnv(t)
	r := e.rebinder(rbFrom)
	tok := e.token(nil)
	if err := r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindToken: tok}); err != nil {
		t.Fatal(err)
	}
	if st := e.state(); st.Phase != "staged" || st.Ack != "accepted" {
		t.Fatalf("staged: %+v", st)
	}
	if a := r.Ack(); a == nil || a.Status != "accepted" || a.RebindID != rbID {
		t.Fatalf("ack %+v", a)
	}
	// the same token again before the centre answered: nothing new
	if err := r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindToken: tok}); err != nil || e.state().Phase != "staged" {
		t.Fatalf("resend: %v %+v", err, e.state())
	}
	if e.configOwner() != "uid-old-000000000001" || e.restart != 0 {
		t.Fatal("applied before the centre acked")
	}
	if err := r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindToken: tok, RebindAckID: rbID, RebindAckState: "acked"}); err != nil {
		t.Fatal(err)
	}
	if e.restart != 1 || e.configOwner() != "uid-new-000000000001" || e.state().Phase != "switched" {
		t.Fatalf("switch: restart=%d owner=%s %+v", e.restart, e.configOwner(), e.state())
	}
	// the dropped access ends "now" (never 0: the instance proof keeps its grace)
	if raw, err := os.ReadFile(filepath.Join(e.dir, "credentials.json")); err != nil {
		t.Fatal(err)
	} else {
		var c struct {
			AccessExpiresAt int64 `json:"access_expires_at"`
		}
		json.Unmarshal(raw, &c)
		if now := time.Now().UnixMilli(); c.AccessExpiresAt <= 0 || c.AccessExpiresAt > now || now-c.AccessExpiresAt > 60000 {
			t.Fatalf("access_expires_at %d, want about now", c.AccessExpiresAt)
		}
	}
	// the old binding's credentials object no longer reads the file
	if _, err := e.creds(rbFrom).View(); err == nil {
		t.Fatal("credentials context not switched")
	}
	// restarted on the new binding; the dropped access is not fresh yet
	r2 := e.rebinder(rbTo)
	if err := r2.Handle(&connectivity.NodeConfigReply{Rev: 1}); err != nil || e.state().Phase != "switched" || !e.state().JournalMoved {
		t.Fatalf("after restart: %v %+v", err, e.state())
	}
	e.setTokens(r2.Creds, "uid-new-000000000001", int64(e.now*1000)+200000) // the refresh as the new owner
	if err := r2.Handle(&connectivity.NodeConfigReply{Rev: 1}); err != nil {
		t.Fatal(err)
	}
	if st := e.state(); st.Phase != "applied" || r2.Ack() == nil || r2.Ack().Status != "applied" {
		t.Fatalf("applied: %+v", st)
	}
	if err := r2.Handle(&connectivity.NodeConfigReply{Rev: 2, RebindAckID: rbID, RebindAckState: "applied"}); err != nil || r2.Ack() != nil {
		t.Fatal("applied ack not settled")
	}
	if _, err := os.Stat(filepath.Join(e.dir, ownerRebindRollback)); !os.IsNotExist(err) {
		t.Fatal("rollback copy kept after applied")
	}
	// replay of the captured token after done: refused, nothing changes
	if err := r2.Handle(&connectivity.NodeConfigReply{Rev: 2, RebindToken: tok}); err != nil {
		t.Fatal(err)
	}
	if e.configOwner() != "uid-new-000000000001" || e.restart != 1 {
		t.Fatal("replay changed the node")
	}
}

// Each verification refusal: ack failed with the verifier's code, nothing
// changed (the full per-code matrix is licensing.TestOwnerRebindRefusals).
func TestOwnerRebindRefusedTokenAcksFailed(t *testing.T) {
	for name, tc := range map[string]struct {
		mut  func(*licensing.OwnerRebind)
		code string
	}{
		"instance": {func(m *licensing.OwnerRebind) {
			m.From.InstanceID, m.To.InstanceID = "inst-other", "inst-other"
		}, "instance"},
		"binding": {func(m *licensing.OwnerRebind) { m.From.OrderID = "order-else" }, "binding"},
		"expired": {func(m *licensing.OwnerRebind) { m.IssuedAt -= 8 * licensing.Day; m.Expires -= 8 * licensing.Day }, "expired"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newRBEnv(t)
			r := e.rebinder(rbFrom)
			var tok string
			if name == "expired" {
				e.now -= 8 * licensing.Day
				tok = e.token(nil)
				e.now += 8 * licensing.Day
			} else {
				tok = e.token(tc.mut)
			}
			if err := r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindToken: tok}); err != nil {
				t.Fatal(err)
			}
			a := r.Ack()
			if a == nil || a.Status != "failed" || a.Code != tc.code {
				t.Fatalf("ack %+v", a)
			}
			if e.configOwner() != "uid-old-000000000001" || e.restart != 0 {
				t.Fatal("refused token changed the node")
			}
		})
	}
	// a tampered signature
	e := newRBEnv(t)
	r := e.rebinder(rbFrom)
	tok := e.token(nil)
	tampered := tok[:len(tok)-2] + map[bool]string{true: "AA", false: "BB"}[!strings.HasSuffix(tok, "AA")]
	if err := r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindToken: tampered}); err != nil {
		t.Fatal(err)
	}
	if a := r.Ack(); a == nil || a.Code != "signature" {
		t.Fatalf("tampered: %+v", a)
	}
}

// A crash between the two renames (config new, credentials still old):
// the next start finishes the switch from the rollback copies.
func TestOwnerRebindCrashBetweenRenames(t *testing.T) {
	e := newRBEnv(t)
	r := e.rebinder(rbFrom)
	if err := r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindToken: e.token(nil)}); err != nil {
		t.Fatal(err)
	}
	st := e.state()
	rb := filepath.Join(e.dir, ownerRebindRollback)
	os.Mkdir(rb, 0o700)
	for _, n := range []string{"config.json", "credentials.json"} {
		raw, _ := os.ReadFile(filepath.Join(e.dir, n))
		os.WriteFile(filepath.Join(rb, n), raw, 0o600)
	}
	st.Phase = "applying"
	if err := writeRebindState(e.dir, st); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(e.cfg)
	newCfg, err := setBinding(raw, []string{"binding"}, toRB(rbTo))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(e.cfg, newCfg, 0o600) // first rename done, then the crash
	if err := ResumeOwnerRebind(e.dir, e.cfg, nil); err != nil {
		t.Fatal(err)
	}
	if e.state().Phase != "switched" || e.configOwner() != "uid-new-000000000001" {
		t.Fatalf("resume: %+v", e.state())
	}
	if _, err := e.creds(rbTo).View(); err != nil {
		t.Fatalf("credentials not switched: %v", err)
	}
}

// The config's own instance differs from the token's: never applied.
func TestOwnerRebindNeverOtherInstance(t *testing.T) {
	e := newRBEnv(t)
	r := e.rebinder(rbFrom)
	if err := r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindToken: e.token(nil)}); err != nil {
		t.Fatal(err)
	}
	st := e.state()
	st.To.InstanceID = "inst-other"
	st.AckDone = true
	writeRebindState(e.dir, st)
	if err := r.Handle(&connectivity.NodeConfigReply{Rev: 1}); err != nil {
		t.Fatal(err)
	}
	if e.configOwner() != "uid-old-000000000001" || e.restart != 0 || r.Ack() == nil || r.Ack().Code != "instance" {
		t.Fatalf("other instance: %+v", e.state())
	}
}

// No new-owner grant within RebindGrantWait: rollback to the old binding.
func TestOwnerRebindRollbackWithoutGrant(t *testing.T) {
	e := newRBEnv(t)
	r := e.rebinder(rbFrom)
	tok := e.token(nil)
	r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindToken: tok})
	r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindAckID: rbID, RebindAckState: "acked"})
	r2 := e.rebinder(rbTo)
	e.now += RebindGrantWait + 1
	if err := r2.Handle(&connectivity.NodeConfigReply{Rev: 1}); err != nil {
		t.Fatal(err)
	}
	if e.configOwner() != "uid-old-000000000001" || e.restart != 2 || r2.Ack() == nil || r2.Ack().Code != "grant_rejected" {
		t.Fatalf("rollback: restart=%d %+v", e.restart, e.state())
	}
	if _, err := e.creds(rbFrom).View(); err != nil {
		t.Fatalf("old credentials not restored: %v", err)
	}
}

func TestSeatIsolationCaps(t *testing.T) {
	dir := t.TempDir()
	s := &OrdersSync{UpdateDir: dir, Clock: func() float64 { return 5000 }}
	if s.seatIsolationCaps() != nil {
		t.Fatal("caps without a report")
	}
	os.WriteFile(filepath.Join(dir, seatIsolationName), []byte(`{"schema_version":1,"at":4900,"result":"ok","codes":[]}`), 0o600)
	if c := s.seatIsolationCaps(); len(c) != 1 || c[0] != CapSeatIsoOK {
		t.Fatalf("ok: %v", c)
	}
	os.WriteFile(filepath.Join(dir, seatIsolationName), []byte(`{"schema_version":1,"at":4900,"result":"degraded","codes":["firewall_off"]}`), 0o600)
	if c := s.seatIsolationCaps(); len(c) != 1 || c[0] != CapSeatIsoDegraded {
		t.Fatalf("degraded: %v", c)
	}
	os.WriteFile(filepath.Join(dir, seatIsolationName), []byte(`{"schema_version":1,"at":100,"result":"ok"}`), 0o600)
	if c := s.seatIsolationCaps(); len(c) != 1 || c[0] != CapSeatIsoDegraded {
		t.Fatalf("stale report: %v, want degraded", c)
	}
	if _, codes := s.seatIsolation(); len(codes) != 1 || codes[0] != "selfcheck_stale" {
		t.Fatalf("stale codes %v", codes)
	}
}

func (e *rbEnv) keepForeignGrant(c *connectivity.AgentCredentials) {
	err := c.Locked(func() error {
		rec, err := c.Read()
		if err != nil {
			return err
		}
		g := connectivity.NewRecord()
		g.Set("subject", "uid-new-000000000001")
		g.Set("access", "wi_at_"+strings.Repeat("n", 40))
		g.Set("refresh", "wi_rt_"+strings.Repeat("m", 40))
		g.Set("access_expires_at", int64(e.now*1000)+200000)
		g.Set("since", int64(e.now))
		rec.Set("pending_grant", g)
		return c.Write(rec)
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *rbEnv) hasPending() (bool, string) {
	c := e.creds(rbFrom)
	var has bool
	var access string
	c.Locked(func() error {
		rec, err := c.Read()
		if err != nil {
			e.t.Fatal(err)
		}
		has = rec.Has("pending_grant")
		access, _ = rec.Str("access")
		return nil
	})
	return has, access
}

// A failed rebind wipes the kept new-owner grant (after the centre took
// the failed ack, or at WipeAt), and the node's own tokens never change.
func TestOwnerRebindFailureWipesPendingGrant(t *testing.T) {
	for _, mode := range []string{"acked", "timeout", "expired"} {
		t.Run(mode, func(t *testing.T) {
			e := newRBEnv(t)
			r := e.rebinder(rbFrom)
			e.keepForeignGrant(r.Creds)
			_, ownBefore := e.hasPending()
			var tok string
			if mode == "expired" {
				tok = e.token(func(m *licensing.OwnerRebind) { m.Expires = m.IssuedAt + 600 })
				r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindToken: tok})
				if e.state().Phase != "staged" {
					t.Fatal("not staged")
				}
				e.now += 601 // the centre never answered the accepted ack
				r.Handle(&connectivity.NodeConfigReply{Rev: 1})
				if a := r.Ack(); a == nil || a.Code != "expired" {
					t.Fatalf("ack %+v", a)
				}
				e.now += rebindWipeAfter + 1
			} else {
				tok = e.token(func(m *licensing.OwnerRebind) { m.From.OrderID = "order-else" })
				r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindToken: tok})
				if has, _ := e.hasPending(); !has {
					t.Fatal("grant wiped before the failed ack went out")
				}
				if mode == "acked" {
					r.Handle(&connectivity.NodeConfigReply{Rev: 1, RebindAckID: rbID, RebindAckState: "failed"})
				} else {
					e.now += rebindWipeAfter + 1
				}
			}
			r.Handle(&connectivity.NodeConfigReply{Rev: 1})
			has, ownAfter := e.hasPending()
			if has {
				t.Fatal("pending grant kept after a failed rebind")
			}
			if ownAfter != ownBefore || e.configOwner() != "uid-old-000000000001" || e.restart != 0 {
				t.Fatal("the node's own credentials changed")
			}
		})
	}
}

// seat_iso_codes (centre #169): only after the centre accepted the declared cap.
func TestSeatIsolationCodesOnlyAfterAccept(t *testing.T) {
	dir := t.TempDir()
	s := &OrdersSync{UpdateDir: dir, Clock: func() float64 { return 5000 }}
	os.WriteFile(filepath.Join(dir, seatIsolationName), []byte(`{"schema_version":1,"at":4900,"result":"degraded","codes":["firewall_off","firewall_off","Bad-Code","hidepid_off"]}`), 0o600)
	if x := s.extra(); x.SeatIsoCodes != nil {
		t.Fatal("codes sent before the centre accepted the cap")
	}
	s.accepts = map[string]bool{CapSeatIsoOK: true} // the other cap
	if x := s.extra(); x.SeatIsoCodes != nil {
		t.Fatal("codes sent for a cap the centre did not accept")
	}
	s.accepts = map[string]bool{CapSeatIsoDegraded: true}
	x := s.extra()
	if len(x.SeatIsoCodes) != 2 || x.SeatIsoCodes[0] != "firewall_off" || x.SeatIsoCodes[1] != "hidepid_off" || !connectivity.ValidSeatIsoCodes(x.SeatIsoCodes) {
		t.Fatalf("codes %v", x.SeatIsoCodes)
	}
	os.WriteFile(filepath.Join(dir, seatIsolationName), []byte(`{"schema_version":1,"at":4900,"result":"ok","codes":[]}`), 0o600)
	s.accepts = map[string]bool{CapSeatIsoOK: true}
	if x := s.extra(); x.SeatIsoCodes != nil {
		t.Fatal("empty codes sent")
	}
}

type rbSyncSender struct{ cfgCalls int }

func (f *rbSyncSender) ExchangeOrders(ctx context.Context, acks []connectivity.OrderAck, cancels []connectivity.OrderCancel) (*connectivity.OrdersReply, error) {
	return nil, errors.New("unexpired access required")
}
func (f *rbSyncSender) ExchangeNodeConfig(ctx context.Context, appliedRev int64, usage []connectivity.SeatUsage, ws *connectivity.SeatWorkspaces) (*connectivity.NodeConfigReply, error) {
	f.cfgCalls++
	return &connectivity.NodeConfigReply{Rev: 1}, nil
}

// The transfer ends the node's own access: orders fail, but the node-config
// exchange (on the kept grant) still runs, or the rebind token never arrives.
func TestOrdersSyncRunsNodeConfigDuringRebindWindow(t *testing.T) {
	e := newRBEnv(t)
	r := e.rebinder(rbFrom)
	dir := filepath.Join(t.TempDir(), "orders")
	os.Mkdir(dir, 0o700)
	f := &rbSyncSender{}
	s := &OrdersSync{Dir: dir, Sender: f, Clock: e.clock, Rebind: r}
	_ = s.Sync(context.Background())
	if f.cfgCalls != 0 {
		t.Fatal("node-config without a kept grant after an orders failure")
	}
	e.keepForeignGrant(r.Creds)
	s.nextTry = 0
	_ = s.Sync(context.Background())
	if f.cfgCalls != 1 {
		t.Fatalf("node-config calls %d, want 1 in the rebind window", f.cfgCalls)
	}
}

// Node 1.0.41: the web's seat gateway findings are reported with the seat
// health codes and make the report degraded; stale or malformed files and
// foreign codes are ignored.
func TestSeatGatewayCodesJoinSeatHealth(t *testing.T) {
	dir, upd := t.TempDir(), t.TempDir()
	now := float64(1_800_000_000)
	s := &OrdersSync{Dir: dir, UpdateDir: upd, Clock: func() float64 { return now }}
	put := func(d, name, body string) {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(upd, "seat-isolation.json", `{"schema_version":1,"at":1800000000,"result":"ok","codes":[]}`)
	if c, codes := s.seatIsolation(); c != CapSeatIsoOK || len(codes) != 0 {
		t.Fatalf("no gateway file: %s %v", c, codes)
	}
	put(dir, "seat-gateway.json", `{"schema_version":1,"generated_at":1800000000,"codes":[]}`)
	if c, codes := s.seatIsolation(); c != CapSeatIsoOK || len(codes) != 0 {
		t.Fatalf("clean: %s %v", c, codes)
	}
	put(dir, "seat-gateway.json", `{"schema_version":1,"generated_at":1800000000,"codes":["seat_gw_profile_base_url","seat_gw_healed","other_code","seat_gw_BAD"]}`)
	c, codes := s.seatIsolation()
	if c != CapSeatIsoDegraded || strings.Join(codes, ",") != "seat_gw_profile_base_url,seat_gw_healed" {
		t.Fatalf("drift: %s %v", c, codes)
	}
	if caps := s.seatIsolationCaps(); len(caps) != 1 || caps[0] != CapSeatIsoDegraded {
		t.Fatalf("caps %v", caps)
	}
	// with a degraded guard report the codes are appended
	put(upd, "seat-isolation.json", `{"schema_version":1,"at":1800000000,"result":"degraded","codes":["firewall_off"]}`)
	if c, codes = s.seatIsolation(); c != CapSeatIsoDegraded || strings.Join(codes, ",") != "firewall_off,seat_gw_profile_base_url,seat_gw_healed" {
		t.Fatalf("both: %s %v", c, codes)
	}
	// no guard report at all (no root self-check): the finding is still reported
	if err := os.Remove(filepath.Join(upd, "seat-isolation.json")); err != nil {
		t.Fatal(err)
	}
	if c, codes = s.seatIsolation(); c != CapSeatIsoDegraded || len(codes) != 2 {
		t.Fatalf("gateway only: %s %v", c, codes)
	}
	// stale file: ignored
	now += 16 * 60
	if c, codes = s.seatIsolation(); c != "" || len(codes) != 0 {
		t.Fatalf("stale: %s %v", c, codes)
	}
}
