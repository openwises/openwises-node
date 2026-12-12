package nodeconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/identity"
	"openwises/platform/internal/relay"
)

type relayWorld struct {
	t     *testing.T
	db    *sql.DB
	s     *Service
	store *identity.Store
}

func newRelayWorld(t *testing.T, keyPath string) *relayWorld {
	t.Helper()
	path := t.TempDir() + "/rl.db"
	factory := func() (*sql.DB, error) { return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)") }
	db, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	table := BuiltinRates()
	s := &Service{DB: db, Now: func() int64 { return testNow }, Origin: "https://openwises.com", Official: func() *RateTable { return table }, RelayKeyPath: keyPath}
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS license_authority_bindings(instance_id TEXT PRIMARY KEY,owner_id TEXT,order_id TEXT,license_id TEXT,revision INTEGER,entitlement_end INTEGER,status TEXT)`,
		`CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY,email TEXT)`,
		`CREATE TABLE IF NOT EXISTS auth_audit(actor TEXT,action TEXT,at INTEGER)`,
		`INSERT INTO accounts VALUES('own-real','kris@openwises.test'),('own-test','smoke-relay@example.com')`,
		`INSERT INTO license_authority_bindings VALUES('inst-a','own-real','o','l',1,1900086400,'active'),('inst-b','own-real','o','l',1,1900086400,'active'),('inst-t','own-test','o','l',1,1900086400,'active')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	store, err := identity.NewStore(identity.StoreConfig{DB: factory, Now: func() int64 { return testNow },
		LoadAccount: func(c *identity.Conn, uid any) (*identity.Account, error) { return nil, nil },
		Audit:       func(c *identity.Conn, kind, device string, userID any) error { return nil },
		Origin:      "https://openwises.com", SiteID: "a2fdd6c4-455f-4bb4-8c50-e4e6cee2adc5", RateKey: []byte("synthetic-rate-key-only-32-bytes!!"), Profile: identity.InstanceProfile})
	if err != nil {
		t.Fatal(err)
	}
	return &relayWorld{t: t, db: db, s: s, store: store}
}

func (w *relayWorld) exchange(inst string, applied int64, caps []string) map[string]any {
	w.t.Helper()
	var out map[string]any
	if err := w.store.WithConn(func(c *identity.Conn) error {
		var e error
		out, e = w.s.Exchange(c, &Request{InstanceID: inst, AppliedRev: applied, Caps: caps}, testNow)
		return e
	}); err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *relayWorld) op(op string, payload map[string]any) map[string]any {
	w.t.Helper()
	res, err := w.s.RelayOp(op, payload, "operator:test")
	if err != nil {
		w.t.Fatalf("%s %v: %v", op, payload, err)
	}
	return res
}

func replyKeys(m map[string]any) string {
	keys := []string{}
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Without relay_legs in the request caps the reply is exactly {config,
// rev} and byte-identical whether or not relays are configured for the
// node (agents <= 1.0.14 check the reply keys exactly).
func TestRelayReplyUnchangedWithoutCap(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), RelayKeyFile)
	wOff := newRelayWorld(t, "")
	wOn := newRelayWorld(t, keyPath)
	wOn.op("relays.save", map[string]any{"id": "r-de-1", "url": "wss://relay-de.openwises.com:8443", "region": "DE", "state": "active"})
	wOn.op("relays.settings", map[string]any{"action": "default_all", "value": true})
	for _, caps := range [][]string{nil, {CapUpdateCheck}} {
		for _, applied := range []int64{0, 1} {
			a := wOff.exchange("inst-a", applied, caps)
			b := wOn.exchange("inst-a", applied, caps)
			if replyKeys(a) != "config,rev" || replyKeys(b) != "config,rev" {
				t.Fatalf("caps %v: reply keys %s / %s", caps, replyKeys(a), replyKeys(b))
			}
			// The SSO secret differs per database; compare with it masked.
			ja, jb := mustJSON(t, a), mustJSON(t, b)
			if sa, sb := ssoOf(a), ssoOf(b); sa != "" {
				ja, jb = bytes.ReplaceAll(ja, []byte(sa), []byte("X")), bytes.ReplaceAll(jb, []byte(sb), []byte("X"))
			}
			if !bytes.Equal(ja, jb) {
				t.Fatalf("caps %v: reply differs:\n%s\n%s", caps, ja, jb)
			}
		}
	}
	if _, err := os.Stat(keyPath); err == nil {
		t.Fatal("key created without any relay_legs node")
	}
}

func ssoOf(m map[string]any) string {
	cfg, _ := m["config"].(map[string]any)
	if cfg == nil {
		return ""
	}
	sso, _ := cfg["admin_sso"].(map[string]any)
	s, _ := sso["secret"].(string)
	return s
}

func TestRelayLegsForEligibleNodes(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, RelayKeyFile)
	w := newRelayWorld(t, keyPath)
	caps := []string{CapUpdateCheck, CapRelayLegs}

	// relay_legs but no relays / not eligible: empty list + accepts.
	r := w.exchange("inst-a", 0, caps)
	if replyKeys(r) != "accepts,config,relays,rev" || len(r["relays"].([]any)) != 0 || fmt.Sprint(r["accepts"]) != "[relay_legs]" {
		t.Fatalf("not eligible: %v", r)
	}
	if _, err := os.Stat(keyPath); err == nil {
		t.Fatal("key created before any ticket")
	}
	w.op("relays.save", map[string]any{"id": "r-de-1", "url": "wss://relay-de.openwises.com:8443", "region": "DE", "state": "active", "test_only": false})
	w.op("relays.save", map[string]any{"id": "r-zz-test", "url": "wss://relay-test.openwises.com", "region": "ZZ", "state": "active", "test_only": true})
	w.op("relays.save", map[string]any{"id": "r-off", "url": "wss://relay-off.openwises.com", "region": "DE", "state": "disabled"})
	if r := w.exchange("inst-a", 0, caps); len(r["relays"].([]any)) != 0 {
		t.Fatalf("no pilot, default off: %v", r["relays"])
	}
	w.op("relays.settings", map[string]any{"action": "pilot_add", "instance_id": "inst-a"})
	r = w.exchange("inst-a", 1, caps)
	legs := r["relays"].([]any)
	if len(legs) != 1 {
		t.Fatalf("pilot node: %v", legs)
	}
	leg := legs[0].(map[string]any)
	if replyKeys(leg) != "id,ticket,url" || leg["id"] != "r-de-1" || leg["url"] != "wss://relay-de.openwises.com:8443/leg" {
		t.Fatalf("leg %v", leg)
	}
	// Ticket: verifies with the published public key, exp <= 2 h.
	pubB64, err := w.s.RelayPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(pubB64)
	now := time.Unix(testNow, 0)
	v := relay.Ed25519Verifier{Pub: ed25519.PublicKey(pub)}
	tok := leg["ticket"].(string)
	if err := relay.VerifyTicket(v, tok, "inst-a", "r-de-1", now); err != nil {
		t.Fatalf("ticket: %v", err)
	}
	if relay.VerifyTicket(v, tok, "inst-b", "r-de-1", now) == nil || relay.VerifyTicket(v, tok, "inst-a", "r-x", now) == nil {
		t.Fatal("ticket accepted for another node/relay")
	}
	if relay.VerifyTicket(v, tok, "inst-a", "r-de-1", now.Add(RelayTicketTTL+time.Second)) == nil {
		t.Fatal("ticket outlives its ttl")
	}
	body, _ := base64.RawURLEncoding.DecodeString(strings.SplitN(tok, ".", 2)[0])
	var tk map[string]any
	if json.Unmarshal(body, &tk) != nil || replyKeys(tk) != "exp,node,relay" || int64(tk["exp"].(float64))-testNow > int64(2*time.Hour/time.Second) {
		t.Fatalf("ticket body %s", body)
	}
	// The key file is private, base64 of the seed, and stable.
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", fi, err)
	}
	s2 := &Service{DB: w.db, Now: w.s.Now, RelayKeyPath: keyPath}
	relayKeyMu.Lock()
	delete(relayKeyCache, keyPath)
	relayKeyMu.Unlock()
	if p2, _ := s2.RelayPublicKey(); p2 != pubB64 {
		t.Fatal("key not stable across loads")
	}
	// Relays come on every exchange, also without a revision change.
	if r := w.exchange("inst-a", r["rev"].(int64), caps); r["config"] != nil || len(r["relays"].([]any)) != 1 {
		t.Fatalf("steady state: %v", r)
	}
	// The same node without the cap: old reply shape.
	if r := w.exchange("inst-a", 0, []string{CapUpdateCheck}); replyKeys(r) != "config,rev" {
		t.Fatalf("no cap: %v", replyKeys(r))
	}
	// Opt-out wins over pilot and default_all.
	w.op("relays.settings", map[string]any{"action": "default_all", "value": true})
	if r := w.exchange("inst-b", 0, caps); len(r["relays"].([]any)) != 1 {
		t.Fatal("default_all")
	}
	w.op("relays.settings", map[string]any{"action": "opt_out_add", "instance_id": "inst-a"})
	if r := w.exchange("inst-a", 0, caps); len(r["relays"].([]any)) != 0 {
		t.Fatal("opted out node got relays")
	}
	w.op("relays.settings", map[string]any{"action": "opt_out_remove", "instance_id": "inst-a"})
	if r := w.exchange("inst-a", 0, caps); len(r["relays"].([]any)) != 1 {
		t.Fatal("opt-out removal")
	}
	// test_only relays only to test-account nodes.
	if r := w.exchange("inst-t", 0, caps); len(r["relays"].([]any)) != 2 {
		t.Fatalf("test node: %v", r["relays"])
	}
	// At most 8.
	for i := 0; i < 10; i++ {
		w.op("relays.save", map[string]any{"id": fmt.Sprintf("r-x%02d", i), "url": fmt.Sprintf("wss://r%d.openwises.com", i), "region": "NL", "state": "active"})
	}
	if r := w.exchange("inst-a", 0, caps); len(r["relays"].([]any)) != MaxRelays {
		t.Fatalf("max: %d", len(r["relays"].([]any)))
	}
	// Desktop view: eligible + node reported relay_legs.
	list, err := w.s.NodeRelays("inst-a")
	if err != nil || len(list) != MaxRelays || list[0].URL != "wss://relay-de.openwises.com:8443" {
		t.Fatalf("node relays %v %v", list, err)
	}
	w.exchange("inst-b", 0, []string{CapUpdateCheck}) // caps now without relay_legs
	if list, err := w.s.NodeRelays("inst-b"); err != nil || len(list) != 0 {
		t.Fatalf("node without cap: %v %v", list, err)
	}
	if list, err := w.s.NodeRelays("inst-never"); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("unknown node: %v %v", list, err)
	}
	// Changes are audited.
	var n int
	_ = w.db.QueryRow(`SELECT count(*) FROM auth_audit WHERE actor='operator:test' AND action LIKE 'relay.%'`).Scan(&n)
	if n != 17 {
		t.Fatalf("audit rows %d", n)
	}
}

// No key path (or an unusable key file) means empty relays, never a
// failed exchange.
func TestRelayNoKeyNoLegs(t *testing.T) {
	w := newRelayWorld(t, "")
	w.op("relays.save", map[string]any{"id": "r-de-1", "url": "wss://relay-de.openwises.com:8443", "region": "DE", "state": "active"})
	w.op("relays.settings", map[string]any{"action": "default_all", "value": true})
	if r := w.exchange("inst-a", 0, []string{CapRelayLegs}); len(r["relays"].([]any)) != 0 {
		t.Fatal("legs without key")
	}
	if _, err := w.s.RelayOp("pubkey", map[string]any{}, "operator:test"); !errors.Is(err, ErrRelayKey) {
		t.Fatalf("pubkey without key: %v", err)
	}
	bad := filepath.Join(t.TempDir(), RelayKeyFile)
	if err := os.WriteFile(bad, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w.s.RelayKeyPath = bad
	if _, err := w.s.RelayKey(); err == nil {
		t.Fatal("world-readable key accepted")
	}
}

func TestRelayOpValidation(t *testing.T) {
	w := newRelayWorld(t, "")
	ok := map[string]any{"id": "r-de-1", "url": "wss://relay-de.openwises.com:8443", "region": "DE", "state": "active"}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range ok {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	bad := []struct {
		op string
		p  map[string]any
	}{
		{"save", with("id", "de-1")}, {"save", with("id", "r-DE")}, {"save", with("id", "r-"+strings.Repeat("a", 31))},
		{"save", with("url", "https://relay-de.openwises.com")}, {"save", with("url", "wss://relay-de.openwises.com/leg")},
		{"save", with("url", "wss://u@relay-de.openwises.com")}, {"save", with("url", "wss://relay-de.openwises.com?x=1")},
		{"save", with("url", "wss://1.2.3.4:99999")}, {"save", with("url", "wss://localhost")}, {"save", with("url", "wss://relay-de.openwises.com:")},
		{"save", with("region", "de")}, {"save", with("region", "DEU")}, {"save", with("state", "on")},
		{"save", with("test_only", "1")}, {"save", with("extra", "x")}, {"save", with("id", nil)},
		{"list", map[string]any{"x": 1}}, {"pubkey", map[string]any{"x": 1}}, {"nope", map[string]any{}},
		{"settings", map[string]any{"action": "default_all", "value": "true"}},
		{"settings", map[string]any{"action": "pilot_add", "instance_id": "Bad ID"}},
		{"settings", map[string]any{"action": "pilot_add", "instance_id": "global"}},
		{"settings", map[string]any{"action": "pilot_add"}},
		{"settings", map[string]any{"action": "boom", "instance_id": "inst-a"}},
		{"settings", map[string]any{"action": "get", "x": 1}},
	}
	for _, c := range bad {
		if _, err := w.s.RelayOp(c.op, c.p, "operator:test"); !errors.Is(err, ErrRelayRequest) {
			t.Fatalf("%s %v accepted: %v", c.op, c.p, err)
		}
	}
	res := w.op("relays.save", with("url", "wss://Relay-DE.openwises.com:8443/"))
	if res["relay"].(map[string]any)["url"] != "wss://relay-de.openwises.com:8443" {
		t.Fatalf("canonical url %v", res)
	}
	w.op("relays.settings", map[string]any{"action": "pilot_add", "instance_id": "b11d4ebe-ef24-48e0-8c3b-bff7a53ee174"})
	st := w.op("relays.settings", map[string]any{"action": "get"})["settings"].(map[string]any)
	if st["default_all"] != false || fmt.Sprint(st["pilot"]) != "[b11d4ebe-ef24-48e0-8c3b-bff7a53ee174]" || len(st["opt_out"].([]any)) != 0 {
		t.Fatalf("settings %v", st)
	}
	l := w.op("relays.list", map[string]any{})
	if len(l["relays"].([]any)) != 1 || l["settings"] == nil {
		t.Fatalf("list %v", l)
	}
	// The channel manager refuses an unauthenticated actor.
	m := RelayManager{S: w.s, Authorize: func(context.Context, string) error { return errors.New("no") }}
	if _, err := m.Perform(context.Background(), "relays.list", map[string]any{}, "a"); err == nil {
		t.Fatal("unauthorised manager call")
	}
	if !m.UsesAccountsDB(w.db) || m.UsesAccountsDB(nil) {
		t.Fatal("UsesAccountsDB")
	}
}
