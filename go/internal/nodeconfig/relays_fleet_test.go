package nodeconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeBox is a reversible stand-in for the portal settings cipher.
type fakeBox struct{}

func (fakeBox) CipherEncrypt(p []byte) (string, error) {
	return "sealed:" + base64.StdEncoding.EncodeToString(bytes.ToUpper(p)), nil
}
func (fakeBox) CipherDecrypt(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "sealed:"))
}

func fleetWorld(t *testing.T) (*relayWorld, *int64) {
	t.Helper()
	dir := t.TempDir()
	w := newRelayWorld(t, filepath.Join(dir, RelayKeyFile))
	now := testNow
	w.s.Now = func() int64 { return now }
	w.s.RelaySecrets = fakeBox{}
	w.s.RelayReleaseFile = filepath.Join(dir, RelayReleaseFile)
	w.op("relays.create", map[string]any{"id": "r-de-1", "url": "wss://relay-de.openwises.test:8443", "region": "DE", "name": "Frankfurt 1", "provider": "Netcup", "ip_type": "datacenter", "asn": "197540"})
	return w, &now
}

func markUp(t *testing.T, w *relayWorld, id string) {
	t.Helper()
	if _, err := w.db.Exec(`INSERT INTO relay_status(relay_id,ok_at,tried_at) VALUES(?,?,?)`, id, testNow, testNow); err != nil {
		t.Fatal(err)
	}
}

func enrol(t *testing.T, s *Service, code string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	body, _ := json.Marshal(map[string]any{"code": code, "host": ""})
	s.RelayPublic(rec, httptest.NewRequest(http.MethodPost, RelayEnrolPath, bytes.NewReader(body)))
	return rec
}

func TestRelayCreateStartsTestOnly(t *testing.T) {
	w, _ := fleetWorld(t)
	list := w.op("relays.list", map[string]any{})
	rows := list["relays"].([]any)
	r := rows[0].(map[string]any)
	if r["test_only"] != true || r["state"] != "active" || r["run"] != "new" || r["name"] != "Frankfurt 1" || r["asn"] != "AS197540" || r["tls_mode"] != "files" {
		t.Fatalf("new relay %v", r)
	}
	if _, err := w.s.RelayOp("relays.state", map[string]any{"id": "r-de-1", "to": "enable"}, "a"); err == nil {
		t.Fatal("enabled a relay that never answered")
	}
	markUp(t, w, "r-de-1")
	w.op("relays.state", map[string]any{"id": "r-de-1", "to": "enable"})
	r = w.op("relays.detail", map[string]any{"id": "r-de-1"})["relay"].(map[string]any)
	if r["test_only"] != false {
		t.Fatalf("enable keeps test_only: %v", r)
	}
}

func TestRelayEnrolCodeSingleUseAndExpiry(t *testing.T) {
	w, now := fleetWorld(t)
	code := w.op("relays.code", map[string]any{"id": "r-de-1"})["code"].(string)
	// No published binary: 503 and the code is not used up.
	if rec := enrol(t, w.s, code); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "relay_release_unavailable") {
		t.Fatalf("no release: %d %s", rec.Code, rec.Body)
	}
	if err := os.WriteFile(w.s.RelayReleaseFile, []byte(`{"binary_url":"https://openwises.com/downloads/ow-relay/ow-relay-linux-amd64-1","binary_sha256":"`+strings.Repeat("a", 64)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := enrol(t, w.s, code)
	if rec.Code != http.StatusOK {
		t.Fatalf("enrol: %d %s", rec.Code, rec.Body)
	}
	var got map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	pub, _ := w.s.RelayPublicKey()
	if got["relay_id"] != "r-de-1" || got["port"] != float64(8443) || got["centre_pub"] != pub || got["host"] != "relay-de.openwises.test" || got["binary_sha256"] != strings.Repeat("a", 64) {
		t.Fatalf("enrol reply %v", got)
	}
	if rec := enrol(t, w.s, code); rec.Code != http.StatusForbidden {
		t.Fatalf("second use: %d", rec.Code)
	}
	// Expiry: a fresh code is refused after 30 minutes.
	code2 := w.op("relays.code", map[string]any{"id": "r-de-1"})["code"].(string)
	*now += RelayCodeTTL + 1
	if rec := enrol(t, w.s, code2); rec.Code != http.StatusForbidden {
		t.Fatalf("expired code: %d", rec.Code)
	}
	// A new code replaces an older unused one.
	*now = testNow
	a := w.op("relays.code", map[string]any{"id": "r-de-1"})["code"].(string)
	b := w.op("relays.code", map[string]any{"id": "r-de-1"})["code"].(string)
	if enrol(t, w.s, a).Code != http.StatusForbidden || enrol(t, w.s, b).Code != http.StatusOK {
		t.Fatal("older code still valid or newer refused")
	}
	var n int
	_ = w.db.QueryRow(`SELECT COUNT(*) FROM auth_audit WHERE action LIKE 'relay.enrol:r-de-1'`).Scan(&n)
	if n != 2 {
		t.Fatalf("enrol audit rows %d", n)
	}
	// Release endpoint.
	rr := httptest.NewRecorder()
	w.s.RelayPublic(rr, httptest.NewRequest(http.MethodGet, RelayReleasePath, nil))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "ow-relay-linux-amd64-1") {
		t.Fatalf("release %d %s", rr.Code, rr.Body)
	}
	rr = httptest.NewRecorder()
	w.s.RelayPublic(rr, httptest.NewRequest(http.MethodGet, RelayInstallPath, nil))
	if rr.Code != 200 || !strings.HasPrefix(rr.Body.String(), "#!/bin/sh") {
		t.Fatalf("install.sh %d", rr.Code)
	}
}

// The served install.sh is the repo's deploy/ow-relay/install.sh once that
// lands on main (PR #119); until then the embedded copy is the source.
func TestRelayInstallScriptMatchesRepo(t *testing.T) {
	repo, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "ow-relay", "install.sh"))
	if err != nil {
		t.Skip("deploy/ow-relay/install.sh not on this branch yet")
	}
	if !bytes.Equal(repo, relayInstallScript) {
		t.Fatal("go/internal/nodeconfig/relay_install.sh differs from deploy/ow-relay/install.sh; copy it")
	}
}

func TestRelayOverrideHonouredInLegs(t *testing.T) {
	w, _ := fleetWorld(t)
	caps := []string{CapRelayLegs}
	markUp(t, w, "r-de-1")
	w.op("relays.state", map[string]any{"id": "r-de-1", "to": "enable"})
	w.op("relays.create", map[string]any{"id": "r-sg-1", "url": "wss://relay-sg.openwises.test", "region": "SG"})
	legIDs := func(inst string) string {
		var ids []string
		for _, l := range w.exchange(inst, 0, caps)["relays"].([]any) {
			ids = append(ids, l.(map[string]any)["id"].(string))
		}
		return strings.Join(ids, ",")
	}
	if got := legIDs("inst-a"); got != "" {
		t.Fatalf("auto, not pilot: %q", got)
	}
	// force: the forced relay even though test_only and not a pilot node.
	w.op("relays.override", map[string]any{"instance_id": "inst-a", "mode": "force", "relay": "r-sg-1"})
	if got := legIDs("inst-a"); got != "r-sg-1" {
		t.Fatalf("force: %q", got)
	}
	// never beats pilot and default_all.
	w.op("relays.settings", map[string]any{"action": "default_all", "value": true})
	w.op("relays.settings", map[string]any{"action": "pilot_add", "instance_id": "inst-b"})
	w.op("relays.override", map[string]any{"instance_id": "inst-b", "mode": "never"})
	if got := legIDs("inst-b"); got != "" {
		t.Fatalf("never: %q", got)
	}
	// auto: back to the rule (default_all, real owner: r-de-1 only).
	w.op("relays.override", map[string]any{"instance_id": "inst-b", "mode": "auto"})
	if got := legIDs("inst-b"); got != "r-de-1" {
		t.Fatalf("auto: %q", got)
	}
	// A disabled forced relay gives no legs.
	w.op("relays.state", map[string]any{"id": "r-sg-1", "to": "disable"})
	if got := legIDs("inst-a"); got != "" {
		t.Fatalf("forced but disabled: %q", got)
	}
	if _, err := w.s.RelayOp("relays.override", map[string]any{"instance_id": "inst-a", "mode": "force", "relay": "r-none"}, "operator:test"); err == nil {
		t.Fatal("force to an unknown relay accepted")
	}
	st := w.op("relays.list", map[string]any{})["settings"].(map[string]any)
	if ov := st["overrides"].([]any); len(ov) != 1 || ov[0].(map[string]any)["instance_id"] != "inst-a" {
		t.Fatalf("overrides %v", st["overrides"])
	}
}

func TestRelaySecretNeverReturned(t *testing.T) {
	w, _ := fleetWorld(t)
	const pw = "hunter2-very-secret-pw"
	w.op("relays.secret", map[string]any{"id": "r-de-1", "kind": "password", "value": pw, "user": "deploy", "port": float64(2222)})
	var sealed string
	_ = w.db.QueryRow(`SELECT ssh_secret FROM relay_meta WHERE id='r-de-1'`).Scan(&sealed)
	if sealed == "" || strings.Contains(sealed, pw) {
		t.Fatalf("stored in the clear: %q", sealed)
	}
	for _, op := range []string{"relays.list", "relays.detail"} {
		p := map[string]any{}
		if op == "relays.detail" {
			p["id"] = "r-de-1"
		}
		raw := string(mustJSON(t, w.op(op, p)))
		if strings.Contains(raw, pw) || strings.Contains(raw, sealed) || strings.Contains(raw, "sealed:") {
			t.Fatalf("%s leaks the secret: %s", op, raw)
		}
		if !strings.Contains(raw, `"set":true`) || !strings.Contains(raw, `"user":"deploy"`) {
			t.Fatalf("%s misses the ssh summary: %s", op, raw)
		}
	}
	var audit string
	_ = w.db.QueryRow(`SELECT action FROM auth_audit WHERE action LIKE 'relay.secret_set:%'`).Scan(&audit)
	if audit != "relay.secret_set:r-de-1:password" {
		t.Fatalf("audit %q", audit)
	}
	w.op("relays.secret", map[string]any{"id": "r-de-1", "clear": true})
	_ = w.db.QueryRow(`SELECT ssh_secret FROM relay_meta WHERE id='r-de-1'`).Scan(&sealed)
	if sealed != "" {
		t.Fatal("clear kept the secret")
	}
	if _, err := w.s.RelayOp("relays.secret", map[string]any{"id": "r-de-1", "kind": "key", "value": "not a key"}, "a"); err == nil {
		t.Fatal("bad key accepted")
	}
}

// fakeRelay is a TLS relay admin API checking the admin ticket.
func fakeRelay(t *testing.T, w *relayWorld, draining *bool, active int) *http.Client {
	t.Helper()
	pubB64, _ := w.s.RelayPublicKey()
	pub, _ := base64.StdEncoding.DecodeString(pubB64)
	check := func(r *http.Request, scope string) bool {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "OW-Relay ")
		body, sig, _ := strings.Cut(tok, ".")
		b, _ := base64.RawURLEncoding.DecodeString(body)
		s, _ := base64.RawURLEncoding.DecodeString(sig)
		var tk struct {
			Relay, Scope string
			Exp          int64
		}
		_ = json.Unmarshal(b, &tk)
		return ed25519.Verify(pub, b, s) && tk.Relay == "r-de-1" && tk.Scope == scope
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/stats":
			if !check(r, "stats") {
				rw.WriteHeader(403)
				return
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"relay": "r-de-1", "version": "0.2.0", "uptime_s": 99, "draining": *draining,
				"sessions": map[string]any{"active": active, "today": 7, "total": 70}, "bytes": map[string]any{"in": 1000, "out": 2000},
				"nodes":  []any{map[string]any{"node": "inst-a", "idle_legs": 2, "active_sessions": active}},
				"proc":   map[string]any{"cpu_seconds": 1.5, "rss_bytes": 12 << 20, "goroutines": 9, "max_sessions": 40},
				"events": []any{map[string]any{"at": testNow, "kind": "start", "detail": "ok"}}})
		case "/admin/drain":
			if !check(r, "drain") {
				rw.WriteHeader(403)
				return
			}
			var b struct{ On bool }
			_ = json.NewDecoder(r.Body).Decode(&b)
			*draining = b.On
			_ = json.NewEncoder(rw).Encode(map[string]any{"draining": b.On, "active": active})
		}
	}))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, addr)
		}}}
}

func TestRelayStatsDrainDelete(t *testing.T) {
	w, now := fleetWorld(t)
	draining := false
	active := 1
	w.s.RelayHTTP = fakeRelay(t, w, &draining, active)
	if n, err := w.s.RelayPollPass(context.Background()); err != nil || n != 1 {
		t.Fatalf("poll %d %v", n, err)
	}
	*now += 300
	w.s.RelayPollPass(context.Background())
	d := w.op("relays.detail", map[string]any{"id": "r-de-1"})
	r := d["relay"].(map[string]any)
	st := r["stats"].(map[string]any)
	if r["run"] != "running" || st["idle_legs"] != int64(2) || st["version"] != "0.2.0" || len(d["series"].([]any)) == 0 {
		t.Fatalf("detail %v", d)
	}
	// Delete refused while running with a session.
	if _, err := w.s.RelayOp("relays.delete", map[string]any{"id": "r-de-1"}, "a"); err == nil {
		t.Fatal("deleted a live relay")
	}
	if got := w.op("relays.drain", map[string]any{"id": "r-de-1", "on": true}); got["draining"] != true {
		t.Fatalf("drain %v", got)
	}
	if _, err := w.s.RelayOp("relays.delete", map[string]any{"id": "r-de-1"}, "a"); err == nil {
		t.Fatal("deleted a draining relay with a session")
	}
	w.s.RelayHTTP = fakeRelay(t, w, &draining, 0)
	if got := w.op("relays.delete", map[string]any{"id": "r-de-1"}); got["deleted"] != true {
		t.Fatalf("delete %v", got)
	}
	var n int
	_ = w.db.QueryRow(`SELECT COUNT(*) FROM relay_samples`).Scan(&n)
	if n != 0 {
		t.Fatal("samples kept after delete")
	}
	_ = w.db.QueryRow(`SELECT COUNT(*) FROM auth_audit WHERE action IN ('relay.drain:r-de-1:true:ok','relay.delete:r-de-1')`).Scan(&n)
	if n != 2 {
		t.Fatalf("audit rows %d", n)
	}
}

func TestRelayFindAndImpact(t *testing.T) {
	w, _ := fleetWorld(t)
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS node_numbers(instance_id TEXT PRIMARY KEY,node_no INTEGER NOT NULL UNIQUE,assigned_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS instance_connector_delivery(instance_id TEXT PRIMARY KEY,hostname TEXT)`,
		`CREATE TABLE IF NOT EXISTS partner_sites(domain TEXT PRIMARY KEY,city TEXT,city_en TEXT,country TEXT)`,
		`CREATE TABLE IF NOT EXISTS seat_subscriptions(id TEXT,instance_id TEXT,revoked_at INTEGER,status TEXT)`,
		`INSERT INTO node_numbers VALUES('inst-a',3,1),('inst-b',12,1)`,
		`INSERT INTO instance_connector_delivery VALUES('inst-b','n12.openwises.net')`,
		`INSERT INTO partner_sites VALUES('n12.openwises.net','河内','Hanoi','VN')`,
		`INSERT INTO node_caps VALUES('inst-a','relay_legs',1),('inst-b','relay_legs,update_check',1),('inst-c','update_check',1)`,
		`INSERT INTO seat_subscriptions VALUES('s1','inst-a',0,'active'),('s2','inst-a',0,'active'),('s3','inst-b',0,'canceled')`,
	} {
		if _, err := w.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for q, want := range map[string]string{"#12": "inst-b", "3": "inst-a", "hanoi": "inst-b", "河内": "inst-b", "inst-a": "inst-a"} {
		ids := w.op("relays.find", map[string]any{"q": q})["ids"].([]any)
		if len(ids) == 0 || ids[0] != want {
			t.Fatalf("find %q: %v", q, ids)
		}
	}
	got := w.op("relays.impact", map[string]any{})
	if got["nodes"] != int64(2) || got["sessions"] != int64(2) {
		t.Fatalf("impact %v", got)
	}
	w.op("relays.override", map[string]any{"instance_id": "inst-a", "mode": "never"})
	if got := w.op("relays.impact", map[string]any{}); got["nodes"] != int64(1) || got["sessions"] != int64(0) {
		t.Fatalf("impact after never %v", got)
	}
}

func TestRelayPublicAddrOnly(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "::1", "fd00::1"} {
		if relayPublicAddr(net.ParseIP(s)) {
			t.Fatalf("%s accepted", s)
		}
	}
	if !relayPublicAddr(net.ParseIP("203.0.113.9")) {
		t.Fatal("public address refused")
	}
}
