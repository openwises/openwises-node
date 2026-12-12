package instanceweb

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Node 1.0.35: the gateway block in a seat's ~/.profile (Desktop native chat
// reads it) is written by the root ops worker. The web never runs as root,
// so its own profile writer always failed closed and main-site (u_mk_*)
// seats never got the block. Provisioning and key refresh now send the
// worker's "gateway-env" action with the key and the gateway URL on stdin
// (never argv, never logged).
func TestWorkerWritesGatewayEnv(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	if _, err := a.Store.DB.Exec("INSERT INTO users(username,email,status,created_at) VALUES('mk_aaaaaaaaaaaa','m@example.com','active',1)"); err != nil {
		t.Fatal(err)
	}
	a.Settings.GatewayPublicURL = "https://gw.node.example"
	w, rec := fakeWorker(t, "ok")
	h := wireWorkerUsrHost{usrHostOps: a.usrHost(), a: a, w: w}
	secret := "sk-" + strings.Repeat("Ab1", 12)
	if err := h.WriteGatewayEnv(context.Background(), "mk_aaaaaaaaaaaa", secret); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(rec)
	lines := strings.SplitN(string(got), "\n", 2)
	if strings.Contains(lines[0], secret) {
		t.Fatal("key on the worker command line")
	}
	var frame map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &frame); err != nil {
		t.Fatal(err)
	}
	if frame["action"] != "gateway-env" || frame["username"] != "mk_aaaaaaaaaaaa" || frame["gateway_key"] != secret ||
		frame["base_url"] != "https://gw.node.example" || frame["public_key"] != nil {
		t.Fatalf("frame %v", frame)
	}
}

// Node 1.0.41 (P0 2026-12-11): a node with an in-machine workspace gateway
// gives seats THAT address in ~/.profile, never the public node URL (seats
// made on 1.0.35-1.0.40 got the public URL and 403 on /v1/models). One
// source for both seat files: gatewaybaseurl.SeatBase.
func TestWorkerGatewayEnvUsesInMachineAddress(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	if _, err := a.Store.DB.Exec("INSERT INTO users(username,email,status,created_at) VALUES('mk_aaaaaaaaaaaa','m@example.com','active',1)"); err != nil {
		t.Fatal(err)
	}
	a.Settings.GatewayPublicURL = "https://ows0123456789abcdef.node.example"
	a.Settings.WorkspaceGatewayURL = "http://127.0.0.1:3427"
	w, rec := fakeWorker(t, "ok")
	h := wireWorkerUsrHost{usrHostOps: a.usrHost(), a: a, w: w}
	if err := h.WriteGatewayEnv(context.Background(), "mk_aaaaaaaaaaaa", "sk-"+strings.Repeat("Ab1", 12)); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(rec)
	var frame map[string]any
	if err := json.Unmarshal([]byte(strings.SplitN(string(got), "\n", 2)[1]), &frame); err != nil {
		t.Fatal(err)
	}
	if frame["base_url"] != "http://127.0.0.1:3427" {
		t.Fatalf("base_url %v", frame["base_url"])
	}
	// an unusable workspace setting never falls back to the public URL
	a.Settings.WorkspaceGatewayURL = "https://public.example"
	if a.seatGatewayBase() != "" {
		t.Fatalf("base %q", a.seatGatewayBase())
	}
}

// The heal pass: a finding is audited once, the web re-delivers what the
// worker could not fix, the finding is kept for the centre report and is
// marked healed by the next clean pass.
func TestGatewayHealPass(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	if _, err := a.Store.DB.Exec("INSERT INTO users(username,email,status,created_at) VALUES('mk_aaaaaaaaaaaa','m@example.com','active',1),('mk_bbbbbbbbbbbb','n@example.com','suspended',1)"); err != nil {
		t.Fatal(err)
	}
	var uid int64
	if err := a.Store.DB.QueryRow("SELECT id FROM users WHERE username='mk_aaaaaaaaaaaa'").Scan(&uid); err != nil {
		t.Fatal(err)
	}
	a.Settings.GatewayPublicURL = "https://ows0123456789abcdef.node.example"
	a.Settings.WorkspaceGatewayURL = "http://127.0.0.1:3427"
	// only this account has a system user: the others are never asked
	a.LookupHome = func(name string) (string, bool) { return "/home/" + name, strings.HasSuffix(name, "mk_aaaaaaaaaaaa") }
	ctx := context.Background()
	answer := `{"UserID":1,"Present":true,"Codes":["profile_base_url"],"Healed":["profile_base_url"],"ModelsStatus":200,"Probed":true}`
	var calls []string
	run := func(_ context.Context, id int64, username, base string, probe bool) (json.RawMessage, error) {
		calls = append(calls, username+" "+base+" "+map[bool]string{true: "probe", false: "noprobe"}[probe])
		return json.RawMessage(answer), nil
	}
	var logs []string
	logf := func(s string) { logs = append(logs, s) }
	a.gatewayHealPass(ctx, run, logf)
	if len(calls) != 1 || calls[0] != "mk_aaaaaaaaaaaa http://127.0.0.1:3427 probe" {
		t.Fatalf("calls %v", calls)
	}
	h, ok := a.seatGatewayHealth(ctx, uid, a.nowUnix())
	if !ok || h.Healed || len(h.Codes) != 1 || h.Codes[0] != "profile_base_url" {
		t.Fatalf("health %+v %v", h, ok)
	}
	if acts := auditActions(t, a, "mk_aaaaaaaaaaaa"); len(acts) == 0 || acts[len(acts)-1] != "seat.gateway_drift" {
		t.Fatalf("audit %v", acts)
	}
	// same finding again: no second audit line; a finding forces the probe
	a.gatewayHealPass(ctx, run, logf)
	n := 0
	for _, x := range auditActions(t, a, "mk_aaaaaaaaaaaa") {
		if x == "seat.gateway_drift" {
			n++
		}
	}
	if n != 1 || !strings.HasSuffix(calls[1], " probe") {
		t.Fatalf("drift audits %d calls %v", n, calls)
	}
	// clean pass: healed, kept for the report
	answer = `{"UserID":1,"Present":true,"ModelsStatus":200,"Probed":true}`
	a.gatewayHealPass(ctx, run, logf)
	h, ok = a.seatGatewayHealth(ctx, uid, a.nowUnix())
	if !ok || !h.Healed {
		t.Fatalf("health after heal %+v %v", h, ok)
	}
	if acts := auditActions(t, a, "mk_aaaaaaaaaaaa"); acts[len(acts)-1] != "seat.gateway_healed" {
		t.Fatalf("audit %v", acts)
	}
	// clean and recently probed: no probe
	a.gatewayHealPass(ctx, run, logf)
	if !strings.HasSuffix(calls[len(calls)-1], " noprobe") {
		t.Fatalf("calls %v", calls)
	}
	for _, l := range logs {
		if strings.Contains(l, "sk-") {
			t.Fatalf("key in log: %s", l)
		}
	}
	// what the worker cannot fix: the web re-delivers settings once per window
	rec := &healHost{usrHostOps: a.usrHost()}
	UsrSetHostOps(a, rec)
	answer = `{"UserID":1,"Present":true,"Codes":["models_not_200","settings_base_url"],"ModelsStatus":403,"Probed":true}`
	a.gatewayHealPass(ctx, run, logf)
	a.gatewayHealPass(ctx, run, logf)
	if rec.settings != 1 {
		t.Fatalf("settings rewrites %d (block %d)", rec.settings, rec.block)
	}
	h, _ = a.seatGatewayHealth(ctx, uid, a.nowUnix())
	if h.Healed || h.Status != 403 {
		t.Fatalf("health %+v", h)
	}
}

type healHost struct {
	usrHostOps
	block, settings int
}

func (h *healHost) WriteGatewayEnv(context.Context, string, string) error { h.block++; return nil }
func (h *healHost) ConfigureGateway(context.Context, int64, string) error { h.settings++; return nil }

// The hand-off file for the agent: codes only (no seat, address or key);
// a finding not healed yet is listed by code, a healed one for an hour.
func TestSeatGatewayReportFile(t *testing.T) {
	a := deskOpenApp(t, "desk_on", false)
	if _, err := a.Store.DB.Exec("INSERT INTO users(username,email,status,created_at) VALUES('mk_aaaaaaaaaaaa','m@example.com','active',1)"); err != nil {
		t.Fatal(err)
	}
	var uid int64
	if err := a.Store.DB.QueryRow("SELECT id FROM users WHERE username='mk_aaaaaaaaaaaa'").Scan(&uid); err != nil {
		t.Fatal(err)
	}
	a.PlatformOrdersDir = t.TempDir()
	ctx := context.Background()
	read := func() string {
		if err := a.WriteSeatGatewayReport(ctx); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(a.PlatformOrdersDir, "seat-gateway.json"))
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			SchemaVersion int      `json:"schema_version"`
			GeneratedAt   int64    `json:"generated_at"`
			Codes         []string `json:"codes"`
		}
		if json.Unmarshal(raw, &d) != nil || d.SchemaVersion != 1 || d.GeneratedAt != a.nowUnix() || strings.Contains(string(raw), "mk_") {
			t.Fatalf("file %s", raw)
		}
		return strings.Join(d.Codes, ",")
	}
	if got := read(); got != "" {
		t.Fatalf("clean: %q", got)
	}
	now := a.nowUnix()
	a.seatGatewayHealthSet(ctx, uid, []string{"profile_base_url", "models_not_200"}, 403, now)
	if got := read(); got != "seat_gw_models_not_200,seat_gw_profile_base_url" {
		t.Fatalf("drift: %q", got)
	}
	a.seatGatewayHealthSet(ctx, uid, nil, 0, now)
	if got := read(); got != "seat_gw_healed" {
		t.Fatalf("healed: %q", got)
	}
	h, _ := a.seatGatewayHealth(ctx, uid, now)
	h.HealedAt = now - seatGatewayHealedReport - 1
	b, _ := json.Marshal(h)
	if err := a.Store.KVSet(ctx, SeatGatewayHealthKey(uid), string(b), now); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != "" {
		t.Fatalf("healed over an hour ago: %q", got)
	}
}
