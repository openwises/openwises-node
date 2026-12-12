package directory

import (
	"strings"
	"testing"

	"openwises/platform/internal/licensing"
)

// TestSeatCatalogParity mirrors website/test_seat_catalog.py
// CatalogTests (main 8c3ebe9) case for case.
func TestSeatCatalogParity(t *testing.T) {
	for _, tc := range []struct {
		provider, raw, want string
		ok                  bool
	}{
		{"claude", "Pro", "claude-pro", true},
		{"codex", "pro", "codex-pro", true},
		{"claude", "chatgpt_pro", "", false},
		{"claude", "Claude Max", "claude-max-5x", true},
		{"codex", "ChatGPT Plus", "codex-plus", true},
		{"claude", "claude-max-20x", "claude-ultra", true},
		{"claude", "Ultra", "claude-ultra", true},
		{"api", "pro", "", false},
	} {
		if key, ok := TierKey(tc.provider, tc.raw); ok != tc.ok || key != tc.want {
			t.Errorf("TierKey(%q,%q) = %q,%v want %q,%v", tc.provider, tc.raw, key, ok, tc.want, tc.ok)
		}
	}
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	if cap, ok := d.CapForAccounts([]UpstreamAccount{{Provider: "claude", Plan: "max_20x", Detected: true}}); cap != 8 || !ok {
		t.Errorf("cap = %d %v, want 8 true", cap, ok)
	}
	if cap, ok := d.CapForAccounts([]UpstreamAccount{
		{Provider: "claude", Plan: "Claude Max", Detected: true},
		{Provider: "codex", Plan: "plus", Detected: false},
	}); cap != 5 || ok {
		t.Errorf("cap = %d %v, want 5 false", cap, ok)
	}
	if cap, ok := d.CapForAccounts([]UpstreamAccount{{Provider: "claude", Plan: "mystery", Detected: true}}); cap != 0 || ok {
		t.Errorf("cap = %d %v, want 0 false", cap, ok)
	}
	if cap, ok := d.CapForAccounts(nil); cap != 0 || ok {
		t.Errorf("cap = %d %v, want 0 false", cap, ok)
	}
	// Overrides round trip: one tier edited, the rest stay default,
	// and the change is effective on the very next load.
	truth := true
	if _, err := d.SaveSeatOverrides(map[string]string{"claude-ultra": "7"}, map[string]*bool{"claude-ultra": &truth}); err != nil {
		t.Fatal(err)
	}
	cat := d.LoadSeatCatalog()
	if cat["claude-ultra"].Seats != 7 {
		t.Errorf("override seats = %d, want 7", cat["claude-ultra"].Seats)
	}
	if cat["claude-pro"].Seats != 1 {
		t.Errorf("default seats = %d, want 1", cat["claude-pro"].Seats)
	}
	if cap, _ := d.CapForAccounts([]UpstreamAccount{{Provider: "claude", Plan: "max_20x", Detected: true}}); cap != 7 {
		t.Errorf("cap after override = %d, want 7", cap)
	}
}

// TestDirectorySeats mirrors DirectorySeatTests: the cap blocks
// oversell at save time, and the card shows remaining / full only
// when a total is set.
func TestDirectorySeats(t *testing.T) {
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Deployed("instance-seat1", "owner-uid", "seat1.example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	i64 := func(v int64) *int64 { return &v }
	if err := d.ReportSeats("seat1.example.com", 2, 3, true); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateListing("seat1.example.com", ListingUpdate{SeatsTotal: i64(3)}); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateListing("seat1.example.com", ListingUpdate{SeatsTotal: i64(4)}); err == nil {
		t.Error("total above cap was saved")
	}
	rows, err := d.Public()
	if err != nil || len(rows) != 1 {
		t.Fatalf("public = %+v %v", rows, err)
	}
	html := CardHTML(rows[0], "", "", map[string][2]int64{}, "", nil, nil, "", "", false, false, 1)
	if !strings.Contains(html, `<span class="node-seats nc-seat free">剩 1 席</span>`) {
		t.Errorf("remaining-seat card missing: %s", html)
	}
	if err := d.ReportSeats("seat1.example.com", 3, 3, true); err != nil {
		t.Fatal(err)
	}
	rows, _ = d.Public()
	html = CardHTML(rows[0], "", "", map[string][2]int64{}, "", nil, nil, "", "", false, false, 1)
	if !strings.Contains(html, "暂无空席") {
		t.Errorf("full card missing: %s", html)
	}
	htmlEn := CardHTML(rows[0], "", "", map[string][2]int64{}, "", nil, nil, "", "", true, false, 1)
	if !strings.Contains(htmlEn, ">No seats<") || !strings.Contains(htmlEn, `class="node-seats nc-seat none"`) {
		t.Errorf("english full card missing: %s", htmlEn)
	}
	// Negative total rejected with Python's wording.
	if err := d.UpdateListing("seat1.example.com", ListingUpdate{SeatsTotal: i64(-1)}); err == nil ||
		!strings.Contains(err.Error(), "Seats total cannot be negative") {
		t.Errorf("negative total error = %v", err)
	}
	// No total set: no seat wording anywhere on the card.
	fa2 := newFakeAccounts(t, 1700000000)
	d2, err := NewDirectory(fa2)
	if err != nil {
		t.Fatal(err)
	}
	if err := d2.Deployed("instance-seat2", "owner-uid", "seat2.example.com", "VN"); err != nil {
		t.Fatal(err)
	}
	rows2, _ := d2.Public()
	html = CardHTML(rows2[0], "", "", map[string][2]int64{}, "", nil, nil, "", "", false, false, 1)
	if strings.Contains(html, "剩余 ") || !strings.Contains(html, "暂无空席") {
		t.Errorf("seat wording shown without a total: %s", html)
	}
	// A shrinking cap floors the displayed total at seats used.
	if err := d.ReportSeats("seat1.example.com", 5, 2, false); err != nil {
		t.Fatal(err)
	}
	rows, _ = d.Public()
	html = CardHTML(rows[0], "", "", map[string][2]int64{}, "", nil, nil, "", "", false, false, 1)
	if !strings.Contains(html, "暂无空席") {
		t.Errorf("transition floor card should read full: %s", html)
	}
}

func TestSignalsVerifiedIngestion(t *testing.T) {
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	uid := "owner-uid"
	if err := d.Deployed("site-1", uid, "Store.Example.com", "us"); err != nil {
		t.Fatal(err)
	}
	s := d.Signals()
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	now := fa.Now()
	if err := s.RecordVerified("site-1", "store.example.com", now-10, now-5, true); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordVerified("site-1", "store.example.com", now-10, now-4, true); err == nil {
		t.Error("replayed heartbeat accepted")
	}
	if err := s.RecordVerified("site-1", "evil.example.com", now-9, now-4, true); err == nil {
		t.Error("domain mismatch accepted")
	}
	if err := s.RecordVerified("site-1", "store.example.com", now+100, now-4, true); err == nil {
		t.Error("future evidence accepted")
	}
	pub, err := s.Public()
	if err != nil {
		t.Fatal(err)
	}
	ev := pub["store.example.com"]
	if ev == nil || StatusOf(ev, "store.example.com", now).State != "available" {
		t.Errorf("signal not public/available: %+v", ev)
	}
}

func TestVisitorProbePolicy(t *testing.T) {
	host := "nxx" + strings.Repeat("a", 32) + ".openwises.com"
	t.Setenv("OPENWISES_VISITOR_PROBE_HOSTS", "")
	if _, ok := VisitorProbeURL(host); ok {
		t.Error("probe URL approved with empty allowlist")
	}
	for _, bad := range []string{"*", "https://" + host, "127.0.0.1", "localhost", "evil.invalid", host + ",evil.invalid"} {
		t.Setenv("OPENWISES_VISITOR_PROBE_HOSTS", bad)
		if len(ApprovedProbeHosts()) != 0 {
			t.Errorf("allowlist %q should fail closed", bad)
		}
	}
	t.Setenv("OPENWISES_VISITOR_PROBE_HOSTS", host)
	if u, ok := VisitorProbeURL(host); !ok || u != "https://"+host+"/.well-known/openwises/health" {
		t.Errorf("probe URL = %q %v", u, ok)
	}
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Deployed("site-1", "owner-uid", host, "us"); err != nil {
		t.Fatal(err)
	}
	headers := [][2]string{{"Content-Security-Policy", "default-src 'self'; connect-src 'self'; object-src 'none'"}}
	out := ApplyVisitorProbeCSP(headers, d)
	if !strings.Contains(out[0][1], "connect-src 'self' https://"+host+";") {
		t.Errorf("CSP not extended: %q", out[0][1])
	}
	// connect-src 'none' stays fail-closed.
	headers = [][2]string{{"Content-Security-Policy", "default-src 'self'; connect-src 'none';"}}
	out = ApplyVisitorProbeCSP(headers, d)
	if out[0][1] != "default-src 'self'; connect-src 'none';" {
		t.Errorf("CSP 'none' rewritten: %q", out[0][1])
	}
}

func TestProbePlanAndRun(t *testing.T) {
	host := "nxx" + strings.Repeat("a", 32) + ".openwises.com"
	endpoint := "https://" + host + ProbePath
	if plan, err := PlanProbe(host, endpoint, []string{"8.8.8.8"}, false, false); plan != nil || err != nil {
		t.Errorf("disabled plan = %v %v", plan, err)
	}
	if _, err := PlanProbe(host, endpoint, []string{"8.8.8.8"}, true, false); err == nil {
		t.Error("member not allowed accepted")
	}
	for _, addr := range []string{"10.0.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1", "240.0.0.1", "::1", "fe80::1", "fc00::1", "ff02::1", "::ffff:8.8.8.8", "2001:db8::1"} {
		if _, err := PlanProbe(host, endpoint, []string{addr}, true, true); err == nil {
			t.Errorf("address %s accepted", addr)
		}
	}
	plan, err := PlanProbe(host, endpoint, []string{"8.8.8.8", "1.1.1.1", "8.8.8.8"}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Addresses) != 2 || plan.Addresses[0] != "1.1.1.1" || plan.TimeoutSeconds != 2.0 {
		t.Errorf("plan = %+v", plan)
	}
	clock := 100.0
	probe := &VisitorProbe{
		Clock: func() float64 { return clock },
		Transport: func(p *ProbePlan) (int, []byte, error) {
			clock += 0.25
			return 200, []byte(`{"status":"ok"}`), nil
		},
	}
	res := probe.Run(plan)
	if res.State != "measured" || res.LatencyMs == nil || *res.LatencyMs != 250 {
		t.Errorf("run = %+v", res)
	}
	if res := probe.Run(plan); res.State != "rate_limited" {
		t.Errorf("second run = %+v", res)
	}
	if res := probe.Run(nil); res.State != "disabled" {
		t.Errorf("nil run = %+v", res)
	}
}

type fakeRegistry struct {
	snapshot *licensing.AuthoritySnapshot
	entry    map[string]any
}

func (f *fakeRegistry) Authority(string) *licensing.AuthoritySnapshot { return f.snapshot }
func (f *fakeRegistry) PublicEntry(string) (map[string]any, error)    { return f.entry, nil }

func TestInstallerDirectory(t *testing.T) {
	fa := newFakeAccounts(t, 1700000000)
	reg := &fakeRegistry{
		snapshot: &licensing.AuthoritySnapshot{Binding: licensing.Binding{OwnerID: "owner-uid", OrderID: "o1", LicenseID: "l1", InstanceID: "inst-1"}},
		entry:    map[string]any{"hostname": "nvn" + strings.Repeat("ab", 16) + ".openwises.com"},
	}
	inst, err := NewInstallerDirectory(fa, reg, true)
	if err != nil {
		t.Fatal(err)
	}
	hostname := "nvn" + strings.Repeat("ab", 16) + ".openwises.com"
	if err := inst.Publish("inst-1", hostname, "op-1", 100); err != nil {
		t.Fatal(err)
	}
	rows, err := inst.Public()
	if err != nil || len(rows) != 1 || rows[0].Country != "VN" {
		t.Fatalf("installer public = %+v %v", rows, err)
	}
	reg.entry = map[string]any{"hostname": "other.example.com"}
	rows, err = inst.Public()
	if err != nil || len(rows) != 0 {
		t.Errorf("stale entry still public: %+v", rows)
	}
	reg.entry = map[string]any{"hostname": hostname}
	if err := inst.Withdraw("inst-1", "op-2"); err != nil {
		t.Fatal(err)
	}
	rows, _ = inst.Public()
	if len(rows) != 1 {
		t.Error("withdraw with wrong operation took effect")
	}
	if err := inst.Withdraw("inst-1", "op-1"); err != nil {
		t.Fatal(err)
	}
	rows, _ = inst.Public()
	if len(rows) != 0 {
		t.Error("withdraw did not unpublish")
	}
}

// TestSeatCatalogProlite mirrors the main 1f29365 prolite additions:
// the codex-prolite tier (3 seats), its alias group, and the Hanoi
// pool recalculation (Claude Max 5x 3 + Codex Pro Lite 3 = cap 6,
// verified when both accounts are machine-detected).
func TestSeatCatalogProlite(t *testing.T) {
	for _, tc := range []struct {
		provider, raw, want string
		ok                  bool
	}{
		{"codex", "prolite", "codex-prolite", true},
		{"codex", "Pro Lite", "codex-prolite", true},
		{"codex", "ChatGPT Pro Lite", "codex-prolite", true},
		{"codex", "codex-prolite", "codex-prolite", true},
		{"claude", "prolite", "", false},
	} {
		if key, ok := TierKey(tc.provider, tc.raw); ok != tc.ok || key != tc.want {
			t.Errorf("TierKey(%q,%q) = %q,%v want %q,%v", tc.provider, tc.raw, key, ok, tc.want, tc.ok)
		}
	}
	// Catalog order: prolite sits between plus and pro, as in Python.
	plus, lite, pro := -1, -1, -1
	for i, key := range SeatTierOrder {
		switch key {
		case "codex-plus":
			plus = i
		case "codex-prolite":
			lite = i
		case "codex-pro":
			pro = i
		}
	}
	if !(0 <= plus && plus < lite && lite < pro) {
		t.Errorf("SeatTierOrder = %v, want codex-plus < codex-prolite < codex-pro", SeatTierOrder)
	}
	fa := newFakeAccounts(t, 1700000000)
	d, err := NewDirectory(fa)
	if err != nil {
		t.Fatal(err)
	}
	cat := d.LoadSeatCatalog()
	tier, ok := cat["codex-prolite"]
	if !ok || tier.Provider != "codex" || tier.Seats != 3 || !tier.Active {
		t.Errorf("codex-prolite = %+v present=%v, want codex/3/active", tier, ok)
	}
	// Hanoi pilot pool: Max 5x (4, Kris 2026-11-21) + Pro Lite (3) = cap 7, verified.
	if cap, ok := d.CapForAccounts([]UpstreamAccount{
		{Provider: "claude", Plan: "Claude Max", Detected: true},
		{Provider: "codex", Plan: "prolite", Detected: true},
	}); cap != 7 || !ok {
		t.Errorf("hanoi cap = %d %v, want 7 true", cap, ok)
	}
}
