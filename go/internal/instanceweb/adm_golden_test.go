package instanceweb

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"openwises/platform/internal/legacybrand"
)

// Golden replay for the admin auth and settings area
// (testdata/golden_adm.json from go/fixtures/generate_instanceweb_adm_golden.py).
// Fakes: the gateway statistics seam and App.Mail record their calls; each
// scenario's side_calls then end with the kv / bootstrap-file / admin
// password checks the generator took after the Python request.

type admRecorder struct {
	mu    sync.Mutex
	calls []any
}

func (r *admRecorder) add(v map[string]any) {
	r.mu.Lock()
	r.calls = append(r.calls, v)
	r.mu.Unlock()
}

type admFakeStats struct {
	mode string // down / up / empty
	rec  *admRecorder
}

func (f admFakeStats) note(name string, args ...any) {
	if args == nil {
		args = []any{}
	}
	f.rec.add(map[string]any{"call": "gateway." + name, "args": args})
}

func (f admFakeStats) Healthy(context.Context) bool { f.note("healthy"); return f.mode != "down" }

func (f admFakeStats) Providers(context.Context) (string, error) {
	f.note("providers")
	switch f.mode {
	case "down":
		return "", ErrGatewayUnavailable
	case "empty":
		return "", nil
	}
	return "prov-a  ok\nprov <b> & co", nil
}

func (f admFakeStats) UsageSummary(_ context.Context, period string) (AdmUsageSummary, error) {
	f.note("usage_summary", period)
	switch {
	case f.mode == "down":
		return AdmUsageSummary{}, ErrGatewayUnavailable
	case f.mode == "empty":
		return AdmUsageSummary{Available: true}, nil
	case period == "today":
		return AdmUsageSummary{1234, 5678901, 0.12345, 2, true}, nil
	case period == "7d":
		return AdmUsageSummary{98765, 123456789, 12.5, 0, true}, nil
	}
	return AdmUsageSummary{}, ErrGatewayUnavailable
}

func (f admFakeStats) UsageDaily(_ context.Context, days int) ([]AdmDailyRow, map[string]int64, error) {
	f.note("usage_daily", days)
	switch f.mode {
	case "down":
		return nil, nil, ErrGatewayUnavailable
	case "empty":
		return nil, nil, nil
	}
	return []AdmDailyRow{{"2026-10-20", 0, 0, 0}, {"2026-10-21", 3, 300, 0.01}, {"2026-10-22", 7, 12345, 0.5},
			{"2026-10-23", 1, 10, 0}, {"2026-10-24", 6, 999, 0.25}, {"2026-10-25", 2, 1000000, 3},
			{"2026-10-26", 7, 5, 0.0001}},
		map[string]int64{"2026-10-22": 4, "2026-10-25": 0}, nil
}

func (f admFakeStats) KeyUsageAll(context.Context) ([]AdmKeyUsage, error) {
	f.note("key_usage_all")
	switch f.mode {
	case "down":
		return nil, ErrGatewayUnavailable
	case "empty":
		return []AdmKeyUsage{}, nil
	}
	return []AdmKeyUsage{
		{Name: "k-alice", MeasurementState: "window", Windows: []AdmKeyWindow{
			{PeriodCode: "5h", Window: "this 5-hour cycle", TokensUsed: 1234, TokensCap: int64(50000), CostUsed: 0.5, CostCap: 2.0},
			{Period: "every 7 days", TokensUsed: 12, CostUsed: 1234.56789},
			{PeriodCode: "weird", Window: "w <3>", TokensCap: int64(0), CostCap: 0.0},
			{TokensUsed: 1, CostUsed: 0.00005}}},
		{Name: "k-<bob>", MeasurementState: "unlimited"},
		{Name: "k3", MeasurementState: "unavailable"},
	}, nil
}

type admFakeMail struct {
	rec    *admRecorder
	ok     bool
	errStr string
}

func (m admFakeMail) Send(_ context.Context, to, subject, text, html string) (bool, string) {
	m.rec.add(map[string]any{"call": "mailer.send", "to": to, "subject": subject, "text": text, "html": html,
		"result": []any{m.ok, m.errStr}})
	return m.ok, m.errStr
}

type admGoldenExtra struct {
	Cfg        map[string]map[string]string `json:"adm_cfg"`
	Candidates []string                     `json:"adm_candidates"`
}

func admMatches(cands []string, hash string) []any {
	out := []any{}
	for _, c := range cands {
		if checkPassword(c, hash) {
			out = append(out, c)
		}
	}
	return out
}

func (a *App) admTestChecks(t *testing.T, cands []string) []any {
	c := context.Background()
	rows, err := a.Store.Rows(c, "SELECT key FROM kv_store ORDER BY key")
	if err != nil {
		t.Fatal(err)
	}
	kv := map[string]any{}
	for _, r := range rows {
		k := pyStr(r["key"])
		if v, ok, _ := a.Store.KVGet(c, k); ok {
			kv[k] = v
		} else {
			kv[k] = nil
		}
	}
	files := map[string]any{"check": "files", "password": nil, "marker": nil}
	if b, err := os.ReadFile(a.admPasswordPath()); err == nil {
		files["password"] = admMatches(cands, strings.TrimSpace(string(b)))
	}
	if b, err := os.ReadFile(a.admMarkerPath()); err == nil {
		files["marker"] = string(b)
	}
	admins, err := a.Store.Rows(c, "SELECT * FROM admins ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	list := []any{}
	for _, r := range admins {
		list = append(list, []any{r["id"], r["username"], admMatches(cands, pyStr(r["password_hash"]))})
	}
	return []any{map[string]any{"check": "kv", "kv": kv}, files, map[string]any{"check": "admins", "rows": list}}
}

func TestAdmGolden(t *testing.T) {
	g := loadGoldenFile(t, "golden_adm.json")
	dropSupersededScenarios(t, g, goldenSuperseded["golden_adm.json"])
	raw, err := legacybrand.ReadFixture(filepath.Join("testdata", "golden_adm.json"))
	if err != nil {
		t.Fatal(err)
	}
	var extra admGoldenExtra
	if err := json.Unmarshal(raw, &extra); err != nil {
		t.Fatal(err)
	}
	// bcrypt cost 4 (the generator patches admin_auth.hash_password alike).
	saved := HashPassword
	HashPassword = func(pw string) (string, error) {
		h, err := bcrypt.GenerateFromPassword([]byte(pw), 4)
		if len(h) > 3 {
			h[2] = 'b'
		}
		return string(h), err
	}
	t.Cleanup(func() { HashPassword = saved })
	recs := map[string]*admRecorder{}
	var recsMu sync.Mutex
	goldenAfter[g] = func(t *testing.T, a *App, sc *goldenScenario) {
		recsMu.Lock()
		rec := recs[sc.Name]
		recsMu.Unlock()
		got := append(append([]any{}, rec.calls...), a.admTestChecks(t, extra.Candidates)...)
		gj, _ := json.Marshal(got)
		wj, _ := json.Marshal(sc.SideCalls)
		if !jsonEquivalent(gj, wj) {
			t.Errorf("side calls\n got %s\nwant %s", gj, wj)
		}
	}
	t.Cleanup(func() { delete(goldenAfter, g) })
	replayGolden(t, g, func(t *testing.T, a *App, sc *goldenScenario) {
		rec := &admRecorder{}
		recsMu.Lock()
		recs[sc.Name] = rec
		recsMu.Unlock()
		mode := "down"
		switch {
		case strings.Contains(sc.Name, "_gwup"):
			mode = "up"
		case strings.Contains(sc.Name, "_gwempty"):
			mode = "empty"
		}
		AdmSetGatewayStats(a, admFakeStats{mode: mode, rec: rec})
		mail := admFakeMail{rec: rec}
		for _, c := range sc.SideCalls {
			if c["call"] == "mailer.send" {
				res, _ := c["result"].([]any)
				mail.ok, _ = res[0].(bool)
				mail.errStr, _ = res[1].(string)
			}
		}
		a.Mail = mail
		n := 0
		admSetChoice(a, func(size int) int { n++; return n % size })
		if strings.Contains(sc.Name, "throttled") {
			a.mu.Lock()
			a.fails = map[string][]float64{"testclient": make([]float64, 10)}
			for i := range a.fails["testclient"] {
				a.fails["testclient"][i] = float64(g.T0)
			}
			a.mu.Unlock()
		}
		for name, content := range extra.Cfg[sc.Name] {
			if err := os.WriteFile(filepath.Join(a.Settings.ConfigDir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// The Python lifespan (TestClient start, after the scenario SQL)
		// runs admin_auth.ensure_admins.
		if err := a.admEnsureAdmins(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}
