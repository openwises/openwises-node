package connectivity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func testNodeDoc(instance string) string {
	return `{"schema_version":1,"instance_id":"` + instance + `","center":"https://openwises.com","admin_sso":{"secret":"` + strings.Repeat("ab", 32) +
		`"},"plans":[{"ref":"np_0123456789abcdef","plan_id":0,"name":"Claude 标准版","ai_category":"Claude","seats":1,"price_minor":2000,"currency":"USD","period":"month","enabled":true,"limits":{}}],` +
		`"prices":{"models":{"claude-opus-4-5":{"input":"5","output":"25"}},"prefixes":{}}}`
}

func TestExchangeNodeConfig(t *testing.T) {
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	iid := creds.Binding.InstanceID
	var got map[string]any
	var path string
	reply := `{"rev":3,"config":` + testNodeDoc(iid) + `}`
	tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		path = r.URL.Path
		got = nil
		_ = json.Unmarshal(raw, &got)
		return jsonResp(200, reply), nil
	}))
	usage := []SeatUsage{{SeatRef: "sco_" + strings.Repeat("1", 32), Usage: map[string][2]int64{"claude": {40, 12}}}}
	out, err := tr.ExchangeNodeConfig(context.Background(), 2, usage, nil)
	if err != nil {
		t.Fatal(err)
	}
	if path != NodeConfigPath || got["applied_rev"] != float64(2) || got["instance_id"] != iid || len(got["usage"].([]any)) != 1 {
		t.Fatalf("body %v", got)
	}
	if out.Rev != 3 || out.Config == nil {
		t.Fatalf("reply %+v", out)
	}
	data, _ := out.Config.MarshalJSON()
	if !strings.Contains(string(data), `"secret":"`+strings.Repeat("ab", 32)+`"`) {
		t.Fatalf("doc %s", data)
	}
	// No usage: no usage key; applied: config null.
	reply = `{"rev":3,"config":null}`
	if out, err := tr.ExchangeNodeConfig(context.Background(), 3, nil, nil); err != nil || out.Config != nil || len(got) != 3 {
		t.Fatalf("applied %v %+v %v", got, out, err)
	}
	// A large document (20 plans with long names) fits.
	plans := []string{}
	for i := 0; i < 20; i++ {
		plans = append(plans, `{"ref":"np_0123456789abcde`+string(rune('a'+i%6))+`","plan_id":0,"name":"`+strings.Repeat(`\u957f`, 60)+`","ai_category":"`+strings.Repeat(`\u7c7b`, 40)+`","seats":1,"price_minor":2000,"currency":"USD","period":"month","enabled":true,"limits":{"claude":{"h5":"5","week":"50"},"codex":{"h5":"5","week":"50"}}}`)
	}
	big := strings.Replace(testNodeDoc(iid), testNodeDoc(iid)[strings.Index(testNodeDoc(iid), `"plans":[`):strings.Index(testNodeDoc(iid), `],"prices"`)+1], `"plans":[`+strings.Join(plans, ",")+`]`, 1)
	reply = `{"rev":4,"config":` + big + `}`
	if len(reply) <= 12288 {
		t.Fatalf("test document too small: %d", len(reply))
	}
	if out, err := tr.ExchangeNodeConfig(context.Background(), 3, nil, nil); err != nil || out.Rev != 4 {
		t.Fatalf("large document: %v", err)
	}
	// Refusals.
	doc := testNodeDoc(iid)
	for name, r := range map[string]string{
		"other instance": `{"rev":3,"config":` + testNodeDoc("someone-else") + `}`,
		"short secret":   `{"rev":3,"config":` + strings.Replace(doc, strings.Repeat("ab", 32), "abcd", 1) + `}`,
		"http center":    `{"rev":3,"config":` + strings.Replace(doc, "https://openwises.com", "http://openwises.com", 1) + `}`,
		"extra key":      `{"rev":3,"config":` + strings.Replace(doc, `"schema_version":1,`, `"schema_version":1,"x":1,`, 1) + `}`,
		"no rev":         `{"config":null}`,
		"zero rev":       `{"rev":0,"config":null}`,
		"config string":  `{"rev":3,"config":"x"}`,
	} {
		reply = r
		if _, err := tr.ExchangeNodeConfig(context.Background(), 0, nil, nil); !errors.Is(err, ErrCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := []SeatUsage{{SeatRef: "x", Usage: map[string][2]int64{}}}
	if _, err := tr.ExchangeNodeConfig(context.Background(), 0, bad, nil); !errors.Is(err, ErrCredentials) {
		t.Fatalf("bad usage sent: %v", err)
	}
	if ValidSeatUsage(SeatUsage{SeatRef: "sco_" + strings.Repeat("1", 32), Usage: map[string][2]int64{"gemini": {1, 1}}}) ||
		ValidSeatUsage(SeatUsage{SeatRef: "sco_" + strings.Repeat("1", 32), Usage: map[string][2]int64{"claude": {101, 1}}}) {
		t.Fatal("invalid usage accepted")
	}
}

func testWorkspaces() *SeatWorkspaces {
	return &SeatWorkspaces{
		HostKeys: []HostKey{{Type: "ssh-ed25519", SHA256: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"}},
		Seats: []SeatWorkspace{{SeatRef: "sco_" + strings.Repeat("1", 32), Host: "ssh.node.example", Port: 22, Username: "u_mk_111111111111",
			Fingerprint: "", Workspace: "/home/u_mk_111111111111/workspace", Missing: []string{"ssh_public_key_missing"}}},
	}
}

func TestExchangeNodeConfigWorkspaces(t *testing.T) {
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	var got map[string]any
	tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		got = nil
		_ = json.Unmarshal(raw, &got)
		return jsonResp(200, `{"rev":3,"config":null}`), nil
	}))
	if _, err := tr.ExchangeNodeConfig(context.Background(), 3, nil, testWorkspaces()); err != nil {
		t.Fatal(err)
	}
	ws := got["workspaces"].(map[string]any)
	seat := ws["seats"].([]any)[0].(map[string]any)
	if len(got) != 4 || len(ws) != 2 || seat["ssh"].(map[string]any)["port"] != float64(22) || seat["missing"].([]any)[0] != "ssh_public_key_missing" ||
		ws["host_keys"].([]any)[0].(map[string]any)["type"] != "ssh-ed25519" {
		t.Fatalf("body %v", got)
	}
	// Empty report: both lists present.
	if _, err := tr.ExchangeNodeConfig(context.Background(), 3, nil, &SeatWorkspaces{HostKeys: []HostKey{}, Seats: []SeatWorkspace{}}); err != nil {
		t.Fatal(err)
	}
	if ws := got["workspaces"].(map[string]any); ws["seats"] == nil || ws["host_keys"] == nil {
		t.Fatalf("empty report %v", got)
	}
	for name, mut := range map[string]func(w *SeatWorkspaces){
		"bad key type": func(w *SeatWorkspaces) { w.HostKeys[0].Type = "ssh-dss" },
		"bad port":     func(w *SeatWorkspaces) { w.Seats[0].Port = 70000 },
		"bad user":     func(w *SeatWorkspaces) { w.Seats[0].Username = "root;x" },
		"bad host":     func(w *SeatWorkspaces) { w.Seats[0].Host = "a b" },
		"dotdot":       func(w *SeatWorkspaces) { w.Seats[0].Workspace = "/home/../etc" },
		"bad missing":  func(w *SeatWorkspaces) { w.Seats[0].Missing = []string{"x"} },
		"bad seat":     func(w *SeatWorkspaces) { w.Seats[0].SeatRef = "sco_x" },
		"duplicate":    func(w *SeatWorkspaces) { w.Seats = append(w.Seats, w.Seats[0]) },
	} {
		w := testWorkspaces()
		mut(w)
		if _, err := tr.ExchangeNodeConfig(context.Background(), 3, nil, w); !errors.Is(err, ErrCredentials) {
			t.Errorf("%s sent: %v", name, err)
		}
	}
}

func TestExchangeNodeConfigIDEHosts(t *testing.T) {
	creds := newTestCreds(t)
	setReadyExpiring(t, creds)
	var got map[string]any
	calls := 0
	tr := newTestTransport(t, creds, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		raw, _ := io.ReadAll(r.Body)
		got = nil
		_ = json.Unmarshal(raw, &got)
		return jsonResp(200, `{"rev":3,"config":null}`), nil
	}))
	a := "ide-" + strings.Repeat("a", 24)
	if _, err := tr.ExchangeNodeConfigIDE(context.Background(), 3, nil, nil, []string{a}); err != nil {
		t.Fatal(err)
	}
	if list, ok := got["ide_hosts"].([]any); !ok || len(got) != 4 || len(list) != 1 || list[0] != a {
		t.Fatalf("body %v", got)
	}
	if _, err := tr.ExchangeNodeConfigIDE(context.Background(), 3, nil, nil, []string{}); err != nil {
		t.Fatal(err)
	}
	if list, ok := got["ide_hosts"].([]any); !ok || len(list) != 0 {
		t.Fatalf("empty list must be sent: %v", got)
	}
	if _, err := tr.ExchangeNodeConfigIDE(context.Background(), 3, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, has := got["ide_hosts"]; has || len(got) != 3 {
		t.Fatalf("nil must not be sent: %v", got)
	}
	before := calls
	for _, bad := range [][]string{{"ide-x"}, {a, a}, {a + ".openwises.com"}} {
		if _, err := tr.ExchangeNodeConfigIDE(context.Background(), 3, nil, nil, bad); !errors.Is(err, ErrCredentials) {
			t.Fatalf("bad %v: %v", bad, err)
		}
	}
	if calls != before {
		t.Fatal("invalid hosts reached the centre")
	}
}

func TestValidSeatUsageReset(t *testing.T) {
	ref := "sco_" + strings.Repeat("0f", 16)
	ok := SeatUsage{SeatRef: ref, Usage: map[string][2]int64{"claude": {84, 30}}, Reset: map[string]int64{"claude": 1795290000}}
	if !ValidSeatUsage(ok) || !ok.HasReset() {
		t.Fatal("valid reset refused")
	}
	for _, r := range []map[string]int64{{"codex": 1795290000}, {"claude": 0}, {"claude": -5}} {
		if ValidSeatUsage(SeatUsage{SeatRef: ref, Usage: ok.Usage, Reset: r}) {
			t.Fatalf("reset %v accepted", r)
		}
	}
	if w := WithoutReset([]SeatUsage{ok}); w[0].HasReset() || w[0].Usage["claude"] != [2]int64{84, 30} {
		t.Fatalf("WithoutReset %v", w)
	}
}
