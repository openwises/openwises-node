package idecodexsetup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const fixtureSHA = "c8b5063cce9691072e0820c547c83f15d5a16f27d8a7ba6939bbe4c652df7b3a"

type fxLimit struct {
	TokensUsed int64           `json:"tokens_used"`
	TokensCap  *int64          `json:"tokens_cap"`
	CostUsed   json.RawMessage `json:"cost_used"`
	CostCap    *float64        `json:"cost_cap"`
	Spent      bool            `json:"spent"`
}

type fxFacts struct {
	UserID    int64  `json:"user_id"`
	Username  string `json:"username"`
	Automatic bool   `json:"automatic"`
	Access    struct {
		Raise     bool   `json:"raise"`
		Allowed   bool   `json:"allowed"`
		Reason    string `json:"reason"`
		ExpiresAt *int64 `json:"expires_at"`
		PlanID    *int64 `json:"plan_id"`
	} `json:"access"`
	Settings struct {
		IDEEnabled bool   `json:"ide_enabled"`
		GatewayURL string `json:"gateway_public_url"`
		BaseURL    string `json:"base_url"`
	} `json:"settings"`
	PrefsRaw *string `json:"prefs_raw"`
	Expected *string `json:"expected_gateway"`
	PlanRow  *struct {
		ID        int64 `json:"id"`
		SSHAccess int64 `json:"ssh_access"`
	} `json:"plan_row"`
	UserRow *struct {
		ID        int64  `json:"id"`
		Username  string `json:"username"`
		SSHAccess int64  `json:"ssh_access"`
		PlanID    *int64 `json:"plan_id"`
	} `json:"user_row"`
	KeyRow *struct {
		KeyID *string `json:"key_id"`
	} `json:"key_row"`
	IDEAccess  bool       `json:"ide_access"`
	Usage      *[]fxLimit `json:"usage"`
	UsageError bool       `json:"usage_error"`
	Fetch      struct {
		Raise  bool      `json:"raise"`
		Limits []fxLimit `json:"limits"`
	} `json:"fetch"`
	PwDir      *string `json:"pw_dir"`
	WriteRaise bool    `json:"write_raise"`
	Helper     struct {
		Raise bool `json:"raise"`
		RC    int  `json:"rc"`
	} `json:"helper"`
	Now         int64           `json:"now"`
	Eligibility json.RawMessage `json:"eligibility"`
	Decrypt     struct {
		Raise bool `json:"raise"`
	} `json:"decrypt"`
	AssertRaise [2]bool `json:"assert_raise"`
	Gateway     struct {
		Raise bool            `json:"raise"`
		Value json.RawMessage `json:"value"`
	} `json:"prepare_gateway"`
	AuditRaise bool `json:"audit_raise"`
	DBRaiseOn  int  `json:"db_raise_on"`
	Save       *struct {
		Enabled           bool    `json:"enabled"`
		Model             *string `json:"model"`
		ResponsesVerified bool    `json:"responses_verified"`
	} `json:"save"`
}

type fxCase struct {
	ID           string          `json:"id"`
	Kind         string          `json:"kind"`
	Facts        fxFacts         `json:"facts"`
	State        json.RawMessage `json:"state"`
	Prefs        *Prefs          `json:"-"`
	PrefsRaw     json.RawMessage `json:"prefs"`
	OK           bool            `json:"ok"`
	Error        string          `json:"error"`
	Effects      json.RawMessage `json:"effects"`
	ModelAllowed string          `json:"model_allowed"`
	Origin       string          `json:"origin"`
}

type fxFile struct {
	Whitespace []rune   `json:"whitespace"`
	HelperSHA  string   `json:"helper_sha256"`
	Cases      []fxCase `json:"cases"`
	Format     []struct {
		Code        string          `json:"code"`
		ExpiresAt   *int64          `json:"expires_at"`
		PublicZH    json.RawMessage `json:"public_zh"`
		PublicEN    json.RawMessage `json:"public_en"`
		PublicOther json.RawMessage `json:"public_other"`
		Snapshot    json.RawMessage `json:"snapshot"`
	} `json:"format"`
}

func loadFixture(t *testing.T) fxFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "idecodexsetup", "source.json"))
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != fixtureSHA {
		t.Fatal("source fixture changed")
	}
	var f fxFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func limits(t *testing.T, in []fxLimit) []Limit {
	out := []Limit{}
	for _, l := range in {
		c := math.NaN()
		if string(l.CostUsed) != `"NaN"` {
			if err := json.Unmarshal(l.CostUsed, &c); err != nil {
				t.Fatal(err)
			}
		}
		out = append(out, Limit{l.TokensUsed, l.TokensCap, c, l.CostCap, l.Spent})
	}
	return out
}

func toFacts(t *testing.T, c fxCase) Facts {
	x := c.Facts
	f := Facts{UserID: x.UserID, Username: x.Username, Automatic: x.Automatic,
		Access:     Access{x.Access.Raise, x.Access.Allowed, x.Access.Reason, x.Access.ExpiresAt, x.Access.PlanID},
		IDEEnabled: x.Settings.IDEEnabled, GatewayPublicURL: x.Settings.GatewayURL, BaseURL: x.Settings.BaseURL,
		Origin: c.Origin, PrefsRaw: x.PrefsRaw, ExpectedGatewayURL: x.Expected,
		UsageError: x.UsageError, FetchRaise: x.Fetch.Raise, FetchLimits: limits(t, x.Fetch.Limits),
		PwDir: x.PwDir, WriteRaise: x.WriteRaise, HelperRaise: x.Helper.Raise, HelperRC: x.Helper.RC, Now: x.Now,
		DecryptRaise: x.Decrypt.Raise, AssertRaise: x.AssertRaise, AuditRaise: x.AuditRaise, BindingDBRaise: x.DBRaiseOn == 1}
	if x.PlanRow != nil && x.Access.PlanID != nil && *x.Access.PlanID == x.PlanRow.ID {
		f.Plan = &PlanRow{SSHAccess: x.PlanRow.SSHAccess}
	}
	if x.UserRow != nil {
		f.User = &UserRow{x.UserRow.ID, x.UserRow.Username, x.UserRow.SSHAccess, x.UserRow.PlanID}
		if x.KeyRow != nil {
			f.Key = &KeyRow{KeyID: x.KeyRow.KeyID}
		}
		f.IDEBinding = x.IDEAccess
	}
	if x.Usage != nil {
		f.UsageSupplied, f.Usage = true, limits(t, *x.Usage)
	}
	switch c.ModelAllowed {
	case "allowed", "unused":
		f.ModelAllowed = ModelAllowed
	case "denied":
		f.ModelAllowed = ModelDenied
	case "raise":
		f.ModelAllowed = ModelRaises
	}
	switch e := strings.TrimSpace(string(x.Eligibility)); {
	case e == "" || e == "null":
	case strings.HasPrefix(e, "{"):
		f.EligibilityRaise = true
	default:
		var s string
		if err := json.Unmarshal(x.Eligibility, &s); err != nil {
			t.Fatal(err)
		}
		f.Eligibility = &s
	}
	f.Gateway.Raise = x.Gateway.Raise
	if !x.Gateway.Raise {
		var obj map[string]json.RawMessage
		if v := strings.TrimSpace(string(x.Gateway.Value)); !strings.HasPrefix(v, "{") || json.Unmarshal(x.Gateway.Value, &obj) != nil {
			f.Gateway.NotDict = true
		} else if code, ok := obj["code"]; ok {
			f.Gateway.HasCode = true
			var s string
			if json.Unmarshal(code, &s) == nil && strings.HasPrefix(strings.TrimSpace(string(code)), `"`) {
				f.Gateway.Code = &s
			}
		}
	}
	return f
}

func stateJSON(s State) []byte {
	b, _ := json.Marshal(map[string]any{"code": s.Code, "can_prepare": s.CanPrepare, "expires_at": s.ExpiresAt,
		"model": s.Model, "plan_id": s.PlanID})
	return b
}

func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		t.Fatalf("bad json %s | %s", a, b)
	}
	return reflect.DeepEqual(x, y)
}

func effectsJSON(e []Effect) []byte {
	if e == nil {
		e = []Effect{}
	}
	b, _ := json.Marshal(e)
	return b
}

var exp18 = int64(1800000000)

// declared deltas: case id -> expected Go state JSON (status/prepare) or "default" (prefs)
var declared = map[string]string{
	"pf_nan_extra": "default", "pf_lone_surrogate_extra": "default", "pf_deep_600": "default",
	"st_pref_nan_extra":            `{"code":"not_configured","can_prepare":false,"expires_at":1800000000,"model":"","plan_id":null}`,
	"st_pref_lone_surrogate_extra": `{"code":"not_configured","can_prepare":false,"expires_at":1800000000,"model":"","plan_id":null}`,
	"st_pref_deep_600":             `{"code":"not_configured","can_prepare":false,"expires_at":1800000000,"model":"","plan_id":null}`,
	"st_url_ipv6":                  `{"code":"connection_failed","can_prepare":false,"expires_at":null,"model":"","plan_id":null}`,
	"st_url_nonascii":              `{"code":"connection_failed","can_prepare":false,"expires_at":null,"model":"","plan_id":null}`,
	"pr_username_newline":          `{"code":"connection_failed","can_prepare":false,"expires_at":1800000000,"model":"","plan_id":null}`,
}

func TestSourceOracleParity(t *testing.T) {
	fx := loadFixture(t)
	if len(fx.Cases) != 207 {
		t.Fatalf("cases %d", len(fx.Cases))
	}
	identical, delta := 0, 0
	for _, c := range fx.Cases {
		f := toFacts(t, c)
		var gotState State
		var gotEff []Effect
		switch c.Kind {
		case "status":
			gotState, gotEff = ConnectionStatus(f)
		case "prepare":
			gotState, gotEff = Prepare(f)
		case "configure":
			gotState, gotEff = ConfigureExisting(f)
		case "prefs":
			p := Preferences(f.PrefsRaw, f.ExpectedGatewayURL)
			var want struct {
				Enabled  bool   `json:"enabled"`
				Model    string `json:"model"`
				Verified bool   `json:"responses_verified"`
			}
			if err := json.Unmarshal(c.PrefsRaw, &want); err != nil {
				t.Fatal(err)
			}
			if d, ok := declared[c.ID]; ok {
				if d != "default" || p != (Prefs{}) {
					t.Errorf("%s: declared delta got %+v", c.ID, p)
				}
				delta++
				continue
			}
			if p != (Prefs{want.Enabled, want.Model, want.Verified}) {
				t.Errorf("%s: go %+v source %+v", c.ID, p, want)
				continue
			}
			identical++
			continue
		case "save":
			sv := c.Facts.Save
			plan, err := SavePreferences(SaveInput{sv.Enabled, sv.Model, sv.ResponsesVerified, f.ExpectedGatewayURL, "admin:1", f.Now})
			switch {
			case c.OK:
				if err != nil || !sameJSON(t, effectsJSON(plan.Effects), c.Effects) {
					t.Errorf("%s: go %v %s source %s", c.ID, err, effectsJSON(plan.Effects), c.Effects)
					continue
				}
			case strings.HasPrefix(c.Error, "ValueError: "+ErrInvalidModel.Error()):
				if !errors.Is(err, ErrInvalidModel) {
					t.Errorf("%s: %v", c.ID, err)
					continue
				}
			case strings.HasPrefix(c.Error, "ValueError: "+ErrNeedModel.Error()):
				if !errors.Is(err, ErrNeedModel) {
					t.Errorf("%s: %v", c.ID, err)
					continue
				}
			case c.ID == "sv_expected_raise":
				if !errors.Is(err, ErrGatewayURL) {
					t.Errorf("%s: %v", c.ID, err)
					continue
				}
			default:
				t.Errorf("%s: unmapped source error %q", c.ID, c.Error)
				continue
			}
			identical++
			continue
		default:
			t.Fatalf("kind %s", c.Kind)
		}
		if d, ok := declared[c.ID]; ok {
			if !sameJSON(t, stateJSON(gotState), []byte(d)) {
				t.Errorf("%s: declared delta want %s got %s", c.ID, d, stateJSON(gotState))
			}
			delta++
			continue
		}
		if !sameJSON(t, stateJSON(gotState), c.State) || !sameJSON(t, effectsJSON(gotEff), c.Effects) {
			t.Errorf("%s:\n go  %s %s\n src %s %s", c.ID, stateJSON(gotState), effectsJSON(gotEff), c.State, c.Effects)
			continue
		}
		identical++
	}
	t.Logf("identical=%d declared=%d", identical, delta)
	if identical != 198 || delta != 9 {
		t.Fatalf("identical=%d declared=%d", identical, delta)
	}
}

func TestFormatAndGeneratedTables(t *testing.T) {
	fx := loadFixture(t)
	if len(fx.Format) != 24 {
		t.Fatalf("format %d", len(fx.Format))
	}
	for _, e := range fx.Format {
		if e.Code == "no_plan" {
			// Declared divergence (owner 2026-11-14): plain 「本套餐不含 Codex」.
			if p := (State{Code: e.Code}).Public("zh"); p.Label != "本套餐不含 Codex" {
				t.Errorf("no_plan label %q", p.Label)
			}
			continue
		}
		s := State{Code: e.Code, ExpiresAt: e.ExpiresAt}
		for lang, want := range map[string]json.RawMessage{"zh": e.PublicZH, "en": e.PublicEN, "fr": e.PublicOther} {
			got, _ := json.Marshal(s.Public(lang))
			if !sameJSON(t, got, want) {
				t.Errorf("%s/%s public %s want %s", e.Code, lang, got, want)
			}
		}
		snap := SnapshotJSON("https://x", 1, s)
		var payload struct {
			Tools struct {
				Codex json.RawMessage `json:"codex"`
			} `json:"tools"`
		}
		if err := json.Unmarshal([]byte(snap), &payload); err != nil || !sameJSON(t, payload.Tools.Codex, e.Snapshot) {
			t.Errorf("%s snapshot %s want %s (%v)", e.Code, payload.Tools.Codex, e.Snapshot, err)
		}
	}
	if !reflect.DeepEqual(pyWhitespace, fx.Whitespace) {
		t.Fatal("python whitespace table differs from the oracle")
	}
	if h := sha256.Sum256([]byte(SnapshotHelper())); hex.EncodeToString(h[:]) != fx.HelperSHA {
		t.Fatal("helper text differs from the source")
	}
	codes := MessageCodes()
	codes[0] = "mutated"
	if MessageCodes()[0] == "mutated" || len(MessageCodes()) != len(messagesTable) {
		t.Fatal("MessageCodes is not a fresh view")
	}
}

// Go-only: strict-JSON guard, digit limit, invalid UTF-8 and URL deltas.
func TestGoOnlyBoundaries(t *testing.T) {
	gw := "https://gw.example/v1"
	ok := `{"schema": 1, "enabled": true, "model": "gpt-5", "responses_verified": true, "gateway_url": "https://gw.example/v1"`
	str := func(s string) *string { return &s }
	want := Prefs{true, "gpt-5", true}
	for name, raw := range map[string]string{
		"int4300":     ok + `, "x": ` + strings.Repeat("9", 4300) + `}`,
		"neg4300":     ok + `, "x": -` + strings.Repeat("9", 4300) + `}`,
		"float_long":  ok + `, "x": 1.` + strings.Repeat("0", 5000) + `}`,
		"string_long": ok + `, "x": "` + strings.Repeat("9", 5000) + `"}`,
		"depth512":    ok + `, "x": ` + strings.Repeat("[", 511) + strings.Repeat("]", 511) + `}`,
		"pair":        ok + `, "x": "\ud83d\ude00"}`,
	} {
		if p := Preferences(str(raw), &gw); p != want {
			t.Errorf("%s accepted-domain refused: %+v", name, p)
		}
	}
	for name, raw := range map[string]string{
		"int4301":       ok + `, "x": ` + strings.Repeat("9", 4301) + `}`,
		"neg4301":       ok + `, "x": [-` + strings.Repeat("9", 4301) + `]}`,
		"dup_int4301":   ok + `, "x": ` + strings.Repeat("9", 4301) + `, "x": 1}`,
		"depth513":      ok + `, "x": ` + strings.Repeat("[", 512) + strings.Repeat("]", 512) + `}`,
		"invalid_utf8":  ok + `, "x": "` + "\xff" + `"}`,
		"lone_low":      ok + `, "x": "\udc00"}`,
		"high_noescape": ok + `, "x": "\ud800x"}`,
		"infinity":      ok + `, "x": Infinity}`,
	} {
		if p := Preferences(str(raw), &gw); p != (Prefs{}) {
			t.Errorf("%s not refused: %+v", name, p)
		}
	}
	for _, u := range []string{"https://gw.ex\xffample/", "https://[::1]/", "https://[::1/", "https://::1]/", "https://h\u00e9/"} {
		if _, err := httpsGatewayOK(u); !errors.Is(err, errURL) {
			t.Errorf("%q not refused", u)
		}
	}
	if ok, err := httpsGatewayOK("https://gw.example/a[b]"); err != nil || !ok {
		t.Error("brackets outside the netloc refused")
	}
	if _, err := systemUsername("alice\n"); err == nil {
		t.Error("D3 trailing newline accepted")
	}
	if _, err := SavePreferences(SaveInput{Model: str("gpt-5\xff")}); !errors.Is(err, ErrInvalidModel) {
		t.Error("invalid UTF-8 model accepted")
	}
	// fail-closed zero values
	if s, _ := ConnectionStatus(Facts{}); s.Code != "unavailable" || s.CanPrepare {
		t.Errorf("zero facts: %+v", s)
	}
	f := Facts{Access: Access{Allowed: true, ExpiresAt: &exp18}, IDEEnabled: true, GatewayPublicURL: gw, ExpectedGatewayURL: &gw,
		PrefsRaw: str(ok + "}"), Plan: &PlanRow{1}, User: &UserRow{ID: 3, Username: "alice"}, UsageSupplied: true}
	if s, _ := ConnectionStatus(f); s.Code != "connection_failed" {
		t.Errorf("ModelUnknown must fail closed: %+v", s)
	}
}

// Every exported struct field is classified; no field carries key material
// (the decrypted own key and secret_enc never enter this package; effects
// carry tokens only).
func TestFieldClassificationAndTokens(t *testing.T) {
	public := map[string]bool{
		"Effect.Op": true, "Effect.Args": true,
		"State.Code": true, "State.CanPrepare": true, "State.ExpiresAt": true, "State.Model": true, "State.PlanID": true,
		"Prefs.Enabled": true, "Prefs.Model": true, "Prefs.ResponsesVerified": true,
		"Access.Raise": true, "Access.Allowed": true, "Access.Reason": true, "Access.ExpiresAt": true, "Access.PlanID": true,
		"PlanRow.SSHAccess": true, "UserRow.ID": true, "UserRow.Username": true, "UserRow.SSHAccess": true, "UserRow.PlanID": true,
		"KeyRow.KeyID": true, "Limit.TokensUsed": true, "Limit.TokensCap": true, "Limit.CostUsed": true, "Limit.CostCap": true, "Limit.Spent": true,
		"GatewayResult.Raise": true, "GatewayResult.NotDict": true, "GatewayResult.HasCode": true, "GatewayResult.Code": true,
		"SaveInput.Enabled": true, "SaveInput.Model": true, "SaveInput.ResponsesVerified": true, "SaveInput.ExpectedGatewayURL": true,
		"SaveInput.Actor": true, "SaveInput.Now": true, "SavePlan.ProfileJSON": true, "SavePlan.Effects": true,
		"PublicView.Code": true, "PublicView.Label": true, "PublicView.Message": true, "PublicView.CanPrepare": true, "PublicView.ExpiresAt": true,
	}
	types := []any{Effect{}, State{}, Prefs{}, Access{}, PlanRow{}, UserRow{}, KeyRow{}, Limit{}, GatewayResult{}, SaveInput{}, SavePlan{}, PublicView{}, Facts{}}
	for _, v := range types {
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			name := rt.Name() + "." + rt.Field(i).Name
			if rt.Name() == "Facts" {
				lower := strings.ToLower(rt.Field(i).Name)
				if strings.Contains(lower, "secret") || strings.Contains(lower, "password") || lower == "ownkey" || strings.Contains(lower, "token") {
					t.Errorf("%s would carry key material", name)
				}
				continue
			}
			if !public[name] {
				t.Errorf("unclassified field %s", name)
			}
		}
	}
	gw, raw := "https://gw.example/v1", `{"schema": 1, "enabled": true, "model": "gpt-5", "responses_verified": true, "gateway_url": "https://gw.example/v1"}`
	code, kid, home := "configured", "k1", "/home/u_alice"
	f := Facts{UserID: 3, Username: "alice", Access: Access{Allowed: true, ExpiresAt: &exp18, PlanID: new(int64)},
		IDEEnabled: true, GatewayPublicURL: gw, BaseURL: "https://portal.example", Origin: "https://portal.example",
		PrefsRaw: &raw, ExpectedGatewayURL: &gw, Plan: &PlanRow{1}, User: &UserRow{3, "alice", 0, new(int64)},
		Key: &KeyRow{&kid}, ModelAllowed: ModelAllowed, PwDir: &home, Gateway: GatewayResult{HasCode: true, Code: &code}}
	s, eff := Prepare(f)
	b := string(effectsJSON(eff)) + fmt.Sprintf("%v %+v %#v", s, eff, eff)
	if s.Code != "configured" || strings.Count(b, tokenOwnKey) < 3 || !strings.Contains(b, tokenSecretEnc) {
		t.Fatalf("prepare plan: %v %s", s, b)
	}
}
