// Package idecodexsetup (Q41.l) is the pure decision logic of 83c
// platform/app/ide_codex.py: Codex preference parsing and save validation,
// connection status classification, the prepare/publish/configure_existing
// orchestration and the exact snapshot bytes. Every database row, account
// decision, gateway/helper outcome and clock value is a caller-supplied
// fact; this package performs no I/O, holds no credential and is unwired.
// Effects are returned as data with secret tokens ("<own_key>",
// "<secret_enc>") in place of key material, which the package never sees.
package idecodexsetup

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Source error messages.
var (
	ErrInvalidModel = errors.New("Invalid Codex model identifier.")
	ErrNeedModel    = errors.New("Select a default model and confirm gateway compatibility first.")
	// ErrGatewayURL stands for gateway_base_url raising (caller-supplied fact).
	ErrGatewayURL = errors.New("idecodexsetup: gateway base URL unavailable")
)

const (
	kvKey          = "ide_codex_profile"
	kvUpsertSQL    = "INSERT INTO kv_store(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at"
	statusFileTail = "/.config/openwises/ide-ai-status.json"
	snapshotMode   = 0o600
	helperTimeout  = 15
	tokenOwnKey    = "<own_key>"
	tokenSecretEnc = "<secret_enc>"
	tokenHelper    = "<helper>"
)

// Effect is one ordered side effect the source would perform, as data.
type Effect struct {
	Op   string
	Args []any
}

// MarshalJSON renders [op, args...].
func (e Effect) MarshalJSON() ([]byte, error) {
	return json.Marshal(append([]any{e.Op}, e.Args...))
}

// State is the source ConnectionState.
type State struct {
	Code       string
	CanPrepare bool
	ExpiresAt  *int64
	Model      string
	PlanID     *int64
}

func failed(exp *int64) State { return State{Code: "connection_failed", ExpiresAt: exp} }

// Prefs is the parsed managed-Codex preference record.
type Prefs struct {
	Enabled           bool
	Model             string
	ResponsesVerified bool
}

// Access is the account_access(user_id, "codex") decision (aiaccess, Q37.j).
type Access struct {
	Raise     bool
	Allowed   bool
	Reason    string
	ExpiresAt *int64
	PlanID    *int64
}

// PlanRow is the plans row for the decision plan id.
type PlanRow struct{ SSHAccess int64 }

// UserRow is the users row for the user id.
type UserRow struct {
	ID        int64
	Username  string
	SSHAccess int64
	PlanID    *int64
}

// KeyRow is the gateway_keys row; KeyID is the gateway key identifier (not a secret).
type KeyRow struct{ KeyID *string }

// Limit is one gateway usage window.
type Limit struct {
	TokensUsed int64
	TokensCap  *int64
	CostUsed   float64
	CostCap    *float64
	Spent      bool
}

// ModelOutcome is the result of model_allowed(plan, model) (aiaccess/modproxyallow).
type ModelOutcome int

// The zero value ModelUnknown fails closed exactly like ModelRaises.
const (
	ModelUnknown ModelOutcome = iota
	ModelAllowed
	ModelDenied
	ModelRaises
)

// GatewayResult is the outcome of codex_runtime.prepare_gateway.
type GatewayResult struct {
	Raise   bool
	NotDict bool
	HasCode bool
	Code    *string // nil with HasCode: non-string code
}

// Facts are the caller-supplied inputs for one decision.
type Facts struct {
	UserID    int64
	Username  string
	Automatic bool
	Access    Access

	IDEEnabled       bool
	GatewayPublicURL string
	BaseURL          string
	// Origin is canonical_https_origin(BaseURL) ("" when refused).
	Origin string

	PrefsRaw           *string
	ExpectedGatewayURL *string // nil: gateway_base_url raised

	Plan           *PlanRow
	User           *UserRow
	Key            *KeyRow
	IDEBinding     bool
	BindingDBRaise bool

	ModelAllowed  ModelOutcome
	UsageSupplied bool
	Usage         []Limit
	UsageError    bool
	FetchRaise    bool
	FetchLimits   []Limit

	PwDir       *string
	WriteRaise  bool
	HelperRaise bool
	HelperRC    int
	Now         int64

	Eligibility      *string
	EligibilityRaise bool
	DecryptRaise     bool
	AssertRaise      [2]bool
	Gateway          GatewayResult
	AuditRaise       bool
}

// validModel is MODEL.fullmatch: [A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}.
func validModel(m string) bool {
	if len(m) < 1 || len(m) > 128 {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if i == 0 && !alnum || i > 0 && !alnum && !strings.ContainsRune("._:/+-", rune(c)) {
			return false
		}
	}
	return true
}

var pyWS = func() map[rune]struct{} {
	m := make(map[rune]struct{}, len(pyWhitespace))
	for _, r := range pyWhitespace {
		m[r] = struct{}{}
	}
	return m
}()

func pyStrip(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { _, ok := pyWS[r]; return ok })
}

// Preferences is ide_codex.preferences() over the decrypted kv value and the
// gateway_base_url(settings().gateway_public_url) result.
func Preferences(raw *string, expectedGatewayURL *string) Prefs {
	def := Prefs{}
	if raw == nil || *raw == "" || !strictJSON(*raw) {
		return def
	}
	var obj map[string]json.RawMessage
	if t := strings.TrimLeft(*raw, " \t\r\n"); !strings.HasPrefix(t, "{") || json.Unmarshal([]byte(*raw), &obj) != nil {
		return def
	}
	en, ok1 := jsonBool(obj["enabled"])
	rv, ok2 := jsonBool(obj["responses_verified"])
	var model string
	mraw, ok3 := obj["model"]
	ok3 = ok3 && firstByte(mraw) == '"' && json.Unmarshal(mraw, &model) == nil
	var gw string
	graw, ok4 := obj["gateway_url"]
	ok4 = ok4 && firstByte(graw) == '"' && json.Unmarshal(graw, &gw) == nil
	if !schemaIsOne(obj["schema"]) || !ok1 || !ok2 || !ok3 || expectedGatewayURL == nil || !ok4 || gw != *expectedGatewayURL {
		return def
	}
	return Prefs{Enabled: en, Model: model, ResponsesVerified: rv}
}

func firstByte(r json.RawMessage) byte {
	t := strings.TrimLeft(string(r), " \t\r\n")
	if t == "" {
		return 0
	}
	return t[0]
}

func jsonBool(r json.RawMessage) (bool, bool) {
	switch strings.TrimSpace(string(r)) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// schemaIsOne is Python value.get("schema") == 1 for a JSON value
// (True and float 1.0 also compare equal).
func schemaIsOne(r json.RawMessage) bool {
	t := strings.TrimSpace(string(r))
	if t == "true" {
		return true
	}
	if t == "" || !(t[0] == '-' || t[0] >= '0' && t[0] <= '9') {
		return false
	}
	if !strings.ContainsAny(t, ".eE") {
		return t == "1"
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return false
	}
	return f == 1
}

// SaveInput is the save_preferences arguments plus the caller facts.
type SaveInput struct {
	Enabled            bool
	Model              *string
	ResponsesVerified  bool
	ExpectedGatewayURL *string
	Actor              string
	Now                int64
}

// SavePlan is the effect plan of a valid save: the plaintext profile is
// handed to encrypt by the caller, then upserted, then audited.
type SavePlan struct {
	ProfileJSON string
	Effects     []Effect
}

// SavePreferences is save_preferences validation and its effect plan.
func SavePreferences(in SaveInput) (SavePlan, error) {
	model := ""
	if in.Model != nil {
		if !utf8.ValidString(*in.Model) {
			return SavePlan{}, ErrInvalidModel // D4: Go-only invalid UTF-8
		}
		model = pyStrip(*in.Model)
	}
	if model != "" && !validModel(model) {
		return SavePlan{}, ErrInvalidModel
	}
	if in.Enabled && (model == "" || !in.ResponsesVerified) {
		return SavePlan{}, ErrNeedModel
	}
	if in.ExpectedGatewayURL == nil {
		return SavePlan{}, ErrGatewayURL
	}
	var b strings.Builder
	b.WriteString(`{"schema": 1, "enabled": `)
	b.WriteString(strconv.FormatBool(in.Enabled))
	b.WriteString(`, "model": `)
	b.WriteString(pyString(model, true))
	b.WriteString(`, "responses_verified": `)
	b.WriteString(strconv.FormatBool(in.ResponsesVerified))
	b.WriteString(`, "gateway_url": `)
	b.WriteString(pyString(*in.ExpectedGatewayURL, true))
	b.WriteString("}")
	p := b.String()
	return SavePlan{ProfileJSON: p, Effects: []Effect{
		{"encrypt", []any{p}},
		{"kv_upsert", []any{kvUpsertSQL, kvKey, in.Now}},
		{"audit", []any{in.Actor, "ide.codex.preferences", "", "model and compatibility attestation; no credentials or model request"}},
	}}, nil
}

var reasonCode = map[string]string{"expired": "expired", "plan_missing": "no_plan",
	"group_not_allowed": "no_plan", "key_missing": "not_configured"}

// ConnectionStatus is connection_status(user_id, usage=..., usage_error=...).
func ConnectionStatus(f Facts) (State, []Effect) {
	var eff []Effect
	if f.Access.Raise {
		return failed(nil), eff
	}
	exp := f.Access.ExpiresAt
	if !f.Access.Allowed {
		code, ok := reasonCode[f.Access.Reason]
		if !ok {
			code = "unavailable"
		}
		return State{Code: code, ExpiresAt: exp}, eff
	}
	prefs := Preferences(f.PrefsRaw, f.ExpectedGatewayURL)
	urlOK, err := httpsGatewayOK(f.GatewayPublicURL)
	if err != nil {
		return failed(nil), eff
	}
	if !f.IDEEnabled || !prefs.Enabled || !prefs.ResponsesVerified || !validModel(prefs.Model) || !urlOK {
		return State{Code: "not_configured", ExpiresAt: exp}, eff
	}
	if f.User == nil || f.Plan == nil || !(f.User.SSHAccess != 0 || f.Plan.SSHAccess != 0) {
		return State{Code: "unavailable", ExpiresAt: exp}, eff
	}
	switch f.ModelAllowed {
	case ModelAllowed:
	case ModelDenied:
		return State{Code: "no_plan", ExpiresAt: exp}, eff
	default:
		return failed(nil), eff
	}
	if f.UsageError {
		return failed(exp), eff
	}
	limits := f.Usage
	if !f.UsageSupplied {
		if f.Key == nil {
			return failed(nil), eff
		}
		var kid any
		if f.Key.KeyID != nil {
			kid = *f.Key.KeyID
		}
		eff = append(eff, Effect{"gateway.usage", []any{kid, true}})
		if f.FetchRaise {
			return failed(nil), eff
		}
		limits = f.FetchLimits
	}
	for _, l := range limits {
		if l.Spent || l.TokensCap != nil && l.TokensUsed >= *l.TokensCap || l.CostCap != nil && l.CostUsed >= *l.CostCap {
			return State{Code: "quota_exhausted", ExpiresAt: exp}, eff
		}
	}
	return State{Code: "setup_ready", CanPrepare: true, ExpiresAt: exp, Model: prefs.Model, PlanID: f.Access.PlanID}, eff
}

// systemUsername is provision.system_username with a strict anchor (D3:
// the source $ admits one trailing newline).
func systemUsername(u string) (string, error) {
	if len(u) < 3 || len(u) > 20 {
		return "", errors.New("idecodexsetup: bad username")
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return "", errors.New("idecodexsetup: bad username")
		}
	}
	return "u_" + u, nil
}

// publish is publish_snapshot: the effects it performs and whether it raised.
func publish(f Facts, st State) ([]Effect, bool) {
	var eff []Effect
	if f.User == nil || f.User.Username != f.Username || f.Origin == "" {
		return eff, false
	}
	sys, err := systemUsername(f.Username)
	if err != nil || f.PwDir == nil {
		return eff, false
	}
	content := SnapshotJSON(f.Origin, f.Now, st)
	eff = append(eff, Effect{"write_file", []any{sys, *f.PwDir + statusFileTail, content, snapshotMode}})
	if f.WriteRaise {
		return eff, false
	}
	eff = append(eff, Effect{"sudo", []any{[]any{"sudo", "-n", "-H", "-u", sys, "python3", "-c", tokenHelper}, helperTimeout, true, true}})
	if f.HelperRaise || f.HelperRC != 0 {
		return eff, false
	}
	return eff, true
}

func eqInt64Ptr(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// Prepare is prepare(user_id, username, automatic=...).
func Prepare(f Facts) (State, []Effect) {
	st, eff := ConnectionStatus(f)
	if !st.CanPrepare {
		pe, _ := publish(f, st)
		return st, append(eff, pe...)
	}
	st, eff, done := prepareBody(f, st, eff)
	if done {
		return st, eff
	}
	pe, ok := publish(f, st)
	eff = append(eff, pe...)
	if !ok {
		return failed(st.ExpiresAt), eff
	}
	return st, eff
}

// prepareBody is the source try block; done reports an early return that
// skips the final publish (the eligibility-error path, source gap G1).
func prepareBody(f Facts, st State, eff []Effect) (State, []Effect, bool) {
	eff = append(eff, Effect{"eligibility_error", []any{f.UserID}})
	if f.EligibilityRaise {
		return failed(st.ExpiresAt), eff, false
	}
	if f.Eligibility != nil && *f.Eligibility != "" {
		return State{Code: "unavailable", ExpiresAt: st.ExpiresAt}, eff, true
	}
	if f.User == nil || f.Key == nil || f.User.Username != f.Username || !eqInt64Ptr(f.User.PlanID, st.PlanID) {
		return failed(st.ExpiresAt), eff, false
	}
	eff = append(eff, Effect{"decrypt", []any{tokenSecretEnc}})
	if f.DecryptRaise {
		return failed(st.ExpiresAt), eff, false
	}
	eff = append(eff, Effect{"assert_current_key", []any{f.UserID, tokenOwnKey}})
	if f.AssertRaise[0] {
		return failed(st.ExpiresAt), eff, false
	}
	sys, err := systemUsername(f.Username)
	if err != nil {
		return failed(st.ExpiresAt), eff, false
	}
	eff = append(eff, Effect{"prepare_gateway", []any{sys, f.GatewayPublicURL, st.Model, []any{st.Model}, tokenOwnKey, f.UserID, f.BaseURL, true}})
	if f.Gateway.Raise {
		return failed(st.ExpiresAt), eff, false
	}
	eff = append(eff, Effect{"assert_current_key", []any{f.UserID, tokenOwnKey}})
	if f.AssertRaise[1] || f.Gateway.NotDict {
		return failed(st.ExpiresAt), eff, false
	}
	code := "connection_failed"
	if f.Gateway.HasCode && f.Gateway.Code != nil {
		switch *f.Gateway.Code {
		case "configured", "conflict", "not_installed", "connection_failed":
			code = *f.Gateway.Code
		}
	}
	st.Code, st.CanPrepare = code, code != "configured"
	actor := "user:" + strconv.FormatInt(f.UserID, 10)
	if f.Automatic {
		actor = "system"
	}
	eff = append(eff, Effect{"audit", []any{actor, "ide.codex.configure", f.Username, code + "; no credentials logged"}})
	if f.AuditRaise {
		return failed(st.ExpiresAt), eff, false
	}
	return st, eff, false
}

// ConfigureExisting is configure_existing(username): the binding is the
// users JOIN ide_access row for the username.
func ConfigureExisting(f Facts) (State, []Effect) {
	if f.BindingDBRaise {
		return failed(nil), nil
	}
	if f.User == nil || f.User.Username != f.Username || !f.IDEBinding {
		return State{Code: "not_installed"}, nil
	}
	f.UserID, f.Automatic = f.User.ID, true
	return Prepare(f)
}

// PublicView is ConnectionState.public(lang).
type PublicView struct {
	Code       string `json:"code"`
	Label      string `json:"label"`
	Message    string `json:"message"`
	CanPrepare bool   `json:"can_prepare"`
	ExpiresAt  *int64 `json:"expires_at"`
}

func messages(code string) [4]string {
	if m, ok := messagesTable[code]; ok {
		return m
	}
	return messagesTable["connection_failed"]
}

// Public is ConnectionState.public(lang): English only for exactly "en".
func (s State) Public(lang string) PublicView {
	m := messages(s.Code)
	if lang == "en" {
		return PublicView{s.Code, m[1], m[3], s.CanPrepare, s.ExpiresAt}
	}
	return PublicView{s.Code, m[0], m[2], s.CanPrepare, s.ExpiresAt}
}

// SnapshotJSON is the exact json.dumps(payload, ensure_ascii=False) text
// publish_snapshot writes.
func SnapshotJSON(origin string, now int64, s State) string {
	m := messages(s.Code)
	exp := "null"
	if s.ExpiresAt != nil {
		exp = strconv.FormatInt(*s.ExpiresAt, 10)
	}
	return `{"schema": 1, "portal_url": ` + pyString(origin+"/portal#codex-ide-guide", false) +
		`, "checked_at": ` + strconv.FormatInt(now, 10) + `, "tools": {"codex": {"code": ` + pyString(s.Code, false) +
		`, "label": {"zh": ` + pyString(m[0], false) + `, "en": ` + pyString(m[1], false) +
		`}, "message": {"zh": ` + pyString(m[2], false) + `, "en": ` + pyString(m[3], false) +
		`}, "expires_at": ` + exp + `}}}`
}

// MessageCodes returns a fresh copy of the source MESSAGES codes in order.
func MessageCodes() []string { return append([]string(nil), messageOrder...) }

// SnapshotHelper returns the exact source sudo helper program text.
func SnapshotHelper() string { return snapshotHelper }
