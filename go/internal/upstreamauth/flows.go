package upstreamauth

import (
	"crypto/rand"
	"encoding/base64"
	"regexp"
	"sync"
	"time"
)

// Bridge is the native transport AuthFlows drives (NativeBridge.request).
// payload nil means no body (GET). The result is the decoded JSON object.
type Bridge interface {
	Request(method, path string, payload *Object) (*Object, error)
}

// FlowTTL is a sign-in flow's lifetime (1.0.13: 30 minutes, was 600 s;
// owners leave the tab to sign in at the provider). An expired flow
// is remembered per owner (LastExpired) so the page can offer 「重新生成链接」.
const DefaultFlowTTL = 1800.0

var FlowTTL = DefaultFlowTTL

var (
	nativeIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	gheHostRe    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.]ghe[.]com$`)
	stateLabels  = map[string]string{"ready": "待开始", "prompt": "等待输入", "key": "等待 API Key", "installing": "准备登录工具", "waiting": "等待授权", "done": "认证完成", "failed": "认证失败", "canceled": "已取消"}
	monoStart    = time.Now()
	maxInputLen  = 16384
	maxFlows     = 128
	maxOwnerFlow = 5
)

// TokenURLSafe is secrets.token_urlsafe(n).
func TokenURLSafe(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

type flow struct {
	owner    string
	created  float64
	method   Method
	nativeID any
	inputs   *Dict
	prompt   any
	state    any
	site     string
	last     *Object
	extra    []string // "site"/"last" in the order the source dict gained them
}

func (f *flow) setSite(s string) {
	if !f.has("site") {
		f.extra = append(f.extra, "site")
	}
	f.site = s
}

func (f *flow) setLast(o *Object) {
	if !f.has("last") {
		f.extra = append(f.extra, "last")
	}
	f.last = o
}

func (f *flow) has(k string) bool {
	for _, e := range f.extra {
		if e == k {
			return true
		}
	}
	return false
}

// snapshot is the source flow dict without "created".
func (f *flow) snapshot() *Object {
	o := Obj("owner", f.owner, "method", f.method.Object(), "native_id", f.nativeID,
		"inputs", f.inputs, "prompt", f.prompt, "state", f.state)
	for _, e := range f.extra {
		if e == "site" {
			o.Set("site", f.site)
		} else {
			o.Set("last", f.last)
		}
	}
	return o
}

// Prompt is the projected native prompt (raw native JSON values).
type Prompt struct{ Key, Type, Message, Placeholder, Options any }

// View is the source view() result. State is the raw native state value.
type View struct {
	ID            string
	Name          string
	State         any
	StateLabel    string
	URL           string
	Code          string
	PasteCallback bool
	Instructions  string
	Prompt        *Prompt
}

// Object returns the source result dict.
func (v *View) Object() *Object {
	o := Obj("id", v.ID, "name", v.Name, "state", v.State, "state_label", v.StateLabel, "url", v.URL,
		"code", v.Code, "paste_callback", v.PasteCallback, "instructions", v.Instructions)
	if v.Prompt != nil {
		o.Set("prompt", Obj("key", v.Prompt.Key, "type", v.Prompt.Type, "message", v.Prompt.Message,
			"placeholder", v.Prompt.Placeholder, "options", v.Prompt.Options))
	}
	return o
}

// AuthFlows is the source AuthFlows: per-admin native sign-in flows.
type AuthFlows struct {
	Bridge Bridge
	// Now is time.monotonic (seconds); Token is secrets.token_urlsafe(24).
	Now   func() float64
	Token func() string

	mu    sync.Mutex
	order []string
	flows map[string]*flow
}

// NewAuthFlows returns flows over bridge with the real clock and token source.
func NewAuthFlows(bridge Bridge) *AuthFlows {
	return &AuthFlows{Bridge: bridge,
		Now:   func() float64 { return time.Since(monoStart).Seconds() },
		Token: func() string { return TokenURLSafe(24) },
		flows: map[string]*flow{}}
}

func (a *AuthFlows) pop(id string) {
	if _, ok := a.flows[id]; !ok {
		return
	}
	delete(a.flows, id)
	for i, k := range a.order {
		if k == id {
			a.order = append(a.order[:i], a.order[i+1:]...)
			break
		}
	}
}

func signinPath(nid any, suffix string) string { return "/api/signin/" + pyStr(nid) + suffix }

func (a *AuthFlows) getFlow(owner, id string) (*flow, error) {
	f, ok := a.flows[id]
	if !ok || f.owner != owner {
		return nil, authErr("授权会话不存在或不属于当前管理员。")
	}
	if a.Now()-f.created > FlowTTL {
		var err error
		if truthy(f.nativeID) {
			_, err = a.Bridge.Request("POST", signinPath(f.nativeID, "/cancel"), NewObject())
		}
		a.pop(id)
		if err != nil {
			return nil, err
		}
		a.noteExpired(owner, f.method.ID)
		return nil, authErr("授权会话已过期，请重新开始。")
	}
	return f, nil
}

// Methods is the source methods(): the live native catalog.
func (a *AuthFlows) Methods() ([]Method, error) {
	state, err := a.Bridge.Request("GET", "/api/providers", nil)
	if err != nil {
		return nil, err
	}
	return Catalog(state)
}

// Prepare starts a flow for a selectable method and returns its flow id.
func (a *AuthFlows) Prepare(owner, methodID string) (string, error) {
	methods, err := a.Methods()
	if err != nil {
		return "", err
	}
	var method *Method
	for i := range methods {
		if methods[i].ID == methodID {
			method = &methods[i]
			break
		}
	}
	if method == nil || method.Kind == KindPlugin && !method.Supported {
		return "", authErr("当前网关不支持此认证方式。")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range append([]string(nil), a.order...) {
		old, ok := a.flows[id]
		if ok && old.owner == owner && a.Now()-old.created > FlowTTL {
			if err := a.cancel(owner, id); err != nil {
				if _, isAuth := err.(*AuthError); !isAuth {
					return "", err
				}
			}
		}
	}
	count := 0
	for _, f := range a.flows {
		if f.owner == owner {
			count++
		}
	}
	if len(a.flows) >= maxFlows || count >= maxOwnerFlow {
		return "", authErr("请先取消已有授权会话。")
	}
	fid := a.Token()
	if _, exists := a.flows[fid]; !exists {
		a.order = append(a.order, fid)
	}
	a.flows[fid] = &flow{owner: owner, created: a.Now(), method: *method, inputs: NewDict(), state: "ready"}
	return fid, nil
}

// Advance moves a flow forward: plugin prompts, the API key step, or the
// native sign-in start. answer/apiKey nil mean the source None.
func (a *AuthFlows) Advance(owner, id string, answer, apiKey *string) (*View, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := a.getFlow(owner, id)
	if err != nil {
		return nil, err
	}
	m := f.method
	if apiKey != nil && runeLen(*apiKey) > maxInputLen {
		return nil, authErr("认证输入无效。")
	}
	if truthy(f.nativeID) {
		return nil, authErr("授权已开始，请查看当前状态。")
	}
	var state *Object
	if !m.Native {
		prompt := f.prompt
		payload := Obj("Provider", m.Provider, "Method", IntOf(m.Index), "Inputs", f.inputs)
		withAnswer := truthy(prompt) && answer != nil
		if withAnswer {
			if runeLen(*answer) > maxInputLen {
				return nil, authErr("认证输入无效。")
			}
			key, err := getItem(prompt, "key")
			if err != nil {
				return nil, err
			}
			payload.Set("Key", key)
			payload.Set("Value", *answer)
		}
		result, err := a.Bridge.Request("POST", "/api/plugin-signin/prompt", payload)
		if err != nil {
			return nil, err
		}
		if truthy(result.Get("error")) {
			return nil, authErr("认证输入未通过校验。")
		}
		if withAnswer {
			key, err := getItem(prompt, "key")
			if err != nil {
				return nil, err
			}
			if err := f.inputs.Set(key, *answer); err != nil {
				return nil, err
			}
		}
		if next := result.Get("prompt"); truthy(next) {
			f.prompt, f.state = next, "prompt"
			return a.view(owner, id)
		}
		f.prompt = nil
		if pyEqStr(m.Type, "api") && (apiKey == nil || *apiKey == "") {
			f.state = "key"
			return a.view(owner, id)
		}
		payload = Obj("Provider", m.Provider, "Method", IntOf(m.Index), "Inputs", f.inputs)
		if pyEqStr(m.Type, "api") {
			payload.Set("Key", *apiKey)
		}
		if state, err = a.Bridge.Request("POST", "/api/plugin-signin", payload); err != nil {
			return nil, err
		}
	} else {
		if m.SiteInput() && !(f.has("site") && f.site != "") {
			if answer == nil {
				f.prompt = Obj("type", "text", "key", "host", "message", "GitHub Enterprise host (name.ghe.com)")
				f.state = "prompt"
				return a.view(owner, id)
			}
			host := pyLower(pyStrip(*answer))
			if !gheHostRe.MatchString(host) {
				return nil, authErr("请输入有效的 GitHub Enterprise name.ghe.com 域名。")
			}
			f.setSite(host)
			f.prompt = nil
		}
		payload := Obj("Agent", m.Provider)
		if truthy(m.Site) {
			payload.Set("Site", m.Site)
		} else if f.has("site") && f.site != "" {
			payload.Set("Site", f.site)
		}
		if state, err = a.Bridge.Request("POST", "/api/signin", payload); err != nil {
			return nil, err
		}
	}
	nid := state.Get("id")
	if !pyEqStr(state.Get("state"), "done") {
		s, ok := nid.(string)
		if !ok || !nativeIDRe.MatchString(s) {
			return nil, authErr("原生网关未返回有效授权会话。")
		}
	}
	f.nativeID = nid
	f.setLast(state)
	f.state = state.Get("state")
	f.inputs.Clear()
	return a.view(owner, id)
}

// getItem is prompt[k] for a native prompt value.
func getItem(v any, k string) (any, error) {
	switch x := v.(type) {
	case *Object:
		val, ok := x.Lookup(k)
		if !ok {
			return nil, keyError()
		}
		return val, nil
	case string, []any, Int, float64, bool, nil:
		return nil, typeError()
	}
	return nil, typeError()
}

// View is the redacted flow state.
func (a *AuthFlows) View(owner, id string) (*View, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.view(owner, id)
}

func strHead(v any, n int) string {
	if s, ok := v.(string); ok {
		return head(s, n)
	}
	return ""
}

func (a *AuthFlows) view(owner, id string) (*View, error) {
	f, err := a.getFlow(owner, id)
	if err != nil {
		return nil, err
	}
	state := f.last
	if !f.has("last") {
		state = NewObject()
	}
	label := "状态未知"
	switch s := f.state.(type) {
	case []any, *Object, *Dict:
		return nil, typeError() // unhashable dict key
	case string:
		if l, ok := stateLabels[s]; ok {
			label = l
		}
	}
	code, instr := "", ""
	if v, ok := state.Lookup("code"); !ok {
		code = ""
	} else {
		code = strHead(v, 100)
	}
	if v, ok := state.Lookup("instructions"); ok {
		instr = strHead(v, 1000)
	}
	r := &View{ID: id, Name: f.method.Name, State: f.state, StateLabel: label, URL: SafeURL(state.Get("url")),
		Code: code, Instructions: instr,
		PasteCallback: truthy(state.Get("pasteCallback")) || truthy(state.Get("pasteCode")) || truthy(state.Get("pasteKey"))}
	if truthy(f.prompt) {
		p, ok := f.prompt.(*Object)
		if !ok {
			return nil, attributeError()
		}
		r.Prompt = &Prompt{p.Get("key"), p.Get("type"), p.Get("message"), p.Get("placeholder"), p.Get("options")}
	}
	return r, nil
}

// Poll refreshes a started flow from the native session.
func (a *AuthFlows) Poll(owner, id string) (*View, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.poll(owner, id)
}

func (a *AuthFlows) poll(owner, id string) (*View, error) {
	f, err := a.getFlow(owner, id)
	if err != nil {
		return nil, err
	}
	if truthy(f.nativeID) {
		last, err := a.Bridge.Request("GET", signinPath(f.nativeID, ""), nil)
		if err != nil {
			return nil, err
		}
		f.setLast(last)
		f.state = last.Get("state")
	}
	return a.view(owner, id)
}

// Callback forwards a pasted callback URL/code, then polls.
func (a *AuthFlows) Callback(owner, id, value string) (*View, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := a.getFlow(owner, id)
	if err != nil {
		return nil, err
	}
	if !truthy(f.nativeID) {
		return nil, authErr("此授权会话不接受回传内容。")
	}
	v, err := a.view(owner, id)
	if err != nil {
		return nil, err
	}
	if !v.PasteCallback {
		return nil, authErr("此授权会话不接受回传内容。")
	}
	if pyStrip(value) == "" || runeLen(value) > maxInputLen {
		return nil, authErr("回传内容无效。")
	}
	if _, err := a.Bridge.Request("POST", signinPath(f.nativeID, "/callback"), Obj("URL", pyStrip(value))); err != nil {
		return nil, err
	}
	return a.poll(owner, id)
}

// Cancel cancels a flow (and its native session, when started).
func (a *AuthFlows) Cancel(owner, id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cancel(owner, id)
}

func (a *AuthFlows) cancel(owner, id string) error {
	f, err := a.getFlow(owner, id)
	if err != nil {
		return err
	}
	if truthy(f.nativeID) {
		if _, err := a.Bridge.Request("POST", signinPath(f.nativeID, "/cancel"), NewObject()); err != nil {
			return err
		}
	}
	a.pop(id)
	return nil
}

// Close cancels unfinished native sessions (best effort) and drops all flows
// (source atexit hook; the owner of the AuthFlows calls it on shutdown).
func (a *AuthFlows) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range append([]string(nil), a.order...) {
		f := a.flows[id]
		if truthy(f.nativeID) && !pyEqStr(f.state, "done") && !pyEqStr(f.state, "failed") && !pyEqStr(f.state, "canceled") {
			if _, err := a.Bridge.Request("POST", signinPath(f.nativeID, "/cancel"), NewObject()); err != nil {
				if _, ok := err.(*AuthError); !ok {
					return err
				}
			}
		}
	}
	a.flows, a.order = map[string]*flow{}, nil
	return nil
}

// Len is the number of live flows.
func (a *AuthFlows) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.flows)
}

func (a *AuthFlows) snapshot() string {
	o := NewObject()
	for _, id := range a.order {
		o.Set(id, a.flows[id].snapshot())
	}
	return Dumps(o)
}

var expiredMu sync.Mutex
var expiredFlows = map[*AuthFlows]map[string]string{}

func (a *AuthFlows) noteExpired(owner, method string) {
	expiredMu.Lock()
	defer expiredMu.Unlock()
	if expiredFlows[a] == nil {
		expiredFlows[a] = map[string]string{}
	}
	expiredFlows[a][owner] = method
}

// LastExpired returns (and forgets) the method of owner's last expired
// flow, "" when none.
func (a *AuthFlows) LastExpired(owner string) string {
	expiredMu.Lock()
	defer expiredMu.Unlock()
	m := expiredFlows[a][owner]
	delete(expiredFlows[a], owner)
	return m
}
