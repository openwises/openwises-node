// Package upstreamauth is the Go port of platform/app/upstream_auth.py: the
// native gateway authentication adapter. It recreates no OAuth: a loopback
// native control process (NativeBridge) is started only on an explicit admin
// action with an ephemeral web key, and AuthFlows keeps per-admin sign-in
// flows whose views never carry raw native errors, identities, session IDs or
// inputs. Behaviour is pinned by go/fixtures/upstreamauth/golden.json,
// produced by the original Python (go/fixtures/generate_upstreamauth_golden.py).
package upstreamauth

import "regexp"

// Builtins is the source BUILTINS (native sign-ins), in order.
var Builtins = []struct{ Provider, Name string }{
	{"claude", "Claude"}, {"codex", "ChatGPT / Codex"}, {"chatgpt-api", "Sign in with ChatGPT"},
	{"gemini", "Gemini"}, {"antigravity", "Antigravity"}, {"copilot", "GitHub Copilot"},
	{"cursor", "Cursor"}, {"grok", "Grok"}, {"devin", "Devin"}, {"kiro", "Kiro"},
	{"workbuddy", "WorkBuddy"}, {"workbuddy-ai", "WorkBuddy AI"},
	{"commandcode-plan", "Command Code"}, {"qoder", "Qoder"}, {"qoder-cn", "Qoder CN"},
	{"zed", "Zed"}, {"factory", "Factory"}, {"mimo-app", "MiMo"}, {"zcode", "ZCode"},
}

var safeID = regexp.MustCompile(`^[a-zA-Z0-9_.:@/-]{1,160}$`)

// MethodKind distinguishes the three source row shapes.
type MethodKind int

const (
	// KindNative is a native sign-in row (has "site").
	KindNative MethodKind = iota + 1
	// KindEnterprise is the Copilot Enterprise row (has "site_input").
	KindEnterprise
	// KindPlugin is an installed plugin method (has index/supported/placeholder).
	KindPlugin
)

// Method is one catalog row (the source dict, same keys per kind).
type Method struct {
	Kind     MethodKind
	ID       string
	Provider string
	Name     string
	Label    string
	// Type is the declared method type: "oauth" for native rows; for plugin
	// rows the raw native JSON value (string, nil, number, ...).
	Type   any
	Native bool
	// Site is the native site ("zai"/"bigmodel") or nil.
	Site        any
	Index       int
	Supported   bool
	Placeholder string
}

// SiteInput reports the Copilot Enterprise host prompt.
func (m Method) SiteInput() bool { return m.Kind == KindEnterprise }

// Object returns the source row dict, keys in source order.
func (m Method) Object() *Object {
	o := Obj("id", m.ID, "provider", m.Provider, "name", m.Name, "label", m.Label, "type", m.Type, "native", m.Native)
	switch m.Kind {
	case KindNative:
		o.Set("site", m.Site)
	case KindEnterprise:
		o.Set("site_input", true)
	case KindPlugin:
		o.Set("index", IntOf(m.Index))
		o.Set("supported", m.Supported)
		o.Set("placeholder", m.Placeholder)
	}
	return o
}

// pyIter is iteration over `v or []` for the JSON value kinds.
func pyIter(v any) ([]any, error) {
	if !truthy(v) {
		return nil, nil
	}
	switch x := v.(type) {
	case []any:
		return x, nil
	case string:
		rs := runes(x)
		out := make([]any, len(rs))
		for i, r := range rs {
			out[i] = fromRunes([]rune{r})
		}
		return out, nil
	case *Object:
		out := make([]any, 0, x.Len())
		for _, k := range x.keys {
			out = append(out, k)
		}
		return out, nil
	}
	return nil, typeError() // int/float/True are not iterable
}

// Catalog is the source catalog(state): every method declared by installed
// native plugins, plus the native sign-ins not moved into a plugin.
func Catalog(state any) ([]Method, error) {
	st, ok := state.(*Object)
	if !ok {
		return nil, authErr("认证目录暂不可用。")
	}
	movedItems, err := pyIter(st.Get("onPlugins"))
	if err != nil {
		return nil, err
	}
	moved := map[string]bool{}
	for _, it := range movedItems {
		switch v := it.(type) {
		case []any, *Object:
			return nil, typeError() // unhashable
		case string:
			moved[v] = true
		}
	}
	var methods []Method
	for _, b := range Builtins {
		if moved[b.Provider] {
			continue
		}
		if b.Provider == "zcode" {
			for _, v := range [][2]string{{"zai", "Z.ai"}, {"bigmodel", "智谱 BigModel"}} {
				methods = append(methods, Method{Kind: KindNative, ID: "native:" + b.Provider + ":" + v[0],
					Provider: b.Provider, Name: v[1], Label: "网页登录 / 设备授权", Type: "oauth", Native: true, Site: v[0]})
			}
		} else {
			methods = append(methods, Method{Kind: KindNative, ID: "native:" + b.Provider,
				Provider: b.Provider, Name: b.Name, Label: "网页登录 / 设备授权", Type: "oauth", Native: true})
		}
		if b.Provider == "copilot" {
			methods = append(methods, Method{Kind: KindEnterprise, ID: "native:copilot-enterprise", Provider: "copilot",
				Name: "GitHub Copilot Enterprise", Label: "企业设备授权", Type: "oauth", Native: true})
		}
	}
	plugins, err := pyIter(st.Get("plugins"))
	if err != nil {
		return nil, err
	}
	for _, raw := range plugins {
		item, ok := raw.(*Object)
		if !ok {
			continue
		}
		provider, ok := item.Get("pid").(string)
		if !ok || !safeID.MatchString(provider) {
			continue
		}
		ms, err := pyIter(item.Get("methods"))
		if err != nil {
			return nil, err
		}
		for index, rawm := range ms {
			method, ok := rawm.(*Object)
			if !ok {
				continue
			}
			kind := method.Get("type")
			name := item.Get("name")
			if !truthy(name) {
				name = provider
			}
			label := method.Get("label")
			if !truthy(label) {
				label = kind
				if !truthy(label) {
					label = "其他认证"
				}
			}
			methods = append(methods, Method{Kind: KindPlugin, ID: "plugin:" + provider + ":" + itoa(index),
				Provider: provider, Name: head(pyStr(name), 100), Label: head(pyStr(label), 160),
				Type: kind, Native: false, Index: index,
				Supported:   pyEqStr(kind, "oauth") || pyEqStr(kind, "api"),
				Placeholder: head(pyStr(orEmpty(method.Get("placeholder"))), 200)})
		}
	}
	return methods, nil
}

func orEmpty(v any) any {
	if truthy(v) {
		return v
	}
	return ""
}

func itoa(n int) string { return IntOf(n).s }

// MethodsJSON is json.dumps(rows).
func MethodsJSON(ms []Method) string {
	objs := make([]*Object, len(ms))
	for i, m := range ms {
		objs[i] = m.Object()
	}
	return Dumps(objs)
}
