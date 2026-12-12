package instanceweb

import (
	"bytes"
	"embed"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"text/template/parse"
	"time"

	"openwises/platform/internal/sitekit"
)

// Template rendering.
//
// The Python instance renders Jinja2 templates with autoescape on: every
// {{ }} output that is not Markup is HTML-escaped with markupsafe
// (& < > " ' -> &amp; &lt; &gt; &#34; &#39;), regardless of where in the
// document it lands. The port keeps that exact contract instead of using
// html/template, whose contextual escaper cannot reproduce Jinja output
// byte for byte (it strips CSS/JS comments from template text, escapes
// "+" as &#43;, JS-escapes values inside <script>, and normalizes URLs in
// href attributes) -- all of which occur in these templates.
//
// Safety is enforced structurally: after parsing, every output action in
// every template gets a final "_e" command appended to its pipeline, so a
// value can only reach the page unescaped if it is a Safe (Markup) value
// produced by this package (tojson, render_block, help, forceescape).
// Templates cannot opt out per action.
//
// The .tmpl files are generated from platform/app/templates by
// go/fixtures/jinja2gotmpl.py and replayed byte-for-byte against Python
// output in golden_test.go.

//go:embed templates/*.tmpl
var templateFS embed.FS

// Safe is trusted HTML (Jinja Markup).
type Safe string

var htmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;")

// Escape is markupsafe.escape for plain strings.
func Escape(s string) string { return htmlEscaper.Replace(s) }

// pyStr mirrors Python str() for the value kinds templates print.
func pyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case Safe:
		return string(x)
	case string:
		return x
	case []byte:
		return string(x)
	case bool:
		if x {
			return "True"
		}
		return "False"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return pyFloatRepr(x)
	}
	return fmt.Sprint(v)
}

func autoEscape(v any) Safe {
	if s, ok := v.(Safe); ok {
		return s
	}
	return Safe(Escape(pyStr(v)))
}

// templateNames discovers templates/*.tmpl: "base" is the layout, names
// starting with "_" are partials available to every page, the rest are
// pages.
func templateNames() (pages, partials []string, err error) {
	entries, err := templateFS.ReadDir("templates")
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		name := strings.TrimSuffix(e.Name(), ".tmpl")
		switch {
		case name == "base" || name == e.Name():
		case strings.HasPrefix(name, "_"):
			partials = append(partials, name)
		default:
			pages = append(pages, name)
		}
	}
	return pages, partials, nil
}

// Renderer holds one parsed template set per page.
type Renderer struct {
	sets  map[string]*template.Template
	trans *Translator
	loc   *time.Location
}

// The parsed template sets are immutable after parsing (Render clones a set
// before binding per-request funcs), so every Renderer shares one parse.
// Parsing per App made long test runs hold thousands of copies.
var sharedSets struct {
	sync.Once
	sets map[string]*template.Template
	err  error
}

func NewRenderer(trans *Translator, loc *time.Location) (*Renderer, error) {
	if loc == nil {
		loc = time.Local
	}
	sharedSets.Do(func() {
		r, err := parseRenderer(trans, loc)
		if err == nil {
			sharedSets.sets = r.sets
		}
		sharedSets.err = err
	})
	if sharedSets.err != nil {
		return nil, sharedSets.err
	}
	return &Renderer{sets: sharedSets.sets, trans: trans, loc: loc}, nil
}

func parseRenderer(trans *Translator, loc *time.Location) (*Renderer, error) {
	r := &Renderer{sets: map[string]*template.Template{}, trans: trans, loc: loc}
	read := func(name string) (string, error) {
		b, err := templateFS.ReadFile("templates/" + name + ".tmpl")
		return string(b), err
	}
	pageNames, partials, err := templateNames()
	if err != nil {
		return nil, err
	}
	for _, page := range pageNames {
		root := template.New("base").Funcs(r.funcs("zh", nil, nil))
		src, err := read("base")
		if err != nil {
			return nil, err
		}
		if _, err := root.Parse(src); err != nil {
			return nil, fmt.Errorf("base: %w", err)
		}
		for _, p := range append(append([]string(nil), partials...), page) {
			src, err := read(p)
			if err != nil {
				return nil, err
			}
			t := root.New(p)
			if _, err := t.Parse(src); err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
		}
		for _, t := range root.Templates() {
			if t.Tree != nil {
				addEscape(t.Tree.Root)
			}
		}
		r.sets[page] = root
	}
	return r, nil
}

func addEscape(n parse.Node) {
	switch x := n.(type) {
	case *parse.ListNode:
		if x == nil {
			return
		}
		for _, c := range x.Nodes {
			addEscape(c)
		}
	case *parse.ActionNode:
		if len(x.Pipe.Decl) == 0 {
			x.Pipe.Cmds = append(x.Pipe.Cmds, &parse.CommandNode{NodeType: parse.NodeCommand,
				Args: []parse.Node{parse.NewIdentifier("_e")}})
		}
	case *parse.IfNode:
		addEscape(x.List)
		addEscape(x.ElseList)
	case *parse.RangeNode:
		addEscape(x.List)
		addEscape(x.ElseList)
	case *parse.WithNode:
		addEscape(x.List)
		addEscape(x.ElseList)
	}
}

// Render executes page with data (the Jinja context). data must contain
// "lang".
func (r *Renderer) Render(page string, data map[string]any) (string, error) {
	set, ok := r.sets[page]
	if !ok {
		return "", fmt.Errorf("instanceweb: no template %q", page)
	}
	lang, _ := data["lang"].(string)
	t, err := set.Clone()
	if err != nil {
		return "", err
	}
	t.Funcs(r.funcs(lang, t, data))
	var b bytes.Buffer
	if err := t.ExecuteTemplate(&b, "base", data); err != nil {
		return "", err
	}
	return b.String(), nil
}

// templateFuncHooks lets area files add template functions (bound to the
// render language). Functions returning Safe must be on the allow-list in
// escape_guard_test.go.
var templateFuncHooks []func(r *Renderer, lang string) template.FuncMap

func (r *Renderer) funcs(lang string, t *template.Template, root map[string]any) template.FuncMap {
	fm := r.baseFuncs(lang, t, root)
	for _, h := range templateFuncHooks {
		for k, v := range h(r, lang) {
			fm[k] = v
		}
	}
	return fm
}

func (r *Renderer) baseFuncs(lang string, t *template.Template, root map[string]any) template.FuncMap {
	tr := func(key string) string {
		// 1.0.16: t() keys reach the other site languages through the
		// English text (langdata/ui8.json), English when not there yet
		if ul, _ := root["ui_lang"].(string); lang == "en" && ul != "" && ul != "en" && ul != "zh" {
			return l8(ul, r.trans.T(key, "en"), key)
		}
		return r.trans.T(key, lang)
	}
	tipStyled := false
	return template.FuncMap{
		"_e": autoEscape,
		"t":  tr,
		// 8 languages over a zh/en pair (ui8.go); the page language decides
		// zh/en, ui_lang the other six
		"l8": func(en, zh string) string {
			ul, _ := root["ui_lang"].(string)
			if ul == "" || (ul != "zh" && lang == "zh") {
				ul = lang
			}
			return l8(ul, en, zh)
		},
		// l8at: the same table for an explicit language (help panels that
		// show every site language side by side)
		"l8at": func(code, en, zh string) string { return l8(code, en, zh) },
		// ui8code: the site language this page speaks (zh, en or one of
		// the six over English pages)
		"ui8code": func() string {
			ul, _ := root["ui_lang"].(string)
			if lang == "zh" {
				return "zh"
			}
			if ul != "" && ul != "zh" && SiteLanguage(ul) {
				return ul
			}
			return "en"
		},
		// siteLangTabs: (code, own name) for every site language, Desktop order
		"siteLangTabs": func() []any {
			out := make([]any, 0, len(SiteLanguages))
			for _, c := range SiteLanguages {
				out = append(out, []any{c, siteLangNames[c]})
			}
			return out
		},
		"cond": func(c, a, b any) any {
			if truthy(c) {
				return a
			}
			return b
		},
		"eq": func(a, b any) bool { return pyEq(a, b) },
		"ne": func(a, b any) bool { return !pyEq(a, b) },
		"lt": func(a, b any) bool { return pyCmp(a, b) < 0 },
		"gt": func(a, b any) bool { return pyCmp(a, b) > 0 },
		"le": func(a, b any) bool { return pyCmp(a, b) <= 0 },
		"ge": func(a, b any) bool { return pyCmp(a, b) >= 0 },
		"in": pyIn,
		"add": func(a, b any) any {
			if x, ok := toFloatIf(a); ok {
				if y, ok := toFloatIf(b); ok {
					if isInt(a) && isInt(b) {
						return int64(x + y)
					}
					return x + y
				}
			}
			return pyStr(a) + pyStr(b)
		},
		"sub":    func(a, b any) any { return numOp(a, b, func(x, y float64) float64 { return x - y }) },
		"mul":    func(a, b any) any { return numOp(a, b, func(x, y float64) float64 { return x * y }) },
		"div":    func(a, b any) float64 { x, _ := toFloatIf(a); y, _ := toFloatIf(b); return x / y },
		"concat": func(a, b any) string { return pyStr(a) + pyStr(b) },
		"string": pyStr,
		"upper":  func(v any) string { return strings.ToUpper(pyStr(v)) },
		"pyformat": func(f string, v any) string {
			x, _ := toFloatIf(v)
			return fmt.Sprintf(f, x)
		},
		"strformat": func(f string, v any) string {
			if f != "{:,}" {
				panic("strformat: unsupported " + f)
			}
			n, _ := toInt64(v)
			return commaInt(n)
		},
		"default": func(v, def any, rest ...any) any {
			if len(rest) > 0 && truthy(rest[0]) {
				if !truthy(v) {
					return def
				}
				return v
			}
			if v == nil {
				return def
			}
			return v
		},
		"dict": func(kv ...any) map[string]any {
			m := map[string]any{}
			for i := 0; i+1 < len(kv); i += 2 {
				m[pyStr(kv[i])] = kv[i+1]
			}
			return m
		},
		"list": func(items ...any) []any {
			if items == nil {
				return []any{}
			}
			return items
		},
		"scope": func(base map[string]any, kv ...any) map[string]any {
			m := make(map[string]any, len(base)+len(kv)/2)
			for k, v := range base {
				m[k] = v
			}
			for i := 0; i+1 < len(kv); i += 2 {
				m[pyStr(kv[i])] = kv[i+1]
			}
			return m
		},
		"at": at,
		"dictget": func(m, k, def any) any {
			if v, ok := lookup(m, k); ok {
				return v
			}
			return def
		},
		"defined": func(v any) bool { return v != nil },
		"isnone":  func(v any) bool { return v == nil },
		"lowcap":  lowCostCap,
		"startswith": func(s, p any) bool {
			return strings.HasPrefix(pyStr(s), pyStr(p))
		},
		"replace": func(s, old, new any) string { return strings.ReplaceAll(pyStr(s), pyStr(old), pyStr(new)) },
		"tojson":  tojson,
		"forceescape": func(v any) Safe {
			return Safe(Escape(pyStr(v)))
		},
		"ts":   func(v any) string { return r.fmtTS(v, true) },
		"date": func(v any) string { return r.fmtTS(v, false) },
		"usage_period": func(window, period, lang any) map[string]any {
			return usagePeriod(pyStr(window), pyStr(lang))
		},
		"portal_token_cap": func(v, lang any) string { return portalTokenCap(v, pyStr(lang)) },
		"portal_cost":      func(v, lang any) string { return portalCost(v, pyStr(lang)) },
		"help": func(id, text any) Safe {
			label := "操作说明"
			if lang == "en" {
				label = "Help"
			}
			e := func(v any) string { return Escape(pyStr(v)) }
			return Safe(`<span class="guide-help"><button type="button" class="guide-help-trigger" aria-label="` +
				e(label) + `" aria-describedby="` + e(id) + `">?</button><span id="` + e(id) +
				`" class="guide-help-content" role="tooltip">` + e(text) + `</span></span>`)
		},
		// helptip: the site-wide 「?」 tip (sitekit.HelpTip) in the page's
		// site language; the tip style goes out with the first tip of the
		// page. Node pages render with text/template + Safe (top of this
		// file), so a tip must come from here: an html/template.HTML value
		// in the page data is escaped and shows as raw markup (P0 12-11,
		// 「云端存储」 on /admin/users/<id>).
		"helptip": func(text any) Safe {
			code := "en"
			ul, _ := root["ui_lang"].(string)
			switch {
			case lang == "zh":
				code = "zh"
			case ul != "" && ul != "zh" && SiteLanguage(ul):
				code = ul
			}
			out := sitekit.HelpTip(code, pyStr(text))
			if !tipStyled {
				tipStyled = true
				out = sitekit.HelpTipStyle + out
			}
			return Safe(out)
		},
		"render_block": func(name string) (Safe, error) {
			if t == nil {
				return "", nil
			}
			var b bytes.Buffer
			if err := t.ExecuteTemplate(&b, name, root); err != nil {
				return "", err
			}
			return Safe(b.String()), nil
		},
	}
}

func (r *Renderer) fmtTS(v any, withTime bool) string {
	f, ok := toFloatIf(v)
	if !ok || f == 0 {
		return "—"
	}
	sec, frac := math.Modf(f)
	tm := time.Unix(int64(sec), int64(frac*1e9)).In(r.loc)
	if withTime {
		return tm.Format("2006-01-02 15:04")
	}
	return tm.Format("2006-01-02")
}

func tojson(v any) (Safe, error) {
	b, err := pyJSON(v, true)
	if err != nil {
		return "", err
	}
	s := strings.NewReplacer("<", `<`, ">", `>`, "&", `&`, "'", `'`).Replace(string(b))
	return Safe(s), nil
}

// truthy mirrors Python bool().
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case Safe:
		return x != ""
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case []byte:
		return len(x) > 0
	case *OMap:
		return x.Len() > 0
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map, reflect.Slice, reflect.Array:
		return rv.Len() > 0
	case reflect.Pointer, reflect.Interface:
		return !rv.IsNil()
	}
	return true
}

func isInt(v any) bool {
	switch v.(type) {
	case int, int64, bool:
		return true
	}
	return false
}

func toFloatIf(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case float64:
		return x, true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func numOp(a, b any, op func(x, y float64) float64) any {
	x, _ := toFloatIf(a)
	y, _ := toFloatIf(b)
	if isInt(a) && isInt(b) {
		return int64(op(x, y))
	}
	return op(x, y)
}

func strOf(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case Safe:
		return string(x), true
	}
	return "", false
}

func pyEq(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if x, ok := toFloatIf(a); ok {
		if y, ok := toFloatIf(b); ok {
			return x == y
		}
		return false
	}
	if x, ok := strOf(a); ok {
		y, ok := strOf(b)
		return ok && x == y
	}
	return reflect.DeepEqual(a, b)
}

func pyCmp(a, b any) int {
	if x, ok := toFloatIf(a); ok {
		if y, ok := toFloatIf(b); ok {
			switch {
			case x < y:
				return -1
			case x > y:
				return 1
			}
			return 0
		}
	}
	x, ok1 := strOf(a)
	y, ok2 := strOf(b)
	if ok1 && ok2 {
		return strings.Compare(x, y)
	}
	panic(fmt.Sprintf("instanceweb: cannot order %T and %T", a, b))
}

func pyIn(item, container any) bool {
	switch c := container.(type) {
	case nil:
		return false
	case string, Safe:
		s, _ := strOf(c)
		sub, ok := strOf(item)
		return ok && strings.Contains(s, sub)
	case []any:
		for _, x := range c {
			if pyEq(item, x) {
				return true
			}
		}
		return false
	case []string:
		for _, x := range c {
			if pyEq(item, x) {
				return true
			}
		}
		return false
	}
	_, ok := lookup(container, item)
	return ok
}

func lookup(m, k any) (any, bool) {
	switch c := m.(type) {
	case map[string]any:
		v, ok := c[pyStr(k)]
		return v, ok
	case *OMap:
		return c.Get(pyStr(k))
	}
	return nil, false
}

func at(c, k any) any {
	switch x := c.(type) {
	case []any:
		i, ok := toInt64(k)
		if !ok {
			return nil
		}
		if i < 0 {
			i += int64(len(x))
		}
		if i < 0 || i >= int64(len(x)) {
			return nil
		}
		return x[i]
	}
	v, _ := lookup(c, k)
	return v
}

func commaInt(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

// commaFixed2 mirrors f"{value:,.2f}".
func commaFixed2(v float64) string {
	s := strconv.FormatFloat(v, 'f', 2, 64)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	intPart, frac, _ := strings.Cut(s, ".")
	n, _ := strconv.ParseInt(intPart, 10, 64)
	out := commaInt(n) + "." + frac
	if neg {
		return "-" + out
	}
	return out
}

// pyG mirrors format(value, "g").
func pyG(v float64) string {
	return strconv.FormatFloat(v, 'g', 6, 64)
}

const trackOnlyTokens = 1_000_000_000_000_000 // users.TRACK_ONLY_TOKENS = 10**15

// portalTokenCap mirrors web._portal_token_cap.
func portalTokenCap(value any, lang string) string {
	f, ok := toFloatIf(value)
	if !ok || f >= trackOnlyTokens {
		if lang == "en" {
			return "No limit set"
		}
		return "未设置上限"
	}
	if lang == "en" {
		if isInt(value) {
			n, _ := toInt64(value)
			return commaInt(n)
		}
		return commaFixedG(f)
	}
	for _, u := range []struct {
		unit string
		size float64
	}{{"亿", 100000000}, {"万", 10000}} {
		if f >= u.size {
			return pyG(f/u.size) + u.unit
		}
	}
	return pyStr(value)
}

// commaFixedG covers f"{float:,}" (repr digits with grouping) for the
// rare float token caps.
func commaFixedG(f float64) string {
	r := pyFloatRepr(f)
	intPart, frac, ok := strings.Cut(r, ".")
	if !ok || strings.ContainsAny(r, "e") {
		return r
	}
	n, _ := strconv.ParseInt(intPart, 10, 64)
	return commaInt(n) + "." + frac
}

// portalCost mirrors web._portal_cost.
func portalCost(value any, lang string) string {
	f, ok := toFloatIf(value)
	if !ok {
		if lang == "en" {
			return "No limit set"
		}
		return "未设置上限"
	}
	if 0 < f && f < 0.01 {
		if lang == "en" {
			return "Less than $0.01"
		}
		return "小于 $0.01"
	}
	return "$" + commaFixed2(f)
}

var (
	reUsageDates = regexp.MustCompile(`\d{4}-\d{2}-\d{2} \d{2}:\d{2}`)
	reUsageDay   = regexp.MustCompile(`(?i)(\d+)[- ]day`)
	reUsageHour  = regexp.MustCompile(`(?i)(\d+)[- ]hour`)
)

// usagePeriod mirrors web._usage_period. Python's \d also matches
// non-ASCII digits; gateway windows are ASCII, so RE2's \d is used.
func usagePeriod(window, lang string) map[string]any {
	dates := reUsageDates.FindAllString(window, -1)
	label := "本期用量"
	if lang == "en" {
		label = "Current billing period"
	}
	if m := reUsageDay.FindStringSubmatch(window); m != nil {
		label = "本期（" + m[1] + "天）"
		if lang == "en" {
			label = m[1] + "-day period"
		}
	} else if m := reUsageHour.FindStringSubmatch(window); m != nil {
		label = "本期（" + m[1] + "小时）"
		if lang == "en" {
			label = m[1] + "-hour period"
		}
	}
	start, end := "", ""
	if len(dates) >= 2 {
		start, end = dates[0], dates[1]
	}
	return map[string]any{"label": label, "start": start, "end": end}
}

// sortedKeys is a small helper used by tests and diagnostics.
func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
