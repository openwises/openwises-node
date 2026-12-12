package instanceweb

import (
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"text/template"
	"text/template/parse"
)

// safeProducers is the complete allow-list of template functions that
// may return Safe (trusted HTML) and therefore pass through the appended
// _e unescaped. Adding a name here is a security review decision.
var safeProducers = map[string]bool{
	"tojson":       true, // JSON with <, >, &, ' as \u escapes (Jinja htmlsafe_json_dumps)
	"forceescape":  true, // escapes its input itself
	"help":         true, // builds markup from escaped arguments
	"render_block": true, // output of another fully escaped template
	"helptip":      true, // sitekit.HelpTip: fixed markup, the tip text html-escaped
	// site_chrome.go: sitekit chrome; account slot is fixed text, data only picks lang, path and the centre origin.
	"chrome_head": true, "chrome_header": true, "chrome_footer": true,
}

// TestEveryOutputActionIsEscaped walks every parsed template of every page
// set and fails if any output action does not end in the _e command.
func TestEveryOutputActionIsEscaped(t *testing.T) {
	tr, err := LoadTranslator()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRenderer(tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	actions := 0
	for page, set := range r.sets {
		for _, tm := range set.Templates() {
			if tm.Tree == nil {
				continue
			}
			walkActions(tm.Tree.Root, func(a *parse.ActionNode) {
				actions++
				if len(a.Pipe.Decl) > 0 {
					return // assignment, produces no output
				}
				last := a.Pipe.Cmds[len(a.Pipe.Cmds)-1]
				id, ok := last.Args[0].(*parse.IdentifierNode)
				if !ok || id.Ident != "_e" || len(last.Args) != 1 {
					t.Errorf("%s/%s: output action %s does not end in _e", page, tm.Name(), a)
				}
			})
		}
	}
	if actions < 500 {
		t.Fatalf("walked only %d actions; templates not loaded?", actions)
	}
}

// TestSafeProducersAllowList fails if any template function other than
// the named allow-list can return Safe.
func TestSafeProducersAllowList(t *testing.T) {
	tr, _ := LoadTranslator()
	r := &Renderer{trans: tr}
	safeType := reflect.TypeOf(Safe(""))
	for name, fn := range r.funcs("en", nil, nil) {
		ft := reflect.TypeOf(fn)
		for i := 0; i < ft.NumOut(); i++ {
			out := ft.Out(i)
			if (out == safeType || out.Kind() == reflect.Interface) && name != "_e" && !safeProducers[name] {
				if out.Kind() == reflect.Interface {
					// any-returning helpers pass values through; they must
					// never be fed Safe values they did not receive.
					continue
				}
				t.Errorf("func %q returns Safe but is not in safeProducers", name)
			}
		}
	}
}

func walkActions(n parse.Node, f func(*parse.ActionNode)) {
	switch x := n.(type) {
	case *parse.ListNode:
		if x == nil {
			return
		}
		for _, c := range x.Nodes {
			walkActions(c, f)
		}
	case *parse.ActionNode:
		f(x)
	case *parse.IfNode:
		walkActions(x.List, f)
		walkActions(x.ElseList, f)
	case *parse.RangeNode:
		walkActions(x.List, f)
		walkActions(x.ElseList, f)
	case *parse.WithNode:
		walkActions(x.List, f)
		walkActions(x.ElseList, f)
	}
}

const xssPayload = `"><script>alert('x')</script>&amp;'`
const xssEscaped = `&#34;&gt;&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;amp;&#39;`

// TestXSSContexts renders a user-controlled value in a text node, a quoted
// attribute value and a URL attribute through the production escaping
// pipeline.
func TestXSSContexts(t *testing.T) {
	tr, _ := LoadTranslator()
	r := &Renderer{trans: tr}
	tm := template.Must(template.New("x").Funcs(r.funcs("en", nil, nil)).Parse(
		`<p>{{.v}}</p><input value="{{.v}}"><a href="/portal?next={{.v}}">x</a><a href="{{.v}}">y</a>`))
	addEscape(tm.Tree.Root)
	var b strings.Builder
	if err := tm.Execute(&b, map[string]any{"v": xssPayload}); err != nil {
		t.Fatal(err)
	}
	want := `<p>` + xssEscaped + `</p><input value="` + xssEscaped + `"><a href="/portal?next=` + xssEscaped +
		`">x</a><a href="` + xssEscaped + `">y</a>`
	if b.String() != want {
		t.Fatalf("got  %s\nwant %s", b.String(), want)
	}
}

// TestXSSRealPortal puts the payload into user-editable fields (display
// name, e-mail, username) and checks the real /portal page never echoes it
// raw.
func TestXSSRealPortal(t *testing.T) {
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "ssh")
	if _, err := a.Store.DB.Exec(`UPDATE users SET email=? WHERE id=5`, xssPayload); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store.DB.Exec(`INSERT INTO user_profiles(user_id,display_name,timezone,avatar_file,updated_at)
		VALUES(5,?,'UTC','',1) ON CONFLICT(user_id) DO UPDATE SET display_name=excluded.display_name`, xssPayload); err != nil {
		t.Fatal(err)
	}
	sess := NewOMap()
	sess.Set("role", "user")
	sess.Set("uid", int64(5))
	row, _ := a.Store.Row(t.Context(), "SELECT password_hash FROM users WHERE id=5")
	sess.Set("pw", last12(pyStr(row["password_hash"])))
	sess.Set("csrf", "c")
	cookie, _ := a.Signer.Dumps(sess, g.T0)
	req := httptest.NewRequest("GET", "/portal", nil)
	req.Header.Set("Cookie", "apl_session="+cookie+"; lang=en")
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	if strings.Contains(body, "<script>alert(") {
		t.Fatal("raw payload rendered")
	}
	if n := strings.Count(body, xssEscaped); n < 3 {
		t.Fatalf("escaped payload seen %d times, want >= 3 (text, pre, profile)", n)
	}
}
