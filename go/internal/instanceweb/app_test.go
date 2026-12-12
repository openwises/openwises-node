package instanceweb

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"text/template"
)

func TestAutoEscapeIsStructural(t *testing.T) {
	tr, err := LoadTranslator()
	if err != nil {
		t.Fatal(err)
	}
	r := &Renderer{trans: tr}
	tm := template.Must(template.New("x").Funcs(r.funcs("en", nil, nil)).Parse(
		`{{.raw}}|{{.safe}}|{{printf "%s" .raw}}|{{tojson .raw}}|{{$v := .raw}}{{$v}}`))
	addEscape(tm.Tree.Root)
	var b strings.Builder
	if err := tm.Execute(&b, map[string]any{"raw": `<a href='x'>&"`, "safe": Safe("<b>")}); err != nil {
		t.Fatal(err)
	}
	want := `&lt;a href=&#39;x&#39;&gt;&amp;&#34;|<b>|&lt;a href=&#39;x&#39;&gt;&amp;&#34;|"<a href='x'>&\""|&lt;a href=&#39;x&#39;&gt;&amp;&#34;`
	if b.String() != want {
		t.Fatalf("got  %s\nwant %s", b.String(), want)
	}
}

func TestLoginThrottleAndFallback(t *testing.T) {
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "base")
	sess := NewOMap()
	sess.Set("csrf", "c")
	cookie, _ := a.Signer.Dumps(sess, g.T0)
	post := func() *http.Response {
		f := url.Values{"csrf": {"c"}, "username": {"alice"}, "password": {"wrong"}}
		req := httptest.NewRequest("POST", "/portal/login", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept-Language", "en")
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		req.RemoteAddr = "198.51.100.7:1"
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec.Result()
	}
	for i := 0; i < 10; i++ {
		post()
	}
	res := post()
	var got string
	for _, c := range res.Cookies() {
		if c.Name == sessionCookie {
			v, err := a.Signer.Loads(c.Value, -1, g.T0)
			if err != nil {
				t.Fatal(err)
			}
			got = v.(*OMap).Str("error")
		}
	}
	// Password sign-in is retired on nodes (node_signin.go): every post
	// gets the main-site sign-in message, never a password check.
	if got != "Sign in with your OpenWises account." {
		t.Fatalf("retired sign-in message %q", got)
	}

	// Unported routes reach the fallback; ported ones never do.
	hit := ""
	a.Fallback = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = r.URL.Path; w.WriteHeader(299) })
	for path, want := range map[string]string{"/admin/users": "/admin/users", "/no-such-page": "/no-such-page", "/admin/server": "", "/admin/software": "", "/healthz": ""} {
		hit = ""
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if hit != want {
			t.Errorf("%s: fallback hit %q, want %q", path, hit, want)
		}
	}
}

func TestOpenInPlaceAddsNoSchema(t *testing.T) {
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "base")
	before, err := a.Store.Rows(t.Context(), "SELECT type,name,sql FROM sqlite_master ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range g.Scenarios {
		if sc.World != "base" || sc.Method != "GET" {
			continue
		}
		req := httptest.NewRequest("GET", sc.Path, nil)
		for k, v := range sc.Headers {
			req.Header.Set(k, v)
		}
		a.ServeHTTP(httptest.NewRecorder(), req)
	}
	after, _ := a.Store.Rows(t.Context(), "SELECT type,name,sql FROM sqlite_master ORDER BY name")
	if len(before) != len(after) {
		t.Fatalf("schema changed: %d -> %d objects", len(before), len(after))
	}
}

func TestTranslatorEnglishFallbackForNewLanguage(t *testing.T) {
	tr, err := LoadTranslator()
	if err != nil {
		t.Fatal(err)
	}
	tr.Languages = append(tr.Languages, Language{Code: "ja", Label: "日本語", Prefixes: []string{"ja"}})
	tr.tables["ja"] = map[string]string{"登录": "ログイン"}
	if got := tr.T("登录", "ja"); got != "ログイン" {
		t.Fatalf("ja table: %q", got)
	}
	if got, want := tr.T("用户名或密码不对", "ja"), tr.T("用户名或密码不对", "en"); got != want {
		t.Fatalf("missing ja translation should fall back to English: %q vs %q", got, want)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept-Language", "ja-JP")
	if got := tr.GetLang(r); got != "ja" {
		t.Fatalf("negotiated %q", got)
	}
}
