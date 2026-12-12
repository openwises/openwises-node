package instanceweb

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/legacybrand"
)

// Golden replay: testdata/golden.json was produced by running the real
// Python instance (go/fixtures/generate_instanceweb_golden.py). Each
// scenario seeds the same SQLite state, sends the same request (with the
// Python-signed session cookie) and must produce the same status,
// headers, Set-Cookie lines (exact bytes, expires= normalized) and body
// bytes.

type goldenScenario struct {
	// shellRedesigned: the page keeps its logic but renders in the node's
	// openwises.com shell (node_signin_golden_test.go); its body is not
	// compared, everything else is.
	shellRedesigned bool
	Name            string               `json:"name"`
	World           string               `json:"world"`
	Method          string               `json:"method"`
	Path            string               `json:"path"`
	Headers         map[string]string    `json:"headers"`
	Form            map[string]string    `json:"form"`
	Status          int                  `json:"status"`
	ResponseHeaders map[string]string    `json:"response_headers"`
	SetCookies      []string             `json:"set_cookies"`
	Body            string               `json:"body"`
	ReqSQL          string               `json:"req_sql"`
	ReqBody         *string              `json:"req_body"`
	ReqContentType  string               `json:"req_content_type"`
	ReqFiles        map[string][3]string `json:"req_files"`
	BodyB64         string               `json:"body_b64"`
	DBAfter         [][][]any            `json:"db_after"`
	DBAfterQueries  []string             `json:"db_after_queries"`
	SideCalls       []map[string]any     `json:"side_calls"`
	OAuthCalls      []struct {
		URL   string            `json:"url"`
		Data  map[string]string `json:"data"`
		Token *string           `json:"token"`
	} `json:"oauth_calls"`
}

type golden struct {
	T0         int64  `json:"t0"`
	UIVersion  string `json:"ui_version"`
	SessionHex string `json:"session_secret_hex"`
	MasterHex  string `json:"master_key_hex"`
	Worlds     map[string]struct {
		Env map[string]string `json:"env"`
		SQL string            `json:"sql"`
	} `json:"worlds"`
	Scenarios []goldenScenario `json:"scenarios"`
	Usage     []struct {
		TokensUsed int64    `json:"tokens_used"`
		TokensCap  *int64   `json:"tokens_cap"`
		CostUsed   float64  `json:"cost_used"`
		CostCap    *float64 `json:"cost_cap"`
		Window     string   `json:"window"`
		Period     string   `json:"period"`
	} `json:"usage"`
	OAuthJSON    map[string]json.RawMessage `json:"oauth_json"`
	SessionDumps []struct {
		ObjJSON string `json:"obj_json"`
		Cookie  string `json:"cookie"`
	} `json:"session_dumps"`
	SessionLoads []struct {
		Cookie string `json:"cookie"`
		MaxAge int64  `json:"max_age"`
		Now    int64  `json:"now"`
		OK     bool   `json:"ok"`
	} `json:"session_loads"`
	LangPaths []struct{ In, Out string } `json:"lang_paths"`
	GetLang   []struct {
		Headers map[string]string `json:"headers"`
		Cookie  *string           `json:"cookie"`
		Lang    string            `json:"lang"`
	} `json:"get_lang"`
	Branding  []struct{ In, Out string }     `json:"branding"`
	Translate []struct{ Key, Zh, En string } `json:"translate"`
	Fmt       struct {
		TokenCap []struct {
			V    *float64 `json:"v"`
			Lang string   `json:"lang"`
			Out  string   `json:"out"`
		} `json:"token_cap"`
		Cost []struct {
			V    *float64 `json:"v"`
			Lang string   `json:"lang"`
			Out  string   `json:"out"`
		} `json:"cost"`
		Period []struct {
			W    string            `json:"w"`
			Lang string            `json:"lang"`
			Out  map[string]string `json:"out"`
		} `json:"period"`
	} `json:"fmt"`
}

func loadGolden(t *testing.T) *golden {
	t.Helper()
	raw, err := legacybrand.ReadFixture("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	applyDivergences(t, "golden.json", &g)
	return &g
}

type fakeGateway struct{ rows []UsageRow }

func (f fakeGateway) Usage(_ context.Context, keyID string) ([]UsageRow, error) {
	if keyID == "kid1" {
		return f.rows, nil
	}
	return nil, ErrGatewayUnavailable
}

type oauthCall struct {
	url, body, auth string
}

type fakeProviders struct {
	g     *golden
	calls []oauthCall
}

func (f *fakeProviders) RoundTrip(r *http.Request) (*http.Response, error) {
	body := ""
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	}
	u := r.URL.String()
	if r.Method == http.MethodPost {
		u = strings.SplitN(u, "?", 2)[0]
	}
	f.calls = append(f.calls, oauthCall{u, body, r.Header.Get("Authorization")})
	raw, ok := f.g.OAuthJSON[u]
	status := 200
	if !ok {
		status, raw = 404, json.RawMessage(`{}`)
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(raw)), Header: http.Header{}, Request: r}, nil
}

func goldenApp(t *testing.T, g *golden, world string) (*App, *fakeProviders) {
	t.Helper()
	dir := t.TempDir()
	data, cfg := filepath.Join(dir, "data"), filepath.Join(dir, "cfg")
	os.MkdirAll(data, 0o700)
	os.MkdirAll(cfg, 0o700)
	sec, _ := hex.DecodeString(g.SessionHex)
	mk, _ := hex.DecodeString(g.MasterHex)
	os.WriteFile(filepath.Join(cfg, "session.secret"), sec, 0o600)
	os.WriteFile(filepath.Join(cfg, "master.key"), mk, 0o600)
	w := g.Worlds[world]
	db, err := sql.Open("sqlite", "file:"+filepath.Join(data, "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(w.SQL); err != nil {
		t.Fatalf("seed %s: %v", world, err)
	}
	db.Close()
	env := map[string]string{}
	for k, v := range w.Env {
		env[k] = v
	}
	env["PLATFORM_DATA_DIR"], env["PLATFORM_CONFIG_DIR"] = data, cfg
	s, err := LoadSettings(func(k string) string { return env[k] }, dir)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(Options{Settings: s, UIVersion: g.UIVersion})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Store.Close() })
	a.Pages.loc = time.UTC
	a.Now = func() time.Time { return time.Unix(g.T0, 0) }
	n := 0
	a.Token = func(nb int) string { n++; return fmt.Sprintf("tok%dx%d", n, nb) }
	prov := &fakeProviders{g: g}
	a.HTTP = &http.Client{Transport: prov}
	var rows []UsageRow
	for _, u := range g.Usage {
		r := UsageRow{Window: u.Window, Period: u.Period, TokensUsed: u.TokensUsed, CostUsed: u.CostUsed}
		if u.TokensCap != nil {
			r.TokensCap = *u.TokensCap
		}
		if u.CostCap != nil {
			r.CostCap = *u.CostCap
		}
		rows = append(rows, r)
	}
	a.Gateway = fakeGateway{rows}
	a.LookupHome = func(string) (string, bool) { return "", false }
	a.Logf = t.Logf
	return a, prov
}

var expiresRE = regexp.MustCompile(`expires=[^;]+`)

func TestGoldenScenarios(t *testing.T) {
	g := loadGolden(t)
	// these scenarios predate the per-user API grant; its hidden state is
	// tested in api_access_user_test.go
	replayGolden(t, g, func(t *testing.T, a *App, _ *goldenScenario) { grantAPIAll(t, a) })
}

// loadGoldenFile loads an area golden (testdata/golden_<area>.json).
func loadGoldenFile(t *testing.T, name string) *golden {
	t.Helper()
	raw, err := legacybrand.ReadFixture(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	applyDivergences(t, name, &g)
	return &g
}

// goldenSetup lets an area wire its fakes (gateway keys, payment
// transport, mailer ...) before each scenario. sc is the scenario.
type goldenSetup func(t *testing.T, a *App, sc *goldenScenario)

// goldenNormalize maps both sides of the body and Set-Cookie comparisons
// (e.g. decoding itsdangerous tokens whose zlib bytes differ between Go
// and CPython). Register per golden before calling replayGolden.
var goldenNormalize = map[*golden]func(string) string{}

// goldenDBNormalize, when set for a golden, rewrites the Go side of each
// db_after result (JSON) before comparison; used only for declared release
// deltas (see wire_gateway_test.go).
var goldenDBNormalize = map[*golden]func(query, gotJSON string) string{}

// goldenAfter runs after each scenario's standard checks (e.g. comparing
// recorded side calls against sc.SideCalls).
var goldenAfter = map[*golden]goldenSetup{}

// replayGolden replays every scenario of g; setup may be nil. Register an
// after-check with goldenAfter[g] = fn before calling.
func replayGolden(t *testing.T, g *golden, setup goldenSetup) {
	for _, sc := range g.Scenarios {
		sc := sc
		t.Run(sc.Name, func(t *testing.T) {
			a, prov := goldenApp(t, g, sc.World)
			if sc.ReqSQL != "" {
				if _, err := a.Store.DB.Exec(sc.ReqSQL); err != nil {
					t.Fatalf("scenario sql: %v", err)
				}
			}
			if setup != nil {
				setup(t, a, &sc)
			}
			var body io.Reader
			contentType := ""
			switch {
			case sc.ReqBody != nil:
				body, contentType = strings.NewReader(*sc.ReqBody), sc.ReqContentType
			case sc.ReqFiles != nil:
				var buf bytes.Buffer
				mw := multipart.NewWriter(&buf)
				for k, v := range sc.Form {
					mw.WriteField(k, v)
				}
				for field, f := range sc.ReqFiles {
					data, _ := base64.StdEncoding.DecodeString(f[1])
					h := textproto.MIMEHeader{}
					h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, field, f[0]))
					h.Set("Content-Type", f[2])
					part, _ := mw.CreatePart(h)
					part.Write(data)
				}
				mw.Close()
				body, contentType = &buf, mw.FormDataContentType()
			case sc.Form != nil:
				f := url.Values{}
				for k, v := range sc.Form {
					f.Set(k, v)
				}
				body, contentType = strings.NewReader(f.Encode()), "application/x-www-form-urlencoded"
			}
			req := httptest.NewRequest(sc.Method, "https://node.example.invalid"+sc.Path, body)
			req.RemoteAddr = "testclient:50000"
			for k, v := range sc.Headers {
				if strings.EqualFold(k, "content-type") {
					continue
				}
				req.Header.Set(k, v)
			}
			if contentType != "" {
				req.Header.Set("Content-Type", contentType)
			}
			rec := httptest.NewRecorder()
			a.ServeHTTP(rec, req)
			res := rec.Result()
			if res.StatusCode != sc.Status {
				t.Fatalf("status %d, want %d; body %q", res.StatusCode, sc.Status, rec.Body.String())
			}
			got := map[string]string{}
			var cookies []string
			for k, vs := range res.Header {
				lk := strings.ToLower(k)
				switch lk {
				case "set-cookie":
					for _, v := range vs {
						cookies = append(cookies, expiresRE.ReplaceAllString(v, "expires=<NOW>"))
					}
				case "content-length":
				default:
					got[lk] = strings.Join(vs, ", ")
				}
			}
			if !mapsEqual(got, sc.ResponseHeaders) {
				t.Errorf("headers\n got %v\nwant %v", got, sc.ResponseHeaders)
			}
			// zlib-compressed session payloads ("." prefix) are compared
			// decoded: Go's deflate stream differs from CPython's zlib.
			sec, _ := hex.DecodeString(g.SessionHex)
			norm := func(list []string) string {
				out := make([]string, len(list))
				for i, c := range list {
					out[i] = normalizeCompressed(NewSigner(sec, "session"), c)
					if f := goldenNormalize[g]; f != nil {
						out[i] = f(out[i])
					}
				}
				return strings.Join(out, "\n")
			}
			if norm(cookies) != norm(sc.SetCookies) {
				t.Errorf("set-cookie\n got %q\nwant %q", cookies, sc.SetCookies)
			}
			want := sc.Body
			if sc.BodyB64 != "" {
				raw, _ := base64.StdEncoding.DecodeString(sc.BodyB64)
				want = string(raw)
			}
			b := owLinkCardRE.ReplaceAllString(rec.Body.String(), "") // node_admins.go, not in Python
			b, want = stripChrome(b), stripChrome(want)               // site_chrome.go, compared in site_chrome_test.go
			b, want = stripSettingsHelp(b), stripSettingsHelp(want)   // 1.0.16: 8-language help panels, help8_test.go
			if f := goldenNormalize[g]; f != nil {
				b, want = f(b), f(want)
			}
			b, want = goldenAdminChrome(b), goldenAdminChrome(want)
			if b != want && !sc.shellRedesigned {
				t.Errorf("body differs (%d vs %d bytes) at %s", len(b), len(want), firstDiff(b, want))
				if d := os.Getenv("INSTANCEWEB_DUMP"); d != "" {
					os.WriteFile(filepath.Join(d, sc.Name+".go.html"), []byte(b), 0o644)
					os.WriteFile(filepath.Join(d, sc.Name+".py.html"), []byte(want), 0o644)
				}
			}
			for i, q := range sc.DBAfterQueries {
				rows, err := a.Store.DB.Query(q)
				if err != nil {
					t.Fatalf("db_after %q: %v", q, err)
				}
				gotRows := [][]any{}
				cols, _ := rows.Columns()
				for rows.Next() {
					vals := make([]any, len(cols))
					ptrs := make([]any, len(cols))
					for j := range vals {
						ptrs[j] = &vals[j]
					}
					rows.Scan(ptrs...)
					for j, v := range vals {
						if b, ok := v.([]byte); ok {
							vals[j] = string(b)
						}
					}
					gotRows = append(gotRows, vals)
				}
				rows.Close()
				gj, _ := json.Marshal(gotRows)
				if norm := goldenDBNormalize[g]; norm != nil {
					gj = []byte(norm(q, string(gj)))
				}
				wj, _ := json.Marshal(sc.DBAfter[i])
				if !jsonEquivalent(gj, wj) {
					t.Errorf("db_after %q\n got %s\nwant %s", q, gj, wj)
				}
			}
			if after := goldenAfter[g]; after != nil {
				after(t, a, &sc)
			}
			if len(prov.calls) != len(sc.OAuthCalls) {
				t.Fatalf("oauth calls %d, want %d: %+v", len(prov.calls), len(sc.OAuthCalls), prov.calls)
			}
			for i, want := range sc.OAuthCalls {
				c := prov.calls[i]
				if c.url != want.URL {
					t.Errorf("oauth call %d url %q want %q", i, c.url, want.URL)
				}
				if want.Data != nil {
					vals, _ := url.ParseQuery(c.body)
					for k, v := range want.Data {
						if vals.Get(k) != v {
							t.Errorf("oauth call %d %s=%q want %q", i, k, vals.Get(k), v)
						}
					}
				}
				if want.Token != nil && c.auth != "Bearer "+*want.Token {
					t.Errorf("oauth call %d auth %q", i, c.auth)
				}
			}
		})
	}
}

// jsonEquivalent compares two JSON documents numerically (1 == 1.0).
func jsonEquivalent(a, b []byte) bool {
	a, b = []byte(normBrand(string(a))), []byte(normBrand(string(b)))
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func firstDiff(a, b string) string {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			lo := i - 80
			if lo < 0 {
				lo = 0
			}
			hiA, hiB := i+80, i+80
			if hiA > len(a) {
				hiA = len(a)
			}
			if hiB > len(b) {
				hiB = len(b)
			}
			return fmt.Sprintf("byte %d\n go: %q\n py: %q", i, a[lo:hiA], b[lo:hiB])
		}
	}
	return fmt.Sprintf("byte %d (length)", n)
}

func TestGoldenSessionSerializer(t *testing.T) {
	g := loadGolden(t)
	sec, _ := hex.DecodeString(g.SessionHex)
	s := NewSigner(sec, "session")
	for _, v := range g.SessionDumps {
		obj, err := parsePyJSON([]byte(v.ObjJSON))
		if err != nil {
			t.Fatal(err)
		}
		// Python -> Go
		got, err := s.Loads(v.Cookie, -1, g.T0)
		if err != nil {
			t.Fatalf("loads %s: %v", v.Cookie, err)
		}
		a, _ := pyJSON(got, false)
		b, _ := pyJSON(obj, false)
		if !bytes.Equal(a, b) {
			t.Errorf("decoded %s != %s", a, b)
		}
		// Go -> identical bytes (uncompressed) or a Go-decodable token.
		mine, err := s.Dumps(obj, g.T0)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(v.Cookie, ".") {
			// Python compressed; Go may or may not (different deflate
			// ratio). Either way the token must decode to the same value.
			back, err := s.Loads(mine, -1, g.T0)
			if err != nil {
				t.Errorf("compressed round trip: %v %q", err, mine)
			}
			c, _ := pyJSON(back, false)
			if !bytes.Equal(c, b) {
				t.Errorf("compressed round trip %s", c)
			}
		} else if mine != v.Cookie {
			t.Errorf("dumps\n got %s\nwant %s", mine, v.Cookie)
		}
	}
	for _, v := range g.SessionLoads {
		_, err := s.Loads(v.Cookie, v.MaxAge, v.Now)
		if (err == nil) != v.OK {
			t.Errorf("loads %q max_age=%d now=%d: err=%v want ok=%v", v.Cookie, v.MaxAge, v.Now, err, v.OK)
		}
	}
}

func TestGoldenLanguage(t *testing.T) {
	g := loadGolden(t)
	tr, err := LoadTranslator()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range g.LangPaths {
		if got := languageReturnPath(v.In, "https://node.example.invalid"); got != v.Out {
			t.Errorf("languageReturnPath(%q) = %q, want %q", v.In, got, v.Out)
		}
	}
	for _, v := range g.GetLang {
		r := httptest.NewRequest("GET", "/", nil)
		for k, h := range v.Headers {
			r.Header.Set(k, h)
		}
		if v.Cookie != nil {
			r.AddCookie(&http.Cookie{Name: "lang", Value: *v.Cookie})
		}
		if got := tr.GetLang(r); got != v.Lang {
			t.Errorf("GetLang(%v, %v) = %q, want %q", v.Headers, v.Cookie, got, v.Lang)
		}
	}
	for _, v := range g.Branding {
		if got := ChineseProductText(v.In); normBrand(got) != normBrand(v.Out) {
			t.Errorf("ChineseProductText(%q) = %q, want %q", v.In, got, v.Out)
		}
	}
	for _, v := range g.Translate {
		if got := tr.T(v.Key, "zh"); normBrand(got) != normBrand(v.Zh) {
			t.Errorf("T(%q, zh) = %q, want %q", v.Key, got, v.Zh)
		}
		if got := tr.T(v.Key, "en"); got != v.En {
			t.Errorf("T(%q, en) = %q, want %q", v.Key, got, v.En)
		}
	}
}

func goldenNum(v *float64) any {
	if v == nil {
		return nil
	}
	if *v == float64(int64(*v)) && !strings.Contains(fmt.Sprint(*v), ".") {
		return int64(*v)
	}
	return *v
}

func TestGoldenFormatters(t *testing.T) {
	g := loadGolden(t)
	raw, _ := legacybrand.ReadFixture("testdata/golden.json")
	// Distinguish ints from floats exactly as Python had them.
	var shape struct {
		Fmt struct {
			TokenCap []struct {
				V json.RawMessage `json:"v"`
			} `json:"token_cap"`
			Cost []struct {
				V json.RawMessage `json:"v"`
			} `json:"cost"`
		} `json:"fmt"`
	}
	json.Unmarshal(raw, &shape)
	num := func(m json.RawMessage) any {
		v, _ := parsePyJSON(m)
		return v
	}
	for i, v := range g.Fmt.TokenCap {
		if got := portalTokenCap(num(shape.Fmt.TokenCap[i].V), v.Lang); got != v.Out {
			t.Errorf("token_cap(%s, %s) = %q, want %q", shape.Fmt.TokenCap[i].V, v.Lang, got, v.Out)
		}
	}
	for i, v := range g.Fmt.Cost {
		if got := portalCost(num(shape.Fmt.Cost[i].V), v.Lang); got != v.Out {
			t.Errorf("cost(%s, %s) = %q, want %q", shape.Fmt.Cost[i].V, v.Lang, got, v.Out)
		}
	}
	for _, v := range g.Fmt.Period {
		got := usagePeriod(v.W, v.Lang)
		keys := []string{"label", "start", "end"}
		sort.Strings(keys)
		for _, k := range keys {
			if pyStr(got[k]) != v.Out[k] {
				t.Errorf("usage_period(%q,%s)[%s] = %q, want %q", v.W, v.Lang, k, got[k], v.Out[k])
			}
		}
	}
}

// Session cookies are compared decoded (payload JSON + timestamp), whether
// or not either side zlib-compressed them: Go's deflate output length
// differs from CPython's, so the "compress when shorter" choice can differ
// near the threshold.
var sessionValueRE = regexp.MustCompile(`^apl_session=([^;]+)`)

func normalizeCompressed(s *Signer, cookie string) string {
	m := sessionValueRE.FindStringSubmatch(cookie)
	if m == nil {
		return cookie
	}
	v, err := s.Loads(m[1], -1, 0)
	if err != nil {
		return cookie
	}
	b, _ := pyJSON(v, false)
	parts := strings.Split(m[1], ".")
	return "apl_session=<zlib " + string(b) + " ts=" + parts[len(parts)-2] + ">" + cookie[len(m[0]):]
}

var settingsHelpRE = regexp.MustCompile(`(?s)\s*<details class="settings-help".*?</details>`)

// stripSettingsHelp drops the settings help panels: 1.0.16 shows a tab per
// site language (8) where the Python reference had English/中文.
func stripSettingsHelp(s string) string {
	return settingsHelpRE.ReplaceAllString(s, `<details class="settings-help"></details>`)
}
