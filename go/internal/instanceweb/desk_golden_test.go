package instanceweb

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"openwises/platform/internal/legacybrand"
)

// Golden replay for the desktop area (testdata/golden_desk.json from
// go/fixtures/generate_instanceweb_desk_golden.py). Fakes: the modproxy
// transport and gateway.usage(strict=True) record their calls; tokens,
// device IDs and DPoP nonce entropy follow the generator's deterministic
// seams. Signed consent/pending tokens are compared decoded (zlib bytes
// differ between Go and CPython; payload and timestamp must match).

type deskRecorder struct {
	mu    sync.Mutex
	calls []map[string]any
}

func (r *deskRecorder) add(m map[string]any) {
	r.mu.Lock()
	r.calls = append(r.calls, m)
	r.mu.Unlock()
}

type deskFakeModproxy struct {
	rec      *deskRecorder
	upstream []any // [status, media, body]
}

func (f *deskFakeModproxy) RoundTrip(r *http.Request) (*http.Response, error) {
	body := ""
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	}
	opt := func(k string) any {
		if v := r.Header.Get(k); v != "" {
			return v
		}
		return nil
	}
	f.rec.add(map[string]any{"call": "modproxy", "method": r.Method, "url": r.URL.String(),
		"authorization": opt("Authorization"), "accept": opt("Accept"), "host": r.Host,
		"content_type": opt("Content-Type"), "body": body})
	if f.upstream == nil {
		return nil, fmt.Errorf("no upstream configured")
	}
	status := int(f.upstream[0].(float64))
	h := http.Header{}
	h.Set("Content-Type", f.upstream[1].(string))
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(f.upstream[2].(string))),
		Request: r}, nil
}

type deskFakeUsage struct {
	rec  *deskRecorder
	rows []DeskLimit
}

func (f deskFakeUsage) UsageStrict(_ context.Context, keyID string) ([]DeskLimit, error) {
	f.rec.add(map[string]any{"call": "gateway.usage", "key_id": keyID, "strict": true})
	if keyID == "kid1" {
		return f.rows, nil
	}
	return nil, ErrGatewayUnavailable
}

type deskConstReader byte

func (c deskConstReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(c)
	}
	return len(p), nil
}

var deskTokenRE = regexp.MustCompile(`\.?[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}`)

func TestDeskGolden(t *testing.T) {
	g := loadGoldenFile(t, "golden_desk.json")
	raw, err := legacybrand.ReadFixture("testdata/golden_desk.json")
	if err != nil {
		t.Fatal(err)
	}
	var extra struct {
		SiteID    string `json:"desk_site_id"`
		Scenarios []struct {
			Name     string `json:"name"`
			Upstream []any  `json:"desk_upstream"`
		} `json:"scenarios"`
		Usage []struct {
			TokensUsed int64    `json:"tokens_used"`
			TokensCap  *int64   `json:"tokens_cap"`
			CostUsed   float64  `json:"cost_used"`
			CostCap    *float64 `json:"cost_cap"`
			Window     string   `json:"window"`
			Period     string   `json:"period"`
			Spent      bool     `json:"spent"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &extra); err != nil {
		t.Fatal(err)
	}
	upstream := map[string][]any{}
	for _, s := range extra.Scenarios {
		upstream[s.Name] = s.Upstream
	}
	var rows []DeskLimit
	for _, u := range extra.Usage {
		rows = append(rows, DeskLimit{Period: u.Period, Window: u.Window, TokensUsed: u.TokensUsed, TokensCap: u.TokensCap,
			CostUsed: u.CostUsed, CostCap: u.CostCap, Spent: u.Spent})
	}
	sec, _ := hex.DecodeString(g.SessionHex)
	signer := NewSigner(sec, "desktop-consent:https://node.example.invalid:"+extra.SiteID)
	goldenNormalize[g] = func(s string) string {
		// 1.0.13 UX lint: the device list names the app, never its raw id,
		// and links the owner without printing the user id (both sides
		// normalised to one form; Python printed the ids).
		s = deskDeviceIDRE.ReplaceAllString(s, "<td>DEVICE</td>")
		s = deskOwnerRE.ReplaceAllString(s, "${1}USER</a></td>")
		return deskTokenRE.ReplaceAllStringFunc(s, func(tok string) string {
			v, err := signer.Loads(tok, -1, 0)
			if err != nil {
				return tok
			}
			b, _ := pyJSON(v, false)
			parts := strings.Split(tok, ".")
			return "<desk-signed " + string(b) + " ts=" + parts[len(parts)-2] + ">"
		})
	}
	recs := map[*App]*deskRecorder{}
	var mu sync.Mutex
	goldenAfter[g] = func(t *testing.T, a *App, sc *goldenScenario) {
		mu.Lock()
		rec := recs[a]
		mu.Unlock()
		got, _ := json.Marshal(rec.calls)
		want, _ := json.Marshal(sc.SideCalls)
		if len(rec.calls) == 0 && len(sc.SideCalls) == 0 {
			return
		}
		if !jsonEquivalent(got, want) {
			t.Errorf("side calls\n got %s\nwant %s", got, want)
		}
	}
	replayGolden(t, g, func(t *testing.T, a *App, sc *goldenScenario) {
		n := 0
		a.Token = func(nb int) string {
			n++
			s := fmt.Sprintf("tok%dx%d", n, nb)
			for len(s) < (nb*4+2)/3 {
				s += "_"
			}
			return s
		}
		ids := 0
		rec := &deskRecorder{}
		mu.Lock()
		recs[a] = rec
		mu.Unlock()
		d := a.desk()
		d.newID = func() string { ids++; return fmt.Sprintf("6f1d2c3b-0000-4000-8000-%012d", ids) }
		d.nonceRand = deskConstReader(0x11)
		d.modproxy = &deskFakeModproxy{rec: rec, upstream: upstream[sc.Name]}
		d.gateway = deskFakeUsage{rec: rec, rows: rows}
		if sc.World == "desk_badsecret" {
			if err := os.Chmod(a.Settings.SessionSecretPath(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// TestDeskUUIDErrors checks the pydantic/uuid-crate messages beyond the
// golden scenarios (vectors captured from pydantic-core 2.14 / FastAPI).
func TestDeskUUIDErrors(t *testing.T) {
	for in, want := range map[string]string{
		"x":                                     "invalid character: found `x` at 0",
		"0123456789abcdef":                      "invalid length: found 16",
		"12345678-1234-1234-1234":               "invalid group count: expected 5, found 4",
		"12345678-1234-1234-1234-1234567890abc": "invalid group length in group 4: expected 12, found 13",
		"123":                                   "invalid length: found 3",
		" ":                                     "invalid character: found ` ` at 0",
		"{zz}":                                  "invalid character: found `z` at 1",
		"urn:uuid:zz":                           "invalid character: found `z` at 9",
		"{12345678-1234-1234-1234-1234567890abc}": "invalid group length in group 4: expected 12, found 15",
		"urn:uuid:1234":                        "invalid group count: expected 5, found 1",
		"{1234}":                               "invalid group count: expected 5, found 1",
		"ab-cd":                                "invalid group count: expected 5, found 2",
		"1234567-81234-1234-1234-1234567890ab": "invalid group length in group 0: expected 8, found 7",
		"é":                                    "invalid character: found `é` at 0",
		"aé":                                   "invalid character: found `é` at 1",
		"12345678-1234-1234-1234-1234567890a":  "invalid group length in group 4: expected 12, found 11",
		"":                                     "invalid length: found 0",
		"-":                                    "invalid group count: expected 5, found 2",
		"a-b-c-d-e-f":                          "invalid group count: expected 5, found 6",
		"{12345678123412341234123456789abc}":   "invalid group count: expected 5, found 1",
		"12345678-1234-1234-1234-12345678-0ab": "invalid group count: expected 5, found 6",
	} {
		if _, ok := deskUUIDParse(in); ok {
			t.Errorf("%q parsed", in)
			continue
		}
		if got := deskUUIDError(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"12345678-1234-1234-1234-1234567890ab":          "12345678-1234-1234-1234-1234567890ab",
		"12345678123412341234123456789ABC":              "12345678-1234-1234-1234-123456789abc",
		"{12345678-1234-1234-1234-1234567890ab}":        "12345678-1234-1234-1234-1234567890ab",
		"urn:uuid:12345678-1234-1234-1234-1234567890AB": "12345678-1234-1234-1234-1234567890ab",
	} {
		if got, ok := deskUUIDParse(in); !ok || got != want {
			t.Errorf("%q -> %q %v", in, got, ok)
		}
	}
}

// TestDeskFnmatch spot-checks fnmatch.fnmatchcase semantics.
func TestDeskFnmatch(t *testing.T) {
	for _, c := range []struct {
		name, pat string
		want      bool
	}{
		{"claude-3", "claude-*", true}, {"Claude-3", "claude-*", false}, {"gpt-4o", "gpt-4o", true},
		{"gpt-4o-mini", "gpt-4o", false}, {"a/b", "a*", true}, {"x.y", "x?y", true}, {"b", "[abc]", true},
		{"d", "[!abc]", true}, {"a", "[!abc]", false}, {"[", "[", true}, {"m", "[z-a]", false},
		{"-", "[a-]", true}, {"]", "[]]", true}, {"q\nr", "q*r", true}, {"a.b", "a.b", true}, {"axb", "a.b", false},
	} {
		if got := deskFnmatch(c.name, c.pat); got != c.want {
			t.Errorf("fnmatch(%q, %q) = %v, want %v (re %s)", c.name, c.pat, got, c.want, deskTranslate(c.pat))
		}
	}
}

// TestDeskDuplicateHeaders covers repeated DPoP / Authorization headers,
// which the golden harness (one value per header) cannot send.
func TestDeskDuplicateHeaders(t *testing.T) {
	g := loadGoldenFile(t, "golden_desk.json")
	for _, sc := range g.Scenarios {
		if sc.Name != "desk_status_ok" && sc.Name != "desk_models_ok" && sc.Name != "desk_token_exchange" {
			continue
		}
		sc := sc
		t.Run(sc.Name, func(t *testing.T) {
			for _, dup := range []string{"Dpop", "Authorization"} {
				if sc.Name == "desk_token_exchange" && dup == "Authorization" {
					continue
				}
				a, _ := goldenApp(t, g, sc.World)
				if _, err := a.Store.DB.Exec(sc.ReqSQL); err != nil {
					t.Fatal(err)
				}
				var rd io.Reader
				if sc.Form != nil {
					vals := make([]string, 0)
					for k, v := range sc.Form {
						vals = append(vals, k+"="+v)
					}
					rd = strings.NewReader(strings.Join(vals, "&"))
				}
				req, _ := http.NewRequest(sc.Method, "https://node.example.invalid"+sc.Path, rd)
				req.RemoteAddr = "testclient:50000"
				for k, v := range sc.Headers {
					req.Header.Set(k, v)
				}
				if sc.Form != nil {
					req.Header.Set("Content-Type", deskFormType)
				}
				req.Header.Add(dup, req.Header.Get(dup))
				rec := &deskRecorderW{h: http.Header{}}
				a.ServeHTTP(rec, req)
				var want string
				switch {
				case dup == "Dpop" && sc.Name == "desk_token_exchange":
					want = "400 " + `{"error":"invalid_dpop_proof"}`
				case dup == "Dpop" && sc.Name == "desk_status_ok":
					want = "401 " + `{"error":"invalid_dpop_proof"}`
				case dup == "Dpop":
					want = "400 " + `{"error":"invalid_request"}`
				case sc.Name == "desk_status_ok" || sc.Name == "desk_models_ok":
					want = "401 " + `{"error":"invalid_token"}`
				}
				if got := fmt.Sprintf("%d %s", rec.code, rec.body.String()); got != want {
					t.Errorf("%s twice: %s, want %s", dup, got, want)
				}
			}
		})
	}
}

type deskRecorderW struct {
	h    http.Header
	code int
	body bytes.Buffer
}

func (r *deskRecorderW) Header() http.Header         { return r.h }
func (r *deskRecorderW) WriteHeader(c int)           { r.code = c }
func (r *deskRecorderW) Write(b []byte) (int, error) { return r.body.Write(b) }

var (
	deskDeviceIDRE = regexp.MustCompile(`<td>(?:<code>[0-9a-f-]{36}</code>|OpenWises ?Desktop)</td>`)
	deskOwnerRE    = regexp.MustCompile(`(<td><a href="/admin/users/[0-9]+">)(?:#[0-9]+|查看用户|View user)</a></td>`)
)
