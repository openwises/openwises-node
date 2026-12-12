package modproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"openwises/platform/internal/legacybrand"
)

type httpFixture struct {
	ModproxyMD5 string   `json:"modproxy_md5"`
	Schema      []string `json:"schema"`
	IDESecret   string   `json:"ide_secret"`
	Scenarios   []struct {
		Name     string `json:"name"`
		Requests []struct {
			Method  string          `json:"method"`
			Path    string          `json:"path"`
			RawPath string          `json:"raw_path"`
			Query   string          `json:"query"`
			Headers [][2]string     `json:"headers"`
			Body    json.RawMessage `json:"body"`
			Client  []any           `json:"client"`
		} `json:"requests"`
		Seed []struct {
			SQL  string `json:"sql"`
			Args []any  `json:"args"`
		} `json:"seed"`
		Upstream []struct {
			Status  int         `json:"status"`
			Headers [][2]string `json:"headers"`
			Body    string      `json:"body"`
			Error   string      `json:"error"`
		} `json:"upstream"`
		Config struct {
			Upstream           string  `json:"upstream"`
			PlatformURL        string  `json:"platform_url"`
			MainHost           string  `json:"main_host"`
			IDEPortBase        int64   `json:"ide_port_base"`
			IDEHostSuffix      string  `json:"ide_host_suffix"`
			IDERandomHosts     bool    `json:"ide_random_hosts"`
			DefaultConcurrency int64   `json:"default_concurrency"`
			Mode               string  `json:"mode"`
			Block              int64   `json:"block"`
			Flag               int64   `json:"flag"`
			EnvMode            *string `json:"env_mode"`
		} `json:"config"`
		KV        map[string]string `json:"kv"`
		Inflight  map[string]int64  `json:"inflight"`
		IDESecret bool              `json:"ide_secret"`
		Results   []struct {
			Exception *string     `json:"exception"`
			Status    int         `json:"status"`
			Headers   [][2]string `json:"headers"`
			Body      string      `json:"body"`
		} `json:"results"`
		UpstreamSeen []struct {
			Method  string          `json:"method"`
			URL     string          `json:"url"`
			Headers [][2]string     `json:"headers"`
			Body    json.RawMessage `json:"body"`
		} `json:"upstream_seen"`
		DB            map[string][]map[string]any `json:"db"`
		InflightAfter map[string]int64            `json:"inflight_after"`
	} `json:"scenarios"`
}

type seenReq struct {
	method, url string
	headers     map[string]string
	body        []byte
}

type scripted struct {
	mu     sync.Mutex
	script []func() (*http.Response, error)
	seen   []seenReq
}

func (s *scripted) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	h := map[string]string{}
	for k, vs := range r.Header {
		h[strings.ToLower(k)] = strings.Join(vs, "\x00")
	}
	u := r.URL.RequestURI()
	if !strings.HasPrefix(u, "http") {
		u = r.URL.Scheme + "://" + r.URL.Host + u
	}
	s.mu.Lock()
	s.seen = append(s.seen, seenReq{r.Method, u, h, body})
	if len(s.script) == 0 {
		s.mu.Unlock()
		return nil, errors.New("script exhausted")
	}
	f := s.script[0]
	s.script = s.script[1:]
	s.mu.Unlock()
	return f()
}

func fixtureBody(t *testing.T, raw json.RawMessage) []byte {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var rep struct {
		Repeat string `json:"repeat"`
		N      int    `json:"n"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	return bytes.Repeat([]byte(rep.Repeat), rep.N)
}

func sqlArg(t *testing.T, c Cipher, a any) any {
	switch v := a.(type) {
	case float64:
		if v == float64(int64(v)) {
			return int64(v)
		}
		return v
	case map[string]any:
		enc, err := c.Encrypt(v["enc"].(string))
		if err != nil {
			t.Fatal(err)
		}
		return enc
	}
	return a
}

// newPlatformDB creates the platform schema captured from Python init_db.
func newPlatformDB(t testing.TB, schema []string) *sql.DB {
	t.Helper()
	db, err := OpenPlatformDB(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, s := range schema {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return db
}

func newCipher(t testing.TB) *AESGCM {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, err := NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func normHeaders(pairs [][2]string, skip map[string]bool) map[string]string {
	m := map[string]string{}
	for _, p := range pairs {
		k := strings.ToLower(p[0])
		if skip[k] {
			continue
		}
		v := p[1]
		if k == "allow" {
			parts := strings.Split(v, ", ")
			sort.Strings(parts)
			v = strings.Join(parts, ", ")
		}
		if old, ok := m[k]; ok {
			v = old + "\x00" + v
		}
		m[k] = v
	}
	return m
}

func goHeaders(h http.Header, skip map[string]bool) map[string]string {
	var pairs [][2]string
	for k, vs := range h {
		for _, v := range vs {
			pairs = append(pairs, [2]string{k, v})
		}
	}
	return normHeaders(pairs, skip)
}

func eqMap(a, b map[string]string) bool {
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

func dbRows(t *testing.T, db *sql.DB, c Cipher, table string) []map[string]any {
	rows, err := db.Query("SELECT * FROM " + table + " ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	var out []map[string]any
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		m := map[string]any{}
		for i, col := range cols {
			if col == "id" || col == "created_at" {
				continue
			}
			v := vals[i]
			if col == "text_enc" {
				s, err := c.Decrypt(v.([]byte))
				if err != nil {
					t.Fatal(err)
				}
				m["text"] = s
				continue
			}
			if n, ok := v.(int64); ok {
				v = float64(n)
			}
			m[col] = v
		}
		out = append(out, m)
	}
	return out
}

func jsonEq(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

var respSkip = map[string]bool{"date": true}

// upstream request headers compared after removing transport artefacts:
// host and content-length (set by each HTTP stack), connection (httpx
// keep-alive default) and httpx's own user-agent default (the Go port sends
// no User-Agent when the client sent none).
var upSkip = map[string]bool{"host": true, "content-length": true, "connection": true}

// TestHTTPScenariosMatchPython replays every recorded request through the
// Go handler: status, response headers and body, every upstream request
// (method, URL, headers, body), the moderation/review/audit rows and the
// in-flight slots afterwards.
func TestHTTPScenariosMatchPython(t *testing.T) {
	var f httpFixture
	if err := json.Unmarshal(readFixture(t, "http.json"), &f); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f.ModproxyMD5, "8bd5f37f") {
		t.Fatalf("fixture from an unexpected modproxy.py (%s)", f.ModproxyMD5)
	}
	secret, _ := hex.DecodeString(f.IDESecret)
	total, divergentPaths, droppedForwards := 0, 0, 0
	for _, sc := range f.Scenarios {
		t.Run(sc.Name, func(t *testing.T) {
			if sc.Config.IDEPortBase != 0 || sc.Config.IDERandomHosts {
				t.Skip("cloud IDE hosts retired 2026-12-05")
			}
			db := newPlatformDB(t, f.Schema)
			c := newCipher(t)
			for _, s := range sc.Seed {
				args := make([]any, len(s.Args))
				for i, a := range s.Args {
					args[i] = sqlArg(t, c, a)
				}
				if _, err := db.Exec(s.SQL, args...); err != nil {
					t.Fatalf("seed %s: %v", s.SQL, err)
				}
			}
			kv := KV{DB: db, Cipher: c}
			keys := make([]string, 0, len(sc.KV))
			for k := range sc.KV {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if err := kv.Set(context.Background(), k, sc.KV[k], 1); err != nil {
					t.Fatal(err)
				}
			}
			// The Python scenarios predate the per-user API grant: every
			// seeded user holds it (the grant is tested in api_access_test.go).
			if urows, err := db.Query("SELECT id FROM users"); err == nil {
				var ids []int64
				for urows.Next() {
					var id int64
					if urows.Scan(&id) == nil {
						ids = append(ids, id)
					}
				}
				urows.Close()
				for _, id := range ids {
					if err := kv.Set(context.Background(), APIAccessKey(id), "1", 1); err != nil {
						t.Fatal(err)
					}
				}
			}
			secretPath := filepath.Join(t.TempDir(), "session.secret")
			if sc.IDESecret {
				if err := os.WriteFile(secretPath, secret, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			raw := "shadow"
			if sc.Config.EnvMode != nil {
				raw = *sc.Config.EnvMode
			}
			cfg := Config{Upstream: strings.TrimRight(sc.Config.Upstream, "/"),
				PlatformURL: strings.TrimRight(sc.Config.PlatformURL, "/"), MainHost: sc.Config.MainHost,
				DefaultConcurrency: sc.Config.DefaultConcurrency,
				Mode:               sc.Config.Mode, Block: big.NewInt(sc.Config.Block), Flag: big.NewInt(sc.Config.Flag),
				RawMode: raw, KVTTL: 15, SessionSecretPath: secretPath}
			// Third deliberate divergence (below): forwards Python made for
			// unclean API paths do not happen; drop them with their scripted
			// upstream replies so the remaining replies stay aligned.
			for i := len(sc.UpstreamSeen) - 1; i >= 0; i-- {
				if u, err := url.Parse(sc.UpstreamSeen[i].URL); err == nil && apiNamespace(u.Path) && !CleanPath(u.EscapedPath()) {
					sc.UpstreamSeen = append(sc.UpstreamSeen[:i:i], sc.UpstreamSeen[i+1:]...)
					if i < len(sc.Upstream) {
						sc.Upstream = append(sc.Upstream[:i:i], sc.Upstream[i+1:]...)
					}
					droppedForwards++
				}
			}
			rt := &scripted{}
			for _, u := range sc.Upstream {
				u := u
				rt.script = append(rt.script, func() (*http.Response, error) {
					if u.Error != "" {
						return nil, errors.New("synthetic unavailable")
					}
					h := http.Header{}
					for _, p := range u.Headers {
						h.Add(p[0], p[1])
					}
					b, _ := base64.StdEncoding.DecodeString(u.Body)
					return &http.Response{StatusCode: u.Status, Header: h, Body: io.NopCloser(bytes.NewReader(b)),
						ContentLength: -1}, nil
				})
			}
			var logs []string
			p := New(cfg, db, c, Options{Client: &http.Client{Transport: rt,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
				Logf: func(f string, a ...any) { logs = append(logs, f) }})
			p.Startup(context.Background())
			for uid, n := range sc.Inflight {
				id, _ := new(big.Int).SetString(uid, 10)
				p.Inflight.Set(id.Int64(), n)
			}
			for i, rq := range sc.Requests {
				total++
				body := fixtureBody(t, rq.Body)
				target := rq.RawPath
				if rq.Query != "" {
					target += "?" + string(latin1Bytes(rq.Query))
				}
				r := &http.Request{Method: rq.Method, RequestURI: target, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
					URL: &url.URL{Path: rq.Path, RawQuery: rq.Query}, Header: http.Header{},
					Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}
				for _, h := range rq.Headers {
					if strings.EqualFold(h[0], "host") {
						r.Host = h[1]
						continue
					}
					k := textproto.CanonicalMIMEHeaderKey(h[0])
					r.Header[k] = append(r.Header[k], h[1])
				}
				if len(rq.Client) == 2 {
					r.RemoteAddr = rq.Client[0].(string) + ":40000"
				}
				r = r.WithContext(context.Background())
				w := httptest.NewRecorder()
				p.ServeHTTP(w, r)
				want := sc.Results[i]
				// One deliberate naming divergence: the Python root document used the
				// retired product name; the Go entry reports ServiceName.
				if lb, _ := base64.StdEncoding.DecodeString(want.Body); string(lb) == `{"service":"`+legacybrand.Word+`","status":"ok"}` {
					nb := `{"service":"` + ServiceName + `","status":"ok"}`
					want.Body = base64.StdEncoding.EncodeToString([]byte(nb))
					h := make([][2]string, len(want.Headers))
					for j, kv := range want.Headers {
						if strings.EqualFold(kv[0], "content-length") {
							kv[1] = fmt.Sprint(len(nb))
						}
						h[j] = kv
					}
					want.Headers = h
				}
				// Second deliberate divergence (Q35, 2026-11-11): moderation
				// refusals carry an English and a Chinese sentence.
				if lb, _ := base64.StdEncoding.DecodeString(want.Body); bytes.Contains(lb, []byte("content_policy_violation")) {
					nb := strings.NewReplacer(
						pyJSONString("This request was blocked by the server's content policy."), pyJSONString(ContentBlockedMessage),
						pyJSONString("Request blocked by administrator review policy."), pyJSONString(ReviewBlockedMessage),
					).Replace(string(lb))
					want.Body = base64.StdEncoding.EncodeToString([]byte(nb))
					h := make([][2]string, len(want.Headers))
					for j, kv := range want.Headers {
						if strings.EqualFold(kv[0], "content-length") {
							kv[1] = fmt.Sprint(len(nb))
						}
						h[j] = kv
					}
					want.Headers = h
				}
				// Third deliberate divergence (2026-11-11): a request path in the
				// API namespace with dot or empty segments, encoded separators or
				// a backslash is refused before the prefix check (Python sent
				// /v1/x/../responses upstream after a valid key).
				if apiNamespace(StarlettePath(rq.Path)) && !CleanPath(rq.RawPath) {
					nb := errorJSON("invalid request path", "invalid_request_error")
					want.Status = http.StatusBadRequest
					want.Body = base64.StdEncoding.EncodeToString([]byte(nb))
					want.Headers = [][2]string{{"content-length", fmt.Sprint(len(nb))}, {"content-type", "application/json"}}
					divergentPaths++
				}
				// Fourth deliberate divergence (owner 2026-11-12, seat expiry):
				// the key of an expired plan gets 403 plan_expired with the
				// renew URL instead of 401 "Invalid API key.".
				if want.Status == http.StatusUnauthorized && w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), `"type":"plan_expired"`) {
					nb := w.Body.String()
					want.Status = http.StatusForbidden
					want.Body = base64.StdEncoding.EncodeToString([]byte(nb))
					want.Headers = [][2]string{{"content-length", fmt.Sprint(len(nb))}, {"content-type", "application/json"}, {"x-should-retry", "false"}}
				}
				if w.Code != want.Status {
					t.Errorf("req %d %s %s: status go %d python %d (%s)", i, rq.Method, rq.Path, w.Code, want.Status,
						w.Body.String())
					continue
				}
				// Fifth deliberate divergence (owner 2026-11-14, IDE caching):
				// responses on IDE hosts always carry a private Cache-Control.
				if strings.HasPrefix(sc.Name, "ide_") && w.Header().Get("Cache-Control") != "" {
					if _, has := normHeaders(want.Headers, respSkip)["cache-control"]; !has {
						want.Headers = append(want.Headers, [2]string{"cache-control", w.Header().Get("Cache-Control")})
					}
				}
				if g, py := goHeaders(w.Header(), respSkip), normHeaders(want.Headers, respSkip); !eqMap(g, py) {
					t.Errorf("req %d %s %s: headers\n go     %q\n python %q", i, rq.Method, rq.Path, g, py)
				}
				wb, _ := base64.StdEncoding.DecodeString(want.Body)
				if rq.Method != "HEAD" && !bytes.Equal(w.Body.Bytes(), wb) {
					t.Errorf("req %d %s %s: body\n go     %q\n python %q", i, rq.Method, rq.Path, short(w.Body.Bytes()), short(wb))
				}
			}
			if len(rt.seen) != len(sc.UpstreamSeen) {
				t.Fatalf("upstream requests go %d python %d", len(rt.seen), len(sc.UpstreamSeen))
			}
			for i, py := range sc.UpstreamSeen {
				g := rt.seen[i]
				if g.method != py.Method || g.url != py.URL {
					t.Errorf("upstream %d: go %s %s python %s %s", i, g.method, g.url, py.Method, py.URL)
				}
				ph := normHeaders(py.Headers, upSkip)
				if ph["user-agent"] == "python-httpx/0.28.1" {
					delete(ph, "user-agent")
				}
				gh := map[string]string{}
				for k, v := range g.headers {
					if !upSkip[k] && !(k == "user-agent" && v == "") {
						gh[k] = v
					}
				}
				if !eqMap(gh, ph) {
					t.Errorf("upstream %d headers\n go     %q\n python %q", i, gh, ph)
				}
				var pb string
				if json.Unmarshal(py.Body, &pb) == nil {
					want, _ := base64.StdEncoding.DecodeString(pb)
					if !bytes.Equal(g.body, want) {
						t.Errorf("upstream %d body differs", i)
					}
				} else {
					var l struct {
						Len int `json:"len"`
					}
					_ = json.Unmarshal(py.Body, &l)
					if len(g.body) != l.Len {
						t.Errorf("upstream %d body len go %d python %d", i, len(g.body), l.Len)
					}
				}
			}
			for _, table := range []string{"moderation_events", "review_events", "request_audit_records"} {
				got := dbRows(t, db, c, table)
				want := sc.DB[table]
				if len(got) == 0 && len(want) == 0 {
					continue
				}
				if !jsonEq(got, want) {
					g, _ := json.Marshal(got)
					w, _ := json.Marshal(want)
					t.Errorf("%s\n go     %s\n python %s", table, g, w)
				}
			}
			after := map[string]int64{}
			for k, v := range p.Inflight.Snapshot() {
				after[big.NewInt(k).String()] = v
			}
			if !jsonEq(after, sc.InflightAfter) {
				t.Errorf("inflight after: go %v python %v", after, sc.InflightAfter)
			}
		})
	}
	t.Logf("replayed %d scenarios, %d requests (%d refused unclean API paths)", len(f.Scenarios), total, divergentPaths)
	if divergentPaths != 44 || droppedForwards != 10 {
		t.Errorf("unclean-path divergence matched %d requests / %d forwards, want 44 / 10", divergentPaths, droppedForwards)
	}
	_ = time.Second
}

func latin1Bytes(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		out = append(out, byte(r))
	}
	return out
}
