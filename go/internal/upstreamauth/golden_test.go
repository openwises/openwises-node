package upstreamauth

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Replays go/fixtures/upstreamauth/golden.json, produced by running the
// original Python upstream_auth (go/fixtures/generate_upstreamauth_golden.py).

type goldenFile struct {
	JSON []struct {
		Raw    string `json:"raw"`
		Dumps  string `json:"dumps"`
		Str    string `json:"str"`
		IsDict bool   `json:"is_dict"`
		Error  string `json:"error"`
	} `json:"json"`
	JSONDepth struct {
		MaxOK int `json:"max_ok"`
	} `json:"json_depth"`
	SafeURL []struct {
		In  json.RawMessage `json:"in"`
		Out string          `json:"out"`
	} `json:"safe_url"`
	Catalog []struct {
		In      string `json:"in"`
		Rows    string `json:"rows"`
		Error   string `json:"error"`
		Message string `json:"message"`
	} `json:"catalog"`
	Cookies []struct {
		In     []string `json:"in"`
		Empty  bool     `json:"empty"`
		Cookie string   `json:"cookie"`
		Error  string   `json:"error"`
	} `json:"cookies"`
	Transport []struct {
		Method, Path, Message string
		OK                    bool `json:"ok"`
	} `json:"transport"`
	Wire []struct {
		Name        string            `json:"name"`
		Call        []json.RawMessage `json:"call"`
		Cookie      *string           `json:"cookie"`
		Port        bool              `json:"port"`
		Resp        []json.RawMessage `json:"resp"`
		Result      *string           `json:"result"`
		AfterCookie *string           `json:"after_cookie"`
		Error       string            `json:"error"`
		Message     string            `json:"message"`
		Request     string            `json:"request"`
	} `json:"wire"`
	Flows []struct {
		Name      string                     `json:"name"`
		Responses map[string]json.RawMessage `json:"responses"`
		Steps     []struct {
			Op      string            `json:"op"`
			Args    []json.RawMessage `json:"args"`
			Kw      map[string]string `json:"kw"`
			Result  *string           `json:"result"`
			Error   string            `json:"error"`
			Message string            `json:"message"`
			Calls   [][]*string       `json:"calls"`
			Flows   json.RawMessage   `json:"flows"`
		} `json:"steps"`
	} `json:"flows"`
}

func loadGolden(t *testing.T) *goldenFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "upstreamauth", "golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var g goldenFile
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	return &g
}

func checkErr(t *testing.T, ctx string, err error, class, msg string) {
	t.Helper()
	if class == "" {
		if err != nil {
			t.Errorf("%s: unexpected error %v", ctx, err)
		}
		return
	}
	if err == nil || ErrorClass(err) != class {
		t.Errorf("%s: error %v (%q), want %s", ctx, err, ErrorClass(err), class)
		return
	}
	if class == "AuthError" && err.Error() != msg {
		t.Errorf("%s: message %q, want %q", ctx, err.Error(), msg)
	}
}

// jsonValue decodes a fixture-embedded JSON value with the Python parser.
func jsonValue(t *testing.T, raw json.RawMessage) any {
	v, err := LoadsBytes(raw)
	if err != nil {
		t.Fatalf("fixture value %s: %v", raw, err)
	}
	return v
}

func TestGoldenJSON(t *testing.T) {
	g := loadGolden(t)
	if len(g.JSON) == 0 {
		t.Fatal("no json cases")
	}
	for _, c := range g.JSON {
		raw, _ := hex.DecodeString(c.Raw)
		v, err := LoadsBytes(raw)
		ctx := strconv.Quote(string(raw[:min(len(raw), 60)]))
		if c.Error != "" {
			checkErr(t, ctx, err, c.Error, "")
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", ctx, err)
			continue
		}
		if got := Dumps(v); got != c.Dumps {
			t.Errorf("%s: dumps %q want %q", ctx, got, c.Dumps)
		}
		if got := pyStr(v); got != c.Str {
			t.Errorf("%s: str %q want %q", ctx, got, c.Str)
		}
		if _, ok := v.(*Object); ok != c.IsDict {
			t.Errorf("%s: is_dict %v", ctx, ok)
		}
	}
}

func TestGoldenJSONDepth(t *testing.T) {
	g := loadGolden(t)
	if g.JSONDepth.MaxOK == 0 {
		t.Fatal("no depth probe")
	}
	if MaxJSONDepth != g.JSONDepth.MaxOK {
		t.Errorf("MaxJSONDepth %d, Python accepts up to %d", MaxJSONDepth, g.JSONDepth.MaxOK)
	}
	d := g.JSONDepth.MaxOK
	if _, err := Loads(strings.Repeat("[", d) + strings.Repeat("]", d)); err != nil {
		t.Errorf("depth %d: %v", d, err)
	}
	if _, err := Loads(strings.Repeat("[", d+1) + strings.Repeat("]", d+1)); ErrorClass(err) != "RecursionError" {
		t.Errorf("depth %d: %v", d+1, err)
	}
}

func TestGoldenSafeURL(t *testing.T) {
	g := loadGolden(t)
	for _, c := range g.SafeURL {
		if got := SafeURL(jsonValue(t, c.In)); got != c.Out {
			t.Errorf("safe_url(%s) = %q want %q", c.In, got, c.Out)
		}
	}
}

func TestGoldenCatalog(t *testing.T) {
	g := loadGolden(t)
	for _, c := range g.Catalog {
		state, err := Loads(c.In)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := Catalog(state)
		ctx := c.In[:min(len(c.In), 80)]
		checkErr(t, ctx, err, c.Error, c.Message)
		if c.Error == "" && err == nil {
			if got := MethodsJSON(rows); got != c.Rows {
				t.Errorf("%s:\n got %s\nwant %s", ctx, got, c.Rows)
			}
		}
	}
}

func TestGoldenCookies(t *testing.T) {
	g := loadGolden(t)
	for _, c := range g.Cookies {
		jar := NewCookieJar()
		var err error
		for _, v := range c.In {
			if err = jar.Load(v); err != nil {
				break
			}
		}
		ctx := strings.Join(c.In, " | ")
		checkErr(t, ctx, err, c.Error, "")
		if c.Error == "" && (jar.Empty() != c.Empty || jar.Header() != c.Cookie) {
			t.Errorf("%s: %q empty=%v want %q empty=%v", ctx, jar.Header(), jar.Empty(), c.Cookie, c.Empty)
		}
	}
}

func TestGoldenTransportAllowlist(t *testing.T) {
	g := loadGolden(t)
	b := NewNativeBridge(func() []string { return []string{"openwises-gateway"} })
	for _, c := range g.Transport {
		_, err := b.Request(c.Method, c.Path, nil)
		if c.OK {
			t.Errorf("%s %s: source reached the transport", c.Method, c.Path)
			continue
		}
		checkErr(t, c.Method+" "+c.Path, err, "AuthError", c.Message)
	}
}

func TestGoldenWire(t *testing.T) {
	g := loadGolden(t)
	for _, c := range g.Wire {
		t.Run(c.Name, func(t *testing.T) {
			var method, path string
			var form, authenticated bool
			_ = json.Unmarshal(c.Call[0], &method)
			_ = json.Unmarshal(c.Call[1], &path)
			_ = json.Unmarshal(c.Call[3], &form)
			_ = json.Unmarshal(c.Call[4], &authenticated)
			var payload *Object
			if string(c.Call[2]) != "null" {
				payload = jsonValue(t, c.Call[2]).(*Object)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			port := ln.Addr().(*net.TCPAddr).Port
			var received []byte
			var wg sync.WaitGroup
			if c.Resp != nil {
				var resp []byte
				for _, seg := range c.Resp {
					var h string
					if json.Unmarshal(seg, &h) == nil {
						b, _ := hex.DecodeString(h)
						resp = append(resp, b...)
						continue
					}
					var rep []json.RawMessage
					_ = json.Unmarshal(seg, &rep)
					var unit string
					var n int
					_ = json.Unmarshal(rep[0], &unit)
					_ = json.Unmarshal(rep[1], &n)
					b, _ := hex.DecodeString(unit)
					resp = append(resp, bytes.Repeat(b, n)...)
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					buf := make([]byte, 65536)
					for {
						n, err := conn.Read(buf)
						received = append(received, buf[:n]...)
						if err != nil {
							break
						}
						h, rest, ok := strings.Cut(string(received), "\r\n\r\n")
						if ok {
							length := 0
							for _, line := range strings.Split(h, "\r\n")[1:] {
								k, v, _ := strings.Cut(line, ":")
								if strings.EqualFold(strings.TrimSpace(k), "content-length") {
									length, _ = strconv.Atoi(strings.TrimSpace(v))
								}
							}
							if len(rest) >= length {
								break
							}
						}
					}
					_, _ = conn.Write(resp)
				}()
			}
			b := NewNativeBridge(nil)
			p := port
			if !c.Port {
				p = 0
			}
			cookie := ""
			if c.Cookie != nil {
				cookie = *c.Cookie
			}
			res, newCookie, err := b.http(p, cookie, method, path, payload, form, authenticated)
			wg.Wait()
			checkErr(t, c.Name, err, c.Error, c.Message)
			if c.Error == "" && err == nil {
				if got := Dumps(res); c.Result == nil || got != *c.Result {
					t.Errorf("result %s want %v", got, c.Result)
				}
				after := cookie
				if !authenticated {
					after = newCookie
				}
				if c.AfterCookie == nil || after != *c.AfterCookie {
					t.Errorf("cookie %q want %v", after, c.AfterCookie)
				}
			}
			got := strings.ReplaceAll(string(received), strconv.Itoa(port), "{PORT}")
			// The fixture is latin-1 decoded bytes.
			want := []byte{}
			for _, r := range c.Request {
				want = append(want, byte(r))
			}
			if got != string(want) {
				t.Errorf("request bytes\n got %q\nwant %q", got, want)
			}
		})
	}
}

// scriptBridge mirrors the generator's ScriptBridge.
type scriptBridge struct {
	t         *testing.T
	responses map[string][]json.RawMessage
	calls     [][]*string
}

func newScriptBridge(t *testing.T, rs map[string]json.RawMessage) *scriptBridge {
	b := &scriptBridge{t: t, responses: map[string][]json.RawMessage{}}
	for k, v := range rs {
		if strings.HasPrefix(strings.TrimSpace(string(v)), "[") {
			var list []json.RawMessage
			_ = json.Unmarshal(v, &list)
			b.responses[k] = list
		} else {
			b.responses[k] = []json.RawMessage{v}
		}
	}
	return b
}

func sp(s string) *string { return &s }

func (b *scriptBridge) Request(method, path string, payload *Object) (*Object, error) {
	var p *string
	if payload != nil {
		p = sp(Dumps(payload))
	}
	b.calls = append(b.calls, []*string{sp(method), sp(path), p})
	key := method + " " + path
	q, ok := b.responses[key]
	if !ok {
		q, ok = b.responses[method+" *"]
		key = method + " *"
	}
	if !ok {
		return nil, authErr("unscripted")
	}
	r := q[0]
	if len(q) > 1 {
		b.responses[key] = q[1:]
	}
	if strings.HasPrefix(strings.TrimSpace(string(r)), "{") {
		var e struct{ Raise string }
		_ = json.Unmarshal(r, &e)
		return nil, authErr(e.Raise)
	}
	var text string
	_ = json.Unmarshal(r, &text)
	v, err := Loads(text)
	if err != nil {
		b.t.Fatalf("bad scripted response %s", text)
	}
	o, ok := v.(*Object)
	if !ok {
		return nil, authErr("原生认证响应无效。")
	}
	return o, nil
}

func TestGoldenFlows(t *testing.T) {
	g := loadGolden(t)
	if len(g.Flows) == 0 {
		t.Fatal("no flows")
	}
	for _, sc := range g.Flows {
		t.Run(sc.Name, func(t *testing.T) {
			bridge := newScriptBridge(t, sc.Responses)
			clock := 1000.0
			n := 0
			a := NewAuthFlows(bridge)
			a.Now = func() float64 { return clock }
			a.Token = func() string { n++; return "flow" + leftPad(n) }
			prevSnap := ""
			for i, st := range sc.Steps {
				args := make([]string, 0, len(st.Args))
				var tick float64
				for _, raw := range st.Args {
					var s string
					if json.Unmarshal(raw, &s) == nil {
						args = append(args, s)
					} else {
						_ = json.Unmarshal(raw, &tick)
					}
				}
				before := len(bridge.calls)
				var res string
				var err error
				var view *View
				switch st.Op {
				case "tick":
					clock += tick
					res = "null"
				case "flowcount":
					res = strconv.Itoa(a.Len())
				case "methods":
					var ms []Method
					if ms, err = a.Methods(); err == nil {
						res = MethodsJSON(ms)
					}
				case "close":
					if err = a.Close(); err == nil {
						res = "null"
					}
				case "prepare":
					var fid string
					if fid, err = a.Prepare(args[0], args[1]); err == nil {
						res = Dumps(fid)
					}
				case "advance":
					var ans, key *string
					if v, ok := st.Kw["answer"]; ok {
						ans = sp(v)
					}
					if v, ok := st.Kw["api_key"]; ok {
						key = sp(v)
					}
					view, err = a.Advance(args[0], args[1], ans, key)
				case "view":
					view, err = a.View(args[0], args[1])
				case "poll":
					view, err = a.Poll(args[0], args[1])
				case "callback":
					view, err = a.Callback(args[0], args[1], args[2])
				case "cancel":
					if err = a.Cancel(args[0], args[1]); err == nil {
						res = "null"
					}
				default:
					t.Fatalf("op %s", st.Op)
				}
				if view != nil {
					res = Dumps(view.Object())
				}
				ctx := sc.Name + "#" + strconv.Itoa(i) + " " + st.Op
				checkErr(t, ctx, err, st.Error, st.Message)
				if st.Error == "" && err == nil && (st.Result == nil || res != *st.Result) {
					t.Errorf("%s:\n got %s\nwant %v", ctx, res, deref(st.Result))
				}
				gotCalls, _ := json.Marshal(bridge.calls[before:])
				wantCalls, _ := json.Marshal(st.Calls)
				if string(gotCalls) != string(wantCalls) {
					t.Errorf("%s: calls\n got %s\nwant %s", ctx, gotCalls, wantCalls)
				}
				got := a.snapshot()
				var want *string
				_ = json.Unmarshal(st.Flows, &want)
				if st.Flows == nil {
					// not recorded for this step
				} else if want == nil {
					if got != prevSnap {
						t.Errorf("%s: flows changed: %s", ctx, got)
					}
				} else if got != *want {
					t.Errorf("%s: flows\n got %s\nwant %s", ctx, got, *want)
				}
				prevSnap = got
			}
		})
	}
}

func leftPad(n int) string {
	s := strconv.Itoa(n)
	if len(s) < 2 {
		s = "0" + s
	}
	return s
}

func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}
