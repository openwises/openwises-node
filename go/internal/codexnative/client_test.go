package codexnative

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type protocolPeer struct {
	conn   net.Conn
	reader *bufio.Reader
	err    chan error
}

func newProtocolPeer(t *testing.T, serve func(*protocolPeer) error) (*Client, *protocolPeer) {
	t.Helper()
	a, b := net.Pipe()
	c, e := New(a, &Options{Enabled: true, Workspace: "/synthetic/owner/workspace", Timeout: time.Second})
	if e != nil {
		t.Fatal(e)
	}
	p := &protocolPeer{b, bufio.NewReader(b), make(chan error, 1)}
	go func() { defer b.Close(); p.err <- serve(p) }()
	t.Cleanup(func() {
		c.Close()
		b.Close()
		select {
		case e := <-p.err:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(2 * time.Second):
			t.Error("owned fixture peer did not exit")
		}
	})
	return c, p
}
func (p *protocolPeer) request(method string) (map[string]any, error) {
	raw, e := p.reader.ReadBytes('\n')
	if e != nil {
		return nil, e
	}
	var m map[string]any
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	if e = d.Decode(&m); e != nil {
		return nil, e
	}
	if m["method"] != method {
		return nil, fmt.Errorf("wrong method, wanted %s", method)
	}
	if _, ok := m["jsonrpc"]; ok {
		return nil, errors.New("unsourced framing field")
	}
	return m, nil
}
func (p *protocolPeer) reply(id any, result string) error {
	b, _ := json.Marshal(id)
	_, e := fmt.Fprintf(p.conn, "{\"id\":%s,\"result\":%s}\n", b, result)
	return e
}
func (p *protocolPeer) initialize() error {
	r, e := p.request("initialize")
	if e != nil {
		return e
	}
	params := r["params"].(map[string]any)
	info := params["clientInfo"].(map[string]any)
	if info["name"] != "openwises-managed-ide" || info["title"] != "OpenWises provider setup" || info["version"] != "1" || params["capabilities"].(map[string]any)["experimentalApi"] != true {
		return errors.New("initialize params differ")
	}
	if e = p.reply(r["id"], `{"userAgent":"synthetic-native"}`); e != nil {
		return e
	}
	r, e = p.request("initialized")
	if e != nil {
		return e
	}
	if _, ok := r["id"]; ok {
		return errors.New("initialized was not a notification")
	}
	return nil
}
func fixtureEdits() []Edit {
	return []Edit{{"model", json.RawMessage(`"synthetic-model"`)}, {"model_provider", json.RawMessage(`"openwises"`)}, {"model_providers.openwises", json.RawMessage(`{"name":"OpenWises gateway","base_url":"https://gateway.example.invalid/v1","env_key":"LEGACY_SCOPED_ENV","wire_api":"responses"}`)}}
}

const configFixture = `{ "config":{"model":"synthetic-model","empty":[]},"layers":[{"name":{"type":"user"},"version":"synthetic-version-1","config":{}}] }`

func TestSourceProtocolActualStreamVersionBinding(t *testing.T) {
	c, _ := newProtocolPeer(t, func(p *protocolPeer) error {
		if e := p.initialize(); e != nil {
			return e
		}
		r, e := p.request("config/read")
		if e != nil {
			return e
		}
		params := r["params"].(map[string]any)
		if params["includeLayers"] != true || params["cwd"] != "/synthetic/owner/workspace" {
			return errors.New("read params differ")
		}
		//Source answers unsupported native requests and ignores notifications.
		if _, e = io.WriteString(p.conn, "{\"method\":\"status/changed\"}\n{\"id\":\"native-request\",\"method\":\"unsupported\"}\n"); e != nil {
			return e
		}
		raw, e := p.reader.ReadBytes('\n')
		if e != nil {
			return e
		}
		var unsupported map[string]any
		if json.Unmarshal(raw, &unsupported) != nil || unsupported["id"] != "native-request" || unsupported["error"].(map[string]any)["code"] != float64(-32601) {
			return errors.New("unsupported request reply differs")
		}
		if e = p.reply(r["id"], configFixture); e != nil {
			return e
		}
		r, e = p.request("config/batchWrite")
		if e != nil {
			return e
		}
		params = r["params"].(map[string]any)
		if params["expectedVersion"] != "synthetic-version-1" || params["reloadUserConfig"] != false || len(params) != 3 {
			return errors.New("write version/reload/path binding differs")
		}
		edits := params["edits"].([]any)
		if len(edits) != 3 {
			return errors.New("wrong edit count")
		}
		for _, e := range edits {
			if e.(map[string]any)["mergeStrategy"] != "replace" {
				return errors.New("wrong merge strategy")
			}
		}
		return p.reply(r["id"], `{"status":"ok","version":"synthetic-version-2"}`)
	})
	ctx := context.Background()
	if e := c.Initialize(ctx); e != nil {
		t.Fatal(e)
	}
	s, e := c.ReadConfig(ctx)
	if e != nil || !s.Valid() {
		t.Fatal("read failed", e)
	}
	if string(s.RawJSON()) != configFixture {
		t.Fatal("actual native result bytes changed")
	}
	raw := s.RawJSON()
	raw[0] = 'X'
	if string(s.RawJSON()) != configFixture {
		t.Fatal("snapshot aliases caller bytes")
	}
	other, _ := New(newCountingStream(), &Options{Enabled: true, Workspace: "/synthetic/other"})
	defer other.Close()
	if _, e = other.BatchWrite(ctx, s, fixtureEdits()); !errors.Is(e, ErrState) {
		t.Fatal("uninitialized foreign client accepted snapshot")
	}
	result, e := c.BatchWrite(ctx, s, fixtureEdits())
	if e != nil || !strings.Contains(string(result.RawJSON()), "synthetic-version-2") {
		t.Fatal("write failed", e)
	}
	if _, e = c.BatchWrite(ctx, s, fixtureEdits()); !errors.Is(e, ErrVersion) {
		t.Fatal("version token was replayed")
	}
	for _, v := range []any{s, &s, result, &result, fixtureEdits()[2]} {
		if strings.Contains(fmt.Sprintf("%v %+v %#v", v, v, v), "synthetic-") {
			t.Fatal("implicit formatting exposed configuration")
		}
		b, _ := json.Marshal(v)
		if strings.Contains(string(b), "synthetic-") {
			t.Fatal("implicit JSON exposed configuration")
		}
	}
}

type countingStream struct{ reads, writes, closes atomic.Int32 }

func newCountingStream() *countingStream              { return &countingStream{} }
func (c *countingStream) Read([]byte) (int, error)    { c.reads.Add(1); return 0, io.EOF }
func (c *countingStream) Write(b []byte) (int, error) { c.writes.Add(1); return len(b), nil }
func (c *countingStream) Close() error                { c.closes.Add(1); return nil }
func TestDisabledAndInputNoTransport(t *testing.T) {
	stream := newCountingStream()
	c, e := New(stream, &Options{Workspace: "/synthetic/workspace"})
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Initialize(context.Background()); !errors.Is(e, ErrDisabled) {
		t.Fatal(e)
	}
	if stream.reads.Load() != 0 || stream.writes.Load() != 0 {
		t.Fatal("OFF touched transport")
	}
	c.Close()
	var zero Client
	zero.Close()
	var empty *countingStream
	if _, e = New(empty, &Options{Workspace: "/synthetic/workspace"}); !errors.Is(e, ErrInput) {
		t.Fatal("typed nil accepted")
	}
	for _, workspace := range []string{"relative", "/synthetic/../other", "/synthetic\nother"} {
		if _, e = New(newCountingStream(), &Options{Workspace: workspace}); !errors.Is(e, ErrInput) {
			t.Fatal("bad server workspace")
		}
	}
}
func TestNativeResponseIntegrityAndCancellation(t *testing.T) {
	for _, name := range []string{"duplicate", "wrongID", "badVersion", "duplicateUser", "oversize", "partialEOF", "rpcError", "noVersion", "timeout", "cancel", "unknownWrite", "staleRead", "badEdit"} {
		t.Run(name, func(t *testing.T) {
			var writeRequests atomic.Int32
			c, _ := newProtocolPeer(t, func(p *protocolPeer) error {
				if e := p.initialize(); e != nil {
					return e
				}
				r, e := p.request("config/read")
				if e != nil {
					return e
				}
				switch name {
				case "duplicate":
					_, e = io.WriteString(p.conn, "{\"id\":2,\"id\":2,\"result\":{}}\n")
					return e
				case "wrongID":
					return p.reply(json.Number("99"), `{}`)
				case "badVersion":
					return p.reply(r["id"], `{"layers":[{"name":{"type":"user"},"version":true}]}`)
				case "duplicateUser":
					return p.reply(r["id"], `{"layers":[{"name":{"type":"user"},"version":"a"},{"name":{"type":"user"},"version":"b"}]}`)
				case "oversize":
					//A pipe may accept the last oversized bytes before Close; assert
					//the actual closure rather than requiring a partial Write error.
					_, e = io.WriteString(p.conn, strings.Repeat(" ", MaxFrameBytes+2))
					if e != nil {
						return nil
					}
					_, e = p.reader.ReadByte()
					if e != nil {
						return nil
					}
					return errors.New("oversize transport remained open")
				case "partialEOF":
					_, e = io.WriteString(p.conn, `{"id":2,"result":{}}`)
					return e
				case "rpcError":
					_, e = io.WriteString(p.conn, "{\"id\":2,\"error\":{\"code\":-1,\"message\":\"synthetic-private-text\"}}\n")
					return e
				case "noVersion":
					if e = p.reply(r["id"], `{"config":{},"layers":[]}`); e != nil {
						return e
					}
					_, e = p.reader.ReadByte()
					if e != nil {
						return nil
					}
					return errors.New("unversioned write reached transport")
				case "timeout", "cancel":
					_, e = p.reader.ReadByte()
					if e != nil {
						return nil
					}
					return errors.New("unexpected request")
				}
				if e = p.reply(r["id"], configFixture); e != nil {
					return e
				}
				if name == "staleRead" {
					r, e = p.request("config/read")
					if e != nil {
						return e
					}
					if e = p.reply(r["id"], strings.Replace(configFixture, "version-1", "version-2", 1)); e != nil {
						return e
					}
					_, e = p.reader.ReadByte()
					if e != nil {
						return nil
					}
					return errors.New("stale write reached transport")
				}
				if name == "badEdit" {
					_, e = p.reader.ReadByte()
					if e != nil {
						return nil
					}
					return errors.New("bad edit reached transport")
				}
				r, e = p.request("config/batchWrite")
				if e != nil {
					return e
				}
				writeRequests.Add(1)
				return nil //real pipe closes after received write, no reply.
			})
			ctx := context.Background()
			if e := c.Initialize(ctx); e != nil {
				t.Fatal(e)
			}
			if name == "timeout" {
				c.timeout = 30 * time.Millisecond
			}
			var cancel context.CancelFunc
			if name == "cancel" {
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				go func() { time.Sleep(20 * time.Millisecond); cancel() }()
			}
			s, e := c.ReadConfig(ctx)
			switch name {
			case "noVersion":
				if e != nil || !s.Valid() {
					t.Fatal(e)
				}
				if _, e = c.BatchWrite(ctx, s, fixtureEdits()); !errors.Is(e, ErrVersion) {
					t.Fatal("no native version accepted")
				}
			case "unknownWrite":
				if e != nil {
					t.Fatal(e)
				}
				if _, e = c.BatchWrite(ctx, s, fixtureEdits()); !errors.Is(e, ErrOutcomeUnknown) {
					t.Fatal("lost response not unknown")
				}
				if _, e = c.BatchWrite(ctx, s, fixtureEdits()); !errors.Is(e, ErrClosed) {
					t.Fatal("unknown write replayed")
				}
				if writeRequests.Load() != 1 {
					t.Fatal("wrong native write count")
				}
			case "staleRead":
				if e != nil {
					t.Fatal(e)
				}
				if _, e = c.ReadConfig(ctx); e != nil {
					t.Fatal(e)
				}
				if _, e = c.BatchWrite(ctx, s, fixtureEdits()); !errors.Is(e, ErrVersion) {
					t.Fatal("stale native version accepted")
				}
			case "badEdit":
				if e != nil {
					t.Fatal(e)
				}
				edits := fixtureEdits()
				edits[2].KeyPath = "approval_policy"
				if _, e = c.BatchWrite(ctx, s, edits); !errors.Is(e, ErrInput) {
					t.Fatal("arbitrary config key accepted")
				}
			default:
				if e == nil || s.Valid() || len(s.RawJSON()) != 0 {
					t.Fatal("bad response returned snapshot")
				}
				if strings.Contains(e.Error(), "synthetic-private-text") {
					t.Fatal("native error text leaked")
				}
			}
		})
	}
}
