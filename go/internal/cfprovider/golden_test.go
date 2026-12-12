package cfprovider

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// Golden replay for the cfprovider port: every step recorded from
// the Python original (go/fixtures/cfprovider/golden.json) is
// replayed against a scripted fake transport; request method, path,
// params and payload, the result or ProviderError code, and the
// durable decrypted envelope must all match.

type goldenDoc struct {
	Account    string       `json:"account"`
	ZoneID     string       `json:"zone_id"`
	Zone       string       `json:"zone"`
	Allocation string       `json:"allocation"`
	Alloc2     string       `json:"allocation2"`
	Alloc3     string       `json:"allocation3"`
	Hostname   string       `json:"hostname"`
	Hostname2  string       `json:"hostname2"`
	Device     string       `json:"device"`
	Origin     string       `json:"origin"`
	Operation  string       `json:"operation"`
	APIToken   string       `json:"api_token"`
	Steps      []goldenStep `json:"steps"`
}

type goldenStep struct {
	Name     string         `json:"name"`
	Result   any            `json:"result"`
	Error    string         `json:"error"`
	Calls    []goldenCall   `json:"calls"`
	Envelope map[string]any `json:"envelope"`
	HasEnv   bool           `json:"-"`
}

func (s *goldenStep) UnmarshalJSON(data []byte) error {
	type rawStep struct {
		Name     string          `json:"name"`
		Result   any             `json:"result"`
		Error    string          `json:"error"`
		Calls    []goldenCall    `json:"calls"`
		Envelope *map[string]any `json:"envelope"`
	}
	var raw rawStep
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	s.Name, s.Error, s.Calls = raw.Name, raw.Error, raw.Calls
	s.Result = normalize(raw.Result)
	if raw.Envelope != nil {
		s.HasEnv = true
		s.Envelope = normalize(*raw.Envelope).(map[string]any)
	}
	return nil
}

type goldenCall struct {
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Params        map[string]string `json:"params"`
	Payload       any               `json:"payload"`
	RespondStatus int               `json:"respond_status"`
	RespondText   string            `json:"respond_text"`
}

func normalize(v any) any {
	switch t := v.(type) {
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i
		}
		f, _ := t.Float64()
		return f
	case map[string]any:
		for k := range t {
			t[k] = normalize(t[k])
		}
		return t
	case []any:
		for i := range t {
			t[i] = normalize(t[i])
		}
		return t
	}
	return v
}

// stubStore mirrors the generator's stub accounts store: a sqlite
// database plus a deterministic base64 stub cipher, so the envelope
// both sides compare is the decrypted JSON.
type stubStore struct{ db *sql.DB }

func (s stubStore) DB() *sql.DB { return s.db }
func (s stubStore) CipherEncrypt(plain []byte) (string, error) {
	return base64.StdEncoding.EncodeToString(plain), nil
}
func (s stubStore) CipherDecrypt(sealed string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(sealed)
}

type scriptedTransport struct {
	t     *testing.T
	queue []goldenCall
	seen  []goldenCall
}

func (s *scriptedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if len(s.queue) == 0 {
		s.t.Fatalf("unexpected API call: %s %s", req.Method, req.URL.Path)
	}
	want := s.queue[0]
	s.queue = s.queue[1:]
	var payload any
	if req.Body != nil {
		raw, _ := io.ReadAll(req.Body)
		if len(raw) > 0 {
			v, err := parseStrictJSON(raw)
			if err != nil {
				s.t.Fatalf("request body not strict JSON: %v", err)
			}
			payload = v
		}
	}
	params := map[string]string{}
	for k, vs := range req.URL.Query() {
		if len(vs) > 0 {
			params[k] = vs[0]
		}
	}
	got := goldenCall{
		Method: req.Method,
		Path:   strings.TrimPrefix(req.URL.Path, "/client/v4"),
		Params: params, Payload: payload,
	}
	if canonicalJSON(got.Payload) != canonicalJSON(normalize(want.Payload)) ||
		got.Method != want.Method || got.Path != want.Path ||
		canonicalJSON(strMapAny(got.Params)) != canonicalJSON(strMapAny(want.Params)) {
		s.t.Fatalf("call mismatch:\n got: %s %s params=%v payload=%s\nwant: %s %s params=%v payload=%s",
			got.Method, got.Path, got.Params, canonicalJSON(got.Payload),
			want.Method, want.Path, want.Params, canonicalJSON(normalize(want.Payload)))
	}
	s.seen = append(s.seen, want)
	return &http.Response{
		StatusCode: want.RespondStatus,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(want.RespondText)),
		Request:    req,
	}, nil
}

func strMapAny(m map[string]string) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func fixedRand() io.Reader {
	return bytes.NewReader(bytes.Repeat([]byte{1}, 4096))
}

func TestGoldenCFProvider(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "cfprovider", "golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc goldenDoc
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	for i := range doc.Steps {
		doc.Steps[i].Result = normalize(doc.Steps[i].Result)
		for j := range doc.Steps[i].Calls {
			doc.Steps[i].Calls[j].Payload = normalize(doc.Steps[i].Calls[j].Payload)
		}
	}

	tmp := t.TempDir()
	lockDir := filepath.Join(tmp, "locks")
	if err := os.Mkdir(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(tmp, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := stubStore{db: db}
	transport := &scriptedTransport{t: t}
	api := NewAPI(doc.APIToken, transport, true)
	provider, err := NewProvider(store, api, doc.Account, doc.ZoneID, doc.Zone, lockDir, true)
	if err != nil {
		t.Fatal(err)
	}
	provider.Rand = fixedRand()
	if err := provider.Initialize(); err != nil {
		t.Fatal(err)
	}
	apiTransport := &scriptedTransport{t: t}
	api2 := NewAPI(doc.APIToken, apiTransport, true)

	readEnvelope := func(alloc string) map[string]any {
		var sealed string
		err := db.QueryRow(`SELECT envelope FROM instance_cloudflare_resources WHERE allocation=?`, alloc).Scan(&sealed)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		plain, err := store.CipherDecrypt(sealed)
		if err != nil {
			t.Fatal(err)
		}
		var value map[string]any
		if err := json.Unmarshal(plain, &value); err != nil {
			t.Fatal(err)
		}
		return value
	}

	run := func(step goldenStep) (any, error) {
		switch step.Name {
		case "verify_scope_ok", "verify_scope_dns_not_list":
			if err := provider.VerifyScope(); err != nil {
				return nil, err
			}
			return true, nil
		case "ensure_fresh", "ensure_ready", "ensure_rotate":
			return provider.Ensure(doc.Allocation, doc.Hostname, deviceFor(step.Name, doc), doc.Origin, doc.Operation)
		case "ensure_scope_changed":
			return provider.Ensure(doc.Allocation, doc.Hostname2, doc.Device, doc.Origin, doc.Operation)
		case "disable":
			return nil, provider.Disable(doc.Allocation)
		case "disable_unknown":
			return nil, provider.Disable(doc.Alloc2)
		case "ensure_name_conflict":
			return provider.Ensure(doc.Alloc2, doc.Hostname, doc.Device, doc.Origin, doc.Operation)
		case "ensure_ambiguous_create", "ensure_ambiguous_review":
			return provider.Ensure(doc.Alloc3, doc.Hostname, doc.Device, doc.Origin, doc.Operation)
		case "ensure_bad_hostname":
			return provider.Ensure(doc.Allocation, "example.com", doc.Device, doc.Origin, doc.Operation)
		case "ensure_bad_origin":
			return provider.Ensure(doc.Allocation, doc.Hostname, doc.Device, "http://127.0.0.1:9999", doc.Operation)
		case "ensure_bad_operation":
			return provider.Ensure(doc.Allocation, doc.Hostname, doc.Device, doc.Origin, "xyz")
		case "api_disabled":
			return NewAPI(doc.APIToken, nil, false).Request("GET", "/accounts/"+doc.Account+"/cfd_tunnel", nil, nil, zeroTime())
		case "api_bad_token":
			return NewAPI("short", apiTransport, true).Request("GET", "/accounts/"+doc.Account+"/cfd_tunnel", nil, nil, zeroTime())
		case "api_bad_path":
			return api2.Request("GET", "/users/self", nil, nil, zeroTime())
		case "api_bad_method":
			return api2.Request("HEAD", "/accounts/"+doc.Account+"/cfd_tunnel", nil, nil, zeroTime())
		case "api_http_500", "api_success_false", "api_duplicate_keys", "api_not_json":
			return api2.Request("GET", "/accounts/"+doc.Account+"/cfd_tunnel", nil, nil, zeroTime())
		case "api_list_result":
			return api2.Request("GET", "/zones/"+doc.ZoneID+"/dns_records", nil,
				map[string]string{"per_page": "1", "page": "1"}, zeroTime())
		case "provider_bad_account":
			_, err := NewProvider(store, api, "xyz", doc.ZoneID, doc.Zone, lockDir, true)
			return nil, err
		case "provider_disabled_ensure":
			p2, err := NewProvider(store, api, doc.Account, doc.ZoneID, doc.Zone, lockDir, false)
			if err != nil {
				return nil, err
			}
			return p2.Ensure(doc.Allocation, doc.Hostname, doc.Device, doc.Origin, doc.Operation)
		}
		t.Fatalf("unknown step %s", step.Name)
		return nil, nil
	}

	for _, step := range doc.Steps {
		// Route the step's recorded calls to the right transport.
		if strings.HasPrefix(step.Name, "api_") {
			apiTransport.queue = append(apiTransport.queue, step.Calls...)
		} else {
			transport.queue = append(transport.queue, step.Calls...)
		}
		result, err := run(step)
		if step.Error != "" {
			if err == nil {
				t.Fatalf("%s: expected error %q, got result %v", step.Name, step.Error, result)
			}
			got := CodeOf(err)
			if got == "" {
				got = err.Error()
				if strings.HasPrefix(step.Error, "ValueError: ") {
					got = "ValueError: " + got
				}
			}
			if got != step.Error {
				t.Fatalf("%s: error = %q, want %q", step.Name, got, step.Error)
			}
		} else {
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", step.Name, err)
			}
			if canonicalJSON(result) != canonicalJSON(step.Result) {
				t.Fatalf("%s: result = %s, want %s", step.Name, canonicalJSON(result), canonicalJSON(step.Result))
			}
		}
		if step.HasEnv {
			alloc := doc.Allocation
			if strings.Contains(step.Name, "conflict") || step.Name == "disable_unknown" {
				alloc = doc.Alloc2
			}
			if strings.HasPrefix(step.Name, "ensure_ambiguous") {
				alloc = doc.Alloc3
			}
			env := readEnvelope(alloc)
			if canonicalJSON(env) != canonicalJSON(step.Envelope) {
				t.Fatalf("%s: envelope = %s, want %s", step.Name, canonicalJSON(env), canonicalJSON(step.Envelope))
			}
		}
	}
	if len(transport.queue) != 0 || len(apiTransport.queue) != 0 {
		t.Fatalf("unconsumed scripted calls: provider=%d api=%d", len(transport.queue), len(apiTransport.queue))
	}
}

func zeroTime() time.Time { return time.Time{} }

func deviceFor(name string, doc goldenDoc) string {
	if name == "ensure_rotate" {
		return "device-2"
	}
	return doc.Device
}
