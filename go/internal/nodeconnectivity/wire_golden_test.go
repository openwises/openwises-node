package connectivity

// Q47 wire parity (2026-11-09). The Go agent's first production
// heartbeat after the pilot node cutover was refused although `status`
// matched Python: the Go request carried no Content-Type, and the
// center's /instance/v1 route answers 415 json_required before it looks
// at the proof. Every rotation POST then failed the same way and burnt
// the 3-mint budget. The earlier dual-run tests compared outcomes over
// fake transports, never request bytes.
//
// This test replays the golden that go/fixtures/generate_agent_wire_golden.py
// recorded from the REAL Python AgentTransport.send (httpx MockTransport,
// pinned clock/jti/rotation_id, throwaway key) and requires the Go request
// to match it where the center reads it: method, URL, Host, Content-Type,
// Content-Length, Accept, Accept-Encoding, Authorization, the body bytes,
// and the DPoP JOSE header and claims bytes. Both the Python proof and the
// Go proof must pass the center's identity.Verify. The credential record
// after the call must equal Python's (phase and rot).
//
// Intentional differences: User-Agent (python-httpx vs Go-http-client) and
// Connection: keep-alive (Go's HTTP/1.1 default); the center reads neither.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/nodeidentity"
	"openwises/platform/internal/nodelicensing"
)

type wireGoldenRequest struct {
	Method  string     `json:"method"`
	URL     string     `json:"url"`
	Headers [][]string `json:"headers"`
	Body    string     `json:"body"`
}

func (r wireGoldenRequest) header(name string) (string, bool) {
	for _, h := range r.Headers {
		if h[0] == name {
			return h[1], true
		}
	}
	return "", false
}

type wireGoldenScenario struct {
	Name              string              `json:"name"`
	Clock             int64               `json:"clock"`
	RotationReconcile bool                `json:"rotation_reconcile"`
	Record            string              `json:"record"`
	Result            map[string]string   `json:"result"`
	Requests          []wireGoldenRequest `json:"requests"`
	After             map[string]any      `json:"after"`
}

type wireGolden struct {
	Origin       string               `json:"origin"`
	SiteID       string               `json:"site_id"`
	Binding      map[string]string    `json:"binding"`
	RandomByte   byte                 `json:"random_byte"`
	ChallengeID  string               `json:"challenge_id"`
	LastSequence int64                `json:"last_sequence"`
	NonceKey     string               `json:"nonce_key"`
	NonceContext string               `json:"nonce_context"`
	Access       string               `json:"access"`
	Scenarios    []wireGoldenScenario `json:"scenarios"`
}

type wireCapture struct {
	method, url, host, body string
	header                  http.Header
	contentLength           int64
	transferEncoding        []string
}

// wireCaptureRT records the request as the Go client hands it to the
// transport and answers what the Python generator's mock answered. It
// never dials.
type wireCaptureRT struct{ got []wireCapture }

func (c *wireCaptureRT) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(r.Body)
	c.got = append(c.got, wireCapture{method: r.Method, url: r.URL.String(), host: r.URL.Host,
		body: string(raw), header: r.Header.Clone(), contentLength: r.ContentLength,
		transferEncoding: r.TransferEncoding})
	status, body := 400, `{"error":"invalid_grant"}`
	if r.URL.Path == licensing.HeartbeatPath {
		status, body = 200, `{"schema_version":1,"receipt":"receipt-x"}`
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: r}, nil
}

func loadWireGolden(t *testing.T) *wireGolden {
	t.Helper()
	raw, err := legacybrand.ReadFixture("../../fixtures/agent/python_wire_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g wireGolden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	if len(g.Scenarios) != 3 {
		t.Fatalf("golden scenarios %d", len(g.Scenarios))
	}
	renameGoldenAgentClient(t, &g)
	return &g
}

// renameGoldenAgentClient applies the phase A wire change to the Python
// requests: the agent sends the renamed client id (the centre accepts both
// and maps it to the profile's stored id). The body grows by the length
// difference, so content-length follows.
func renameGoldenAgentClient(t *testing.T, g *wireGolden) {
	t.Helper()
	old := `"client_id":"` + identity.InstanceClientID + `"`
	cur := `"client_id":"` + identity.RenamedInstanceClientID + `"`
	hits := 0
	for i := range g.Scenarios {
		for j := range g.Scenarios[i].Requests {
			r := &g.Scenarios[i].Requests[j]
			n := strings.Count(r.Body, old)
			if n == 0 {
				continue
			}
			hits += n
			r.Body = strings.ReplaceAll(r.Body, old, cur)
			for _, h := range r.Headers {
				if h[0] == "content-length" {
					v, err := strconv.Atoi(h[1])
					if err != nil {
						t.Fatal(err)
					}
					h[1] = strconv.Itoa(v + n*(len(cur)-len(old)))
				}
			}
		}
	}
	if hits == 0 {
		t.Fatal("agent client rename never matched the golden")
	}
}

func b64Segment(t *testing.T, proof string, i int) string {
	t.Helper()
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("proof segments %d", len(parts))
	}
	raw, err := identity.Unb64(parts[i])
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestQ47WireParityWithPythonGolden(t *testing.T) {
	g := loadWireGolden(t)
	nonces, err := identity.NewNonces([]byte(g.NonceKey), g.NonceContext)
	if err != nil {
		t.Fatal(err)
	}
	if g.NonceContext != licensing.NonceContext(g.Origin, g.SiteID, identity.InstanceProfile.ClientID) {
		t.Fatalf("nonce context %q is not the center's", g.NonceContext)
	}
	binding := &licensing.Binding{OwnerID: g.Binding["owner_id"], OrderID: g.Binding["order_id"],
		LicenseID: g.Binding["license_id"], InstanceID: g.Binding["instance_id"]}
	for _, sc := range g.Scenarios {
		t.Run(sc.Name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "credentials.json")
			if err := os.WriteFile(path, []byte(sc.Record), 0o600); err != nil {
				t.Fatal(err)
			}
			clock := float64(sc.Clock)
			creds, err := NewAgentCredentials(path, g.Origin, g.SiteID, binding, func() float64 { return clock })
			if err != nil {
				t.Fatal(err)
			}
			creds.Random = func(n int) ([]byte, error) { return bytes.Repeat([]byte{g.RandomByte}, n), nil }
			rt := &wireCaptureRT{}
			tr, err := NewAgentTransport(creds, TransportConfig{Enabled: true, RoundTripper: wireRecRT(t, rt),
				RotationReconcile: sc.RotationReconcile})
			if err != nil {
				t.Fatal(err)
			}
			headers, err := tr.Headers("POST", g.Origin+licensing.HeartbeatPath)
			if err != nil {
				t.Fatal(err)
			}
			receipt, sendErr := tr.Send(context.Background(), licensing.HeartbeatPayload{SchemaVersion: 1,
				InstanceID: binding.InstanceID, ChallengeID: g.ChallengeID, LastSequence: g.LastSequence}, headers)
			if want, ok := sc.Result["receipt"]; ok {
				if sendErr != nil || receipt != want {
					t.Fatalf("receipt %q err %v, Python %q", receipt, sendErr, want)
				}
			} else if sendErr == nil {
				t.Fatalf("Go succeeded, Python failed with %s", sc.Result["error"])
			}
			if len(rt.got) != len(sc.Requests) {
				t.Fatalf("requests: Go %d, Python %d", len(rt.got), len(sc.Requests))
			}
			for i, py := range sc.Requests {
				got := rt.got[i]
				if got.method != py.Method || got.url != py.URL {
					t.Fatalf("request %d: Go %s %s, Python %s %s", i, got.method, got.url, py.Method, py.URL)
				}
				pyHost, _ := py.header("host")
				pyLen, _ := py.header("content-length")
				if got.host != pyHost || strconv.FormatInt(got.contentLength, 10) != pyLen || len(got.transferEncoding) != 0 {
					t.Fatalf("request %d: host %q len %d te %v, Python host %q len %s",
						i, got.host, got.contentLength, got.transferEncoding, pyHost, pyLen)
				}
				for _, name := range []string{"content-type", "accept", "accept-encoding", "authorization"} {
					want, present := py.header(name)
					have := got.header.Get(name)
					if present != (have != "") || have != want {
						t.Errorf("request %d header %s: Go %q, Python %q", i, name, have, want)
					}
				}
				if got.body != py.Body {
					t.Errorf("request %d body:\n Go     %s\n Python %s", i, got.body, py.Body)
				}
				pyProof, _ := py.header("dpop")
				goProof := got.header.Get("DPoP")
				for seg, label := range []string{"JOSE header", "claims"} {
					if a, b := b64Segment(t, goProof, seg), b64Segment(t, pyProof, seg); a != b {
						t.Errorf("request %d DPoP %s:\n Go     %s\n Python %s", i, label, a, b)
					}
				}
				var access *string
				if strings.HasSuffix(py.URL, licensing.HeartbeatPath) {
					access = &g.Access
				}
				for who, proof := range map[string]string{"Python": pyProof, "Go": goProof} {
					if _, err := identity.Verify(proof, "POST", py.URL, sc.Clock, nonces, access); err != nil {
						t.Errorf("request %d: center identity.Verify refused the %s proof: %v", i, who, err)
					}
				}
			}
			raw, err := legacybrand.ReadFixture(path)
			if err != nil {
				t.Fatal(err)
			}
			var after map[string]any
			if err := json.Unmarshal(raw, &after); err != nil {
				t.Fatal(err)
			}
			if after["phase"] != sc.After["phase"] || !reflect.DeepEqual(after["rot"], sc.After["rot"]) ||
				!reflect.DeepEqual(after["access_expires_at"], sc.After["access_expires_at"]) {
				t.Fatalf("after: Go phase %v rot %v exp %v, Python phase %v rot %v exp %v",
					after["phase"], after["rot"], after["access_expires_at"],
					sc.After["phase"], sc.After["rot"], sc.After["access_expires_at"])
			}
		})
	}
}
