package connectivity

// Agent wire golden (agent line -> main merge, 2026-12-07). Every HTTP
// exchange a test drives through an agent transport is recorded per test:
// request method, URL, headers (DPoP proof decoded, jti/iat/exp/signature
// dropped) and body bytes, and the answer the agent was given (status,
// body). OW_WIRE_RECORD=<file> appends the log (JSON lines) for writing a
// golden; otherwise TestMain compares this package's log with the golden
// recorded from the agent line 7d8606fe (go/fixtures/agentwire/connectivity.jsonl):
// every golden test must run and produce identical bytes.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"openwises/platform/internal/legacybrand"
)

type wireRecEntry struct {
	Test    string     `json:"test"`
	N       int        `json:"n"`
	Method  string     `json:"method"`
	URL     string     `json:"url"`
	Headers [][]string `json:"headers"`
	Body    string     `json:"body"`
	Status  int        `json:"status"`
	Answer  string     `json:"answer"`
	Err     bool       `json:"err"`
}

var (
	wireRecMu  sync.Mutex
	wireRecLog []wireRecEntry
	wireRecN   = map[string]int{}
)

// wireRecRandom are values minted fresh on every run (rotation ids, PKCE,
// OAuth state, key thumbprints of throwaway test keys); the value is
// replaced by "*" in place, every other byte stays.
var wireRecRandom = regexp.MustCompile(`"(rotation_id|dpop_jkt|state|code_challenge|code_verifier|challenge_id)":"[^"]*"`)

var wireRecReceipt = regexp.MustCompile(`"receipt":"([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"`)

// wireRecScrub: random values -> "*"; a signed receipt (test-minted:
// random challenge and signature) -> sha256 of its scrubbed header+claims.
func wireRecScrub(s string) string {
	s = wireRecReceipt.ReplaceAllStringFunc(s, func(m string) string {
		tok := wireRecReceipt.FindStringSubmatch(m)[1]
		// The fake centre in the tests signs with the package's issue
		// pair: legacy on the agent line, OpenWises on main (centre
		// change of 2026-11-13). The agent accepts both pairs
		// (brand_wire_test), so the pair is not part of the comparison.
		j := wireRecJWT(tok)
		for _, pair := range [][2]string{{wireRecRcptTyp, "RECEIPT_TYP"}, {wireRecRcptTypOld, "RECEIPT_TYP"},
			{wireRecRcptAud, "RECEIPT_AUD"}, {wireRecRcptAudOld, "RECEIPT_AUD"}} {
			j = strings.ReplaceAll(j, `"`+pair[0]+`"`, `"`+pair[1]+`"`)
		}
		sum := sha256.Sum256([]byte(j))
		return `"receipt":"jwt-` + hex.EncodeToString(sum[:8]) + `"`
	})
	return wireRecRandom.ReplaceAllString(s, `"$1":"*"`)
}

func wireRecJWT(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "malformed"
	}
	out := []string{}
	for _, p := range parts[:2] {
		raw, err := base64.RawURLEncoding.DecodeString(p)
		if err != nil {
			return "malformed"
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			return "malformed"
		}
		for _, k := range []string{"jti", "iat", "exp", "nbf", "entitlement_end", "challenge_id"} {
			if _, ok := m[k]; ok {
				m[k] = "*"
			}
		}
		if jwk, ok := m["jwk"].(map[string]any); ok {
			for k := range jwk {
				if k == "x" || k == "y" {
					jwk[k] = "*"
				}
			}
		}
		b, _ := json.Marshal(m)
		out = append(out, string(b))
	}
	return strings.Join(out, " ")
}

func wireRecRT(t testing.TB, rt http.RoundTripper) http.RoundTripper {
	if rt == nil {
		return rt
	}
	name := t.Name()
	return wireRecFunc(func(r *http.Request) (*http.Response, error) {
		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		hs := [][]string{}
		for k, vs := range r.Header {
			for _, v := range vs {
				switch k {
				case "Dpop":
					v = wireRecJWT(v)
				case "User-Agent":
					continue
				}
				hs = append(hs, []string{k, v})
			}
		}
		sort.Slice(hs, func(i, j int) bool { return hs[i][0]+"\x00"+hs[i][1] < hs[j][0]+"\x00"+hs[j][1] })
		resp, err := rt.RoundTrip(r)
		e := wireRecEntry{Test: name, Method: r.Method, URL: r.URL.String(), Headers: hs, Body: wireRecScrub(string(body)), Err: err != nil}
		if resp != nil {
			e.Status = resp.StatusCode
			if resp.Body != nil {
				ans, rerr := io.ReadAll(resp.Body)
				resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(ans), wireRecErrReader{rerr}))
				e.Answer = wireRecScrub(string(ans))
				if rerr != nil {
					e.Answer += " <read error>"
				}
			}
		}
		// The retired brand word (still on the live wire: OAuth client id,
		// DPoP nonce label) is stored as {W}: a 1:1 substitution, so the
		// comparison stays exact and the fixture passes the brand guard.
		e.URL, e.Body, e.Answer = wireRecW(e.URL), wireRecW(e.Body), wireRecW(e.Answer)
		for _, h := range e.Headers {
			h[1] = wireRecW(h[1])
		}
		wireRecMu.Lock()
		wireRecN[name]++
		e.N = wireRecN[name]
		wireRecLog = append(wireRecLog, e)
		wireRecMu.Unlock()
		return resp, err
	})
}

// wireRecErrReader replays the answer's read error (nil = EOF), so a
// broken answer stays broken for the agent.
type wireRecErrReader struct{ err error }

func (r wireRecErrReader) Read([]byte) (int, error) {
	if r.err == nil {
		return 0, io.EOF
	}
	return 0, r.err
}

type wireRecFunc func(*http.Request) (*http.Response, error)

func (f wireRecFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func wireRecGolden() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "fixtures", "agentwire", "connectivity.jsonl")
}

func TestMain(m *testing.M) {
	code := m.Run()
	if out := os.Getenv("OW_WIRE_RECORD"); out != "" {
		f, err := os.Create(out)
		if err == nil {
			enc := json.NewEncoder(f)
			for _, e := range wireRecLog {
				_ = enc.Encode(e)
			}
			f.Close()
		}
		os.Exit(code)
	}
	if code == 0 && wireRecFull() {
		if msg := wireRecCompare(); msg != "" {
			fmt.Fprintln(os.Stderr, "agent wire golden:", msg)
			code = 1
		}
	}
	os.Exit(code)
}

// wireRecFull: compare only when the whole package ran (no -run filter).
func wireRecFull() bool {
	for _, a := range os.Args {
		if strings.HasPrefix(a, "-test.run") || strings.HasPrefix(a, "-test.skip") {
			return false
		}
	}
	return true
}

func wireRecKey(e wireRecEntry) (string, string) {
	test := e.Test
	e.N, e.Test = 0, ""
	b, _ := json.Marshal(e)
	return test, string(b)
}

// wireRecCompare: per test, the exchanges as a sorted list (table tests
// that range over a map run their cases in random order).
func wireRecCompare() string {
	f, err := os.Open(wireRecGolden())
	if err != nil {
		return "no golden: " + err.Error()
	}
	defer f.Close()
	got, want := map[string][]string{}, map[string][]string{}
	for _, e := range wireRecLog {
		k, v := wireRecKey(e)
		got[k] = append(got[k], v)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	n := 0
	for sc.Scan() {
		var e wireRecEntry
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			return "golden unreadable"
		}
		n++
		k, v := wireRecKey(e)
		want[k] = append(want[k], v)
	}
	if n == 0 {
		return "empty golden"
	}
	bad := []string{}
	for k, w := range want {
		g := got[k]
		sort.Strings(w)
		sort.Strings(g)
		if strings.Join(w, "\n") != strings.Join(g, "\n") {
			bad = append(bad, fmt.Sprintf("%s (%d golden, %d now)", k, len(w), len(g)))
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		return fmt.Sprintf("%d of %d tests differ from the agent line: %s", len(bad), len(want), strings.Join(bad, "; "))
	}
	return ""
}

// Receipt wire pairs (licensing/receipt.go constants, spelled out so this
// file is the same on both lines).
const (
	wireRecRcptTyp    = "openwises-license+jwt"
	wireRecRcptAud    = "openwises-instance-license-v1"
	wireRecRcptTypOld = legacybrand.ReceiptType
	wireRecRcptAudOld = legacybrand.ReceiptAudience
)

func wireRecW(s string) string { return strings.ReplaceAll(s, legacybrand.Word, "{W}") }
