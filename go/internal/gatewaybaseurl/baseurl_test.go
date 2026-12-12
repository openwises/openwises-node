package gatewaybaseurl

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const fixtureSHA = "6354adaa22342a0247f666d14e7365f4e4874cfbb286a8b73eb899ff5e7f4eec"

type result struct {
	OK     string `json:"ok"`
	Error  string `json:"error"`
	Raised string `json:"raised"`
}

type fixture struct {
	IPv4Private    []string `json:"ipv4_private"`
	IPv4Exceptions []string `json:"ipv4_private_exceptions"`
	IPv4PublicExcl string   `json:"ipv4_public_exclusion"`
	IPv4Loopback   string   `json:"ipv4_loopback"`
	IPv6Private    []string `json:"ipv6_private"`
	IPv6Exceptions []string `json:"ipv6_private_exceptions"`
	Cases          []struct {
		URLHex string `json:"url_hex"`
		ASCII  bool   `json:"ascii"`
		Prod   result `json:"prod"`
		Test   result `json:"test"`
	} `json:"cases"`
	NonStrings []json.RawMessage `json:"non_strings"`
	Truthy     []json.RawMessage `json:"truthy_test_context"`
	Sweep      []struct {
		Version    int    `json:"version"`
		IntHex     string `json:"int_hex"`
		Compressed string `json:"compressed"`
		IsGlobal   bool   `json:"is_global"`
		IsLoopback bool   `json:"is_loopback"`
	} `json:"address_sweep"`
}

func load(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "gatewaybaseurl", "source.json"))
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(raw); hex.EncodeToString(h[:]) != fixtureSHA {
		t.Fatal("source fixture changed")
	}
	var d fixture
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func outcome(s string, err error) string {
	if err == nil {
		return "ok:" + s
	}
	for _, e := range []error{ErrInvalidURL, ErrInvalidHost, ErrHTTPSRequired, ErrLoopbackTestOnly, ErrNonpublic} {
		if errors.Is(err, e) {
			return "error:" + e.Error()
		}
	}
	return "other:" + err.Error()
}

func src(r result) string {
	switch {
	case r.Raised != "":
		return "raised:" + r.Raised
	case r.Error != "":
		return "error:" + r.Error
	}
	return "ok:" + r.OK
}

func TestNormalizeMatchesSourceOracle(t *testing.T) {
	d := load(t)
	if len(d.Cases) != 241 || len(d.NonStrings) != 5 || len(d.Truthy) != 6 {
		t.Fatalf("fixture shape %d/%d/%d", len(d.Cases), len(d.NonStrings), len(d.Truthy))
	}
	identical, d1, d1SourceSame, failed := 0, 0, 0, 0
	for _, c := range d.Cases {
		b, err := hex.DecodeString(c.URLHex)
		if err != nil {
			t.Fatal(err)
		}
		u := string(b)
		gp, gt := outcome(Normalize(u, false)), outcome(Normalize(u, true))
		sp, st := src(c.Prod), src(c.Test)
		if !c.ASCII { // D1
			want := "error:" + ErrInvalidURL.Error()
			if gp != want || gt != want {
				t.Errorf("D1 %q: go %s / %s", u, gp, gt)
				failed++
				continue
			}
			d1++
			if sp == want && st == want {
				d1SourceSame++
			}
			continue
		}
		if gp != sp || gt != st {
			t.Errorf("%q: go %s | %s, source %s | %s", u, gp, gt, sp, st)
			failed++
			continue
		}
		identical++
	}
	t.Logf("identical=%d d1=%d (source also invalid URL: %d) failed=%d", identical, d1, d1SourceSame, failed)
	if identical != 230 || d1 != 11 || d1SourceSame != 5 {
		t.Fatalf("identical=%d d1=%d d1SourceSame=%d", identical, d1, d1SourceSame)
	}
}

func TestExplicitTablesMatchPython(t *testing.T) {
	d := load(t)
	if !reflect.DeepEqual(d.IPv4Private, ipv4Private) || !reflect.DeepEqual(d.IPv4Exceptions, ipv4PrivateExceptions) ||
		d.IPv4PublicExcl != ipv4PublicExclusion || d.IPv4Loopback != ipv4Loopback ||
		!reflect.DeepEqual(d.IPv6Private, ipv6Private) || !reflect.DeepEqual(d.IPv6Exceptions, ipv6PrivateExceptions) {
		t.Fatal("explicit ipaddress tables differ from the pinned Python 3.13.5 tables")
	}
	if len(d.Sweep) != 214 {
		t.Fatalf("sweep %d", len(d.Sweep))
	}
	bad := 0
	for _, s := range d.Sweep {
		n, ok := new(big.Int).SetString(s.IntHex, 16)
		if !ok {
			t.Fatal(s.IntHex)
		}
		var a ip
		raw := n.FillBytes(make([]byte, 16))
		copy(a.b[:], raw)
		a.v4 = s.Version == 4
		if a.isGlobal() != s.IsGlobal || a.isLoopback() != s.IsLoopback || a.compressed() != s.Compressed {
			t.Errorf("%s: go global=%v loop=%v %q, python %v %v %q", s.Compressed, a.isGlobal(), a.isLoopback(), a.compressed(),
				s.IsGlobal, s.IsLoopback, s.Compressed)
			bad++
		}
		// the compressed text must parse back to the same address
		if back, ok := parseIP(s.Compressed); !ok || back != a {
			t.Errorf("%s does not round-trip", s.Compressed)
			bad++
		}
	}
	t.Logf("sweep identical=%d", len(d.Sweep)-bad)
}

func TestErrorsDoNotEchoInput(t *testing.T) {
	for _, u := range []string{"https://secret-token@gateway.example.com", "https://gateway.example.com/v9?key=SECRET",
		"https://10.0.0.1", "https://bücher.example", "http://gateway.example.com", "https://localhost"} {
		_, err := Normalize(u, false)
		if err == nil {
			t.Fatalf("%q accepted", u)
		}
		if strings.Contains(err.Error(), "example") || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "10.0") {
			t.Errorf("error echoes input: %v", err)
		}
	}
}

func TestBoundsAndOverflow(t *testing.T) {
	for _, u := range []string{"https://gateway.example.com:" + strings.Repeat("9", 400), "https://gateway.example.com:" + strings.Repeat("0", 300) + "443"} {
		got, err := Normalize(u, false)
		if strings.HasSuffix(u, "443") {
			if err != nil || got != "https://gateway.example.com/v1" {
				t.Errorf("leading-zero port: %q %v", got, err)
			}
		} else if !errors.Is(err, ErrInvalidURL) {
			t.Errorf("huge port: %v", err)
		}
	}
	// IPv6 text longer than 45 characters is refused like the source
	long := "https://[0000:0000:0000:0000:0000:0000:0000:0001" + "]"
	if _, err := Normalize(long, true); err != nil {
		t.Errorf("45-char IPv6 refused: %v", err)
	}
	if _, err := Normalize("https://[00000:0000:0000:0000:0000:0000:0000:0001]", true); !errors.Is(err, ErrInvalidURL) {
		t.Error("46-char IPv6 accepted")
	}
}
