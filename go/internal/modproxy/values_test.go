package modproxy

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

type valuesFixture struct {
	JSON []struct {
		B64   string `json:"b64"`
		Canon string `json:"canon"`
		Error string `json:"error"`
		Depth int    `json:"depth"`
	} `json:"json"`
	PyStr []struct {
		Canon string `json:"canon"`
		JSON  string `json:"json"`
		Str   []rune `json:"str"`
		SHA   string `json:"sha"`
	} `json:"pystr"`
	Int []struct {
		S       string  `json:"s"`
		IsDigit bool    `json:"isdigit"`
		Int     *string `json:"int"`
	} `json:"int"`
	Netloc [][2]string `json:"netloc"`
	Keys   []struct {
		Auth      string `json:"auth"`
		XKey      string `json:"xkey"`
		Presented []rune `json:"presented"`
		FP        string `json:"fp"`
	} `json:"keys"`
	IDESecret string  `json:"ide_secret"`
	Labels    [][]any `json:"labels"`
	CryptoKey string  `json:"crypto_key"`
	Crypto    []struct {
		Plain string `json:"plain"`
		Blob  string `json:"blob"`
	} `json:"crypto"`
	Paths []struct {
		Path      string  `json:"path"`
		Query     string  `json:"query"`
		URLPath   *string `json:"url_path"`
		URLQuery  *string `json:"url_query"`
		RawPath   *string `json:"raw_path"`
		ModelPath *string `json:"model_path"`
		Error     string  `json:"error"`
	} `json:"paths"`
}

func loadValues(t *testing.T) valuesFixture {
	var f valuesFixture
	if err := json.Unmarshal(readFixture(t, "values.json"), &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// jsonASCII is json.dumps(s, ensure_ascii=True) over code points.
func jsonASCII(rs []rune) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range rs {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			switch {
			case r < 0x20 || (r >= 0x7F && r <= 0xFFFF):
				fmt.Fprintf(&b, `\u%04x`, r)
			case r > 0xFFFF:
				r -= 0x10000
				fmt.Fprintf(&b, `\u%04x\u%04x`, 0xD800+(r>>10), 0xDC00+(r&0x3FF))
			default:
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func canon(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case bool:
		if t {
			return "true"
		}
		return "false"
	case Number:
		if t.Float {
			return "f:" + PyFloatRepr(t.F)
		}
		return t.Text
	case string:
		rs, _ := runesWTF8(t)
		return "s:" + jsonASCII(rs)
	case []any:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = canon(x)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case *Object:
		parts := make([]string, len(t.Keys))
		for i, k := range t.Keys {
			rs, _ := runesWTF8(k)
			parts[i] = jsonASCII(rs) + ":" + canon(t.Vals[i])
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	return "?"
}

func TestLoadsJSONMatchesPython(t *testing.T) {
	f := loadValues(t)
	for i, c := range f.JSON {
		body, _ := base64.StdEncoding.DecodeString(c.B64)
		v, err := LoadsJSON(body)
		if c.Error != "" {
			if err == nil {
				t.Errorf("case %d %q: python %s, go ok %s", i, short(body), c.Error, canon(v))
			}
			continue
		}
		if err != nil {
			t.Errorf("case %d %q: go error %v", i, short(body), err)
			continue
		}
		got := canon(v)
		if c.Depth > 0 {
			got = "ok"
		}
		if got != c.Canon {
			t.Errorf("case %d %q:\n go     %s\n python %s", i, short(body), got, c.Canon)
		}
	}
	t.Logf("json cases %d", len(f.JSON))
}

func short(b []byte) string {
	if len(b) > 60 {
		return string(b[:60]) + "..."
	}
	return string(b)
}

func TestPyStrMatchesPython(t *testing.T) {
	f := loadValues(t)
	for _, c := range f.PyStr {
		v, err := LoadsJSON([]byte(c.JSON))
		if err != nil {
			t.Fatalf("%s: %v", c.JSON, err)
		}
		if canon(v) != c.Canon {
			t.Errorf("canon %s: go %s", c.Canon, canon(v))
		}
		if got := PyStr(v); string(got) != string(c.Str) || len(got) != len(c.Str) {
			t.Errorf("str(%s): go %q python %q", c.Canon, string(got), string(c.Str))
		}
		sha := ""
		if truthyJSON(v) {
			s := wtf8(PyStr(v))
			if !utf8.ValidString(s) {
				sha = "UnicodeEncodeError"
			} else {
				h := sha256.Sum256([]byte(s))
				sha = hex.EncodeToString(h[:])[:24]
			}
		}
		if sha != c.SHA {
			t.Errorf("session fp %s: go %s python %s", c.Canon, sha, c.SHA)
		}
	}
}

func TestPyIntIsDigitMatchesPython(t *testing.T) {
	f := loadValues(t)
	for _, c := range f.Int {
		if PyIsDigit(c.S) != c.IsDigit {
			t.Errorf("%q.isdigit(): go %v", c.S, !c.IsDigit)
		}
		v, err := PyInt(c.S)
		switch {
		case c.Int == nil && err == nil:
			t.Errorf("int(%q): go %s, python ValueError", c.S, v)
		case c.Int != nil && (err != nil || v.String() != *c.Int):
			t.Errorf("int(%q): go %v %v, python %s", c.S, v, err, *c.Int)
		}
	}
}

func TestFloatRepr(t *testing.T) {
	for in, want := range map[float64]string{1: "1.0", 0.1: "0.1", 1e16: "1e+16", 1e15: "1000000000000000.0",
		1.5e-7: "1.5e-07", 1e-5: "1e-05", 1e-4: "0.0001", 2.5e300: "2.5e+300", 123456789.12345679: "123456789.12345679",
		5e-324: "5e-324", -0.5: "-0.5", 1.7976931348623157e308: "1.7976931348623157e+308"} {
		if got := PyFloatRepr(in); got != want {
			t.Errorf("repr(%v) = %s want %s", in, got, want)
		}
	}
}

func TestURLNetlocMatchesPython(t *testing.T) {
	f := loadValues(t)
	for _, c := range f.Netloc {
		got, ok := URLNetloc([]rune(c[0]))
		if !ok || lowerPy(got) != c[1] {
			t.Errorf("urlparse(%q).netloc.lower(): go %q %v python %q", c[0], got, ok, c[1])
		}
	}
}

func TestPresentedKeyMatchesPython(t *testing.T) {
	f := loadValues(t)
	for _, c := range f.Keys {
		a, _ := base64.StdEncoding.DecodeString(c.Auth)
		x, _ := base64.StdEncoding.DecodeString(c.XKey)
		r := httptest.NewRequest("GET", "/", nil)
		if len(a) > 0 {
			r.Header["Authorization"] = []string{string(a)}
		}
		if len(x) > 0 {
			r.Header["X-Api-Key"] = []string{string(x)}
		}
		got := presentedKey(r)
		if got != string(c.Presented) {
			t.Errorf("presented(%q,%q): go %q python %q", a, x, got, string(c.Presented))
		}
		fp := ""
		if got != "" {
			fp = sha256hex([]byte(got))[:12]
		}
		if fp != c.FP {
			t.Errorf("fp: go %s python %s", fp, c.FP)
		}
	}
}

func TestCryptoInteropWithPython(t *testing.T) {
	f := loadValues(t)
	key, _ := hex.DecodeString(f.CryptoKey)
	c, err := NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range f.Crypto {
		blob, _ := hex.DecodeString(x.Blob)
		got, err := c.Decrypt(blob)
		if err != nil || got != x.Plain {
			t.Errorf("decrypt: %q %v want %q", got, err, x.Plain)
		}
		blob[len(blob)-1] ^= 1
		if _, err := c.Decrypt(blob); err == nil {
			t.Error("tampered blob decrypted")
		}
		enc, err := c.Encrypt(x.Plain)
		if err != nil {
			t.Fatal(err)
		}
		if back, err := c.Decrypt(enc); err != nil || back != x.Plain {
			t.Errorf("round trip %q", x.Plain)
		}
	}
	if _, err := c.Encrypt("\xed\xa0\x80"); err == nil {
		t.Error("surrogate plaintext encrypted (Python str.encode raises)")
	}
}

func TestRequestURLsMatchPython(t *testing.T) {
	f := loadValues(t)
	for _, c := range f.Paths {
		q, _ := base64.StdEncoding.DecodeString(c.Query)
		st := StarlettePath(c.Path)
		sq, qerr := StarletteQuery(string(q))
		if c.URLPath == nil || st != *c.URLPath || qerr != nil || sq != *c.URLQuery {
			t.Errorf("%q?%q: starlette go %q %q %v", c.Path, q, st, sq, qerr)
			continue
		}
		target, err := HTTPXTarget(st, sq)
		if c.Error != "" {
			if err == nil {
				t.Errorf("%q: python %s, go target %q", c.Path, c.Error, target)
			}
			continue
		}
		if err != nil || target != *c.RawPath {
			t.Errorf("%q?%q: httpx target go %q %v python %q", c.Path, q, target, err, *c.RawPath)
		}
		if mp := ModelPath(st); mp != *c.ModelPath {
			t.Errorf("%q: model path go %q python %q", c.Path, mp, *c.ModelPath)
		}
	}
}

func TestScopePathUnquote(t *testing.T) {
	for raw, want := range map[string]string{"/v1/%65mbeddings": "/v1/embeddings", "/a%zz": "/a%zz", "/a%2": "/a%2",
		"/%C3%A9": "/é", "/%E2%82x": "/\ufffdx", "/%FF%FE": "/\ufffd\ufffd", "/%ED%A0%80": "/\ufffd\ufffd\ufffd",
		"/%F0%9F%98": "/\ufffd", "/plain": "/plain"} {
		if got := ScopePath(raw); got != want {
			t.Errorf("ScopePath(%q) = %q want %q", raw, got, want)
		}
	}
}
