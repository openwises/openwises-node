package instanceweb

import (
	"math/big"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"
)

// Dependencies of the misc area (misc_*: /qr, /dl/{token},
// /server-setup.sh, /admin/guide, /admin/feedback, hook retry and the
// support messages of im.py / im_routes.py). app.go is shared, so they
// live in a registry keyed by *App and are replaced with the MiscSet*
// functions:
//
//   - QR encoder (segno): the default is the Go port in misc_qr.go;
//     MiscSetQR(a, nil) reproduces web.qr_code's ImportError fallback
//     (501, empty image/png body).
//   - setup script path (web.SETUP_SCRIPT_CANDIDATES =
//     <platform>/scripts/server-setup.sh): by default derived from
//     App.StaticDir (<platform>/app/static, as cmd/instance sets it);
//     MiscSetSetupScript overrides it ("" restores the default).
//
// Mail (feedback notification) uses App.Mail; hook redelivery uses the
// usr_* hook runner seam (UsrSetHookRunner).

type miscDeps struct {
	qr          func(text string) ([]byte, error)
	setupScript string
}

var miscRegistry = struct {
	sync.Mutex
	m map[*App]*miscDeps
}{m: map[*App]*miscDeps{}}

func init() {
	appInits = append(appInits, func(a *App) { miscOf(a) })
}

func miscOf(a *App) *miscDeps {
	miscRegistry.Lock()
	defer miscRegistry.Unlock()
	d := miscRegistry.m[a]
	if d == nil {
		d = &miscDeps{qr: miscQRPNG}
		miscRegistry.m[a] = d
	}
	return d
}

// MiscSetQR replaces the QR PNG encoder; nil means "segno not installed"
// (GET /qr answers 501).
func MiscSetQR(a *App, f func(text string) ([]byte, error)) {
	d := miscOf(a)
	miscRegistry.Lock()
	defer miscRegistry.Unlock()
	d.qr = f
}

// MiscSetSetupScript sets the server-setup.sh path ("" = derived default).
func MiscSetSetupScript(a *App, path string) {
	d := miscOf(a)
	miscRegistry.Lock()
	defer miscRegistry.Unlock()
	d.setupScript = path
}

// MiscForget drops a's registry entry (call when an App is discarded).
func MiscForget(a *App) {
	miscRegistry.Lock()
	defer miscRegistry.Unlock()
	delete(miscRegistry.m, a)
}

func (a *App) miscQR() func(string) ([]byte, error) {
	d := miscOf(a)
	miscRegistry.Lock()
	defer miscRegistry.Unlock()
	return d.qr
}

func (a *App) miscSetupScriptPath() string {
	d := miscOf(a)
	miscRegistry.Lock()
	p := d.setupScript
	miscRegistry.Unlock()
	if p != "" {
		return p
	}
	if a.StaticDir == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(filepath.Dir(a.StaticDir)), "scripts", "server-setup.sh")
}

// ---------- Python-compatible request helpers ----------

// miscDecodeReplace mirrors bytes.decode("utf-8", "replace"): one U+FFFD
// per maximal invalid subpart (Unicode 3-7 well-formed ranges).
func miscDecodeReplace(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	for i := 0; i < len(b); {
		c := b[i]
		if c < 0x80 {
			sb.WriteByte(c)
			i++
			continue
		}
		need, lo, hi := 0, byte(0x80), byte(0xbf)
		switch {
		case c >= 0xc2 && c <= 0xdf:
			need = 1
		case c == 0xe0:
			need, lo = 2, 0xa0
		case c >= 0xe1 && c <= 0xec, c == 0xee, c == 0xef:
			need = 2
		case c == 0xed:
			need, hi = 2, 0x9f
		case c == 0xf0:
			need, lo = 3, 0x90
		case c >= 0xf1 && c <= 0xf3:
			need = 3
		case c == 0xf4:
			need, hi = 3, 0x8f
		default:
			sb.WriteRune(utf8.RuneError)
			i++
			continue
		}
		j := i + 1
		ok := true
		for k := 0; k < need; k++ {
			if j >= len(b) || b[j] < lo || b[j] > hi {
				ok = false
				break
			}
			lo, hi = 0x80, 0xbf
			j++
		}
		if ok {
			sb.Write(b[i:j])
		} else {
			sb.WriteRune(utf8.RuneError)
		}
		i = j
	}
	return sb.String()
}

// miscUnquote mirrors urllib.parse.unquote(s) where s is the latin-1
// decoding of the raw query bytes (Starlette's QueryParams): ASCII runs
// are percent-decoded as UTF-8 with errors="replace", other characters
// stay as their latin-1 code points.
func miscUnquote(raw string) string {
	latin := func(s string) string {
		var sb strings.Builder
		for i := 0; i < len(s); i++ {
			sb.WriteRune(rune(s[i]))
		}
		return sb.String()
	}
	if !strings.Contains(raw, "%") {
		return latin(raw)
	}
	var sb strings.Builder
	for i := 0; i < len(raw); {
		if raw[i] >= 0x80 {
			sb.WriteRune(rune(raw[i]))
			i++
			continue
		}
		j := i
		for j < len(raw) && raw[j] < 0x80 {
			j++
		}
		run := raw[i:j]
		var out []byte
		for k := 0; k < len(run); k++ {
			if run[k] == '%' && k+2 < len(run) && isHex(run[k+1]) && isHex(run[k+2]) {
				out = append(out, unhex(run[k+1])<<4|unhex(run[k+2]))
				k += 2
				continue
			}
			out = append(out, run[k])
		}
		sb.WriteString(miscDecodeReplace(out))
		i = j
	}
	return sb.String()
}

// miscQuery mirrors request.query_params.get(name): parse_qsl(latin-1
// query, keep_blank_values=True), last value wins.
func miscQuery(r *http.Request, name string) (string, bool) {
	val, found := "", false
	for _, part := range strings.Split(r.URL.RawQuery, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		if miscUnquote(strings.ReplaceAll(k, "+", " ")) == name {
			val, found = miscUnquote(strings.ReplaceAll(v, "+", " ")), true
		}
	}
	return val, found
}

// miscPyDigit mirrors str.isdigit for one code point and reports the
// decimal value (-1 when the code point is a digit but not a decimal,
// which int() rejects).
func miscPyDigit(r rune) (int, bool) {
	for _, d := range miscPyDecimal {
		if r >= d[0] && r <= d[1] {
			return int(d[2] + r - d[0]), true
		}
	}
	for _, d := range miscPyDigitOnly {
		if r >= d[0] && r <= d[1] {
			return -1, true
		}
	}
	return 0, false
}

// miscIntError is a Python exception the route does not catch (500).
type miscIntError struct{ msg string }

func (e miscIntError) Error() string { return e.msg }

// miscAfter mirrors im_routes._after: int(raw) when raw.isdigit(), else
// 0. Python raises (and the request fails with 500) for digits int()
// rejects and for values SQLite cannot bind.
func miscAfter(r *http.Request) (int64, error) {
	raw, ok := miscQuery(r, "after")
	if !ok {
		raw = "0"
	}
	if raw == "" {
		return 0, nil
	}
	var digits []byte
	bad := false
	for _, c := range raw {
		v, ok := miscPyDigit(c)
		if !ok {
			return 0, nil
		}
		if v < 0 {
			bad, v = true, 0
		}
		digits = append(digits, byte('0'+v))
	}
	if bad {
		return 0, miscIntError{"ValueError: invalid literal for int() with base 10"}
	}
	if len(digits) > 4300 {
		return 0, miscIntError{"ValueError: Exceeds the limit (4300 digits) for integer string conversion"}
	}
	n, ok := new(big.Int).SetString(string(digits), 10)
	if !ok || !n.IsInt64() {
		return 0, miscIntError{"OverflowError: Python int too large to convert to SQLite INTEGER"}
	}
	return n.Int64(), nil
}

// miscRunes mirrors s[:n] on a Python str.
func miscRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}
