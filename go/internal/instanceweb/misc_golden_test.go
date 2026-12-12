package instanceweb

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"openwises/platform/internal/legacybrand"
)

// Golden replay of the misc area: testdata/golden_misc.json from
// go/fixtures/generate_instanceweb_misc_golden.py. Mail (mailer.send) and
// the hook command (hooks.run_hook) are fakes that follow the scenario's
// "misc" script and record their calls, which must equal the Python side
// calls. GET /qr PNGs are compared chunk by chunk with the IDAT payload
// inflated (Go's deflate stream differs from CPython zlib's); the module
// matrices are compared exactly against segno in TestMiscQRMatrices.

type miscScript struct {
	NoSegno      bool            `json:"no_segno"`
	SetupScript  json.RawMessage `json:"setup_script"`
	Fail         map[string]bool `json:"fail"`
	PackageB64   string          `json:"package_b64"`
	PackageMtime int64           `json:"package_mtime"`
}

type miscExtra struct {
	Name    string             `json:"name"`
	Misc    miscScript         `json:"misc"`
	KVAfter map[string]*string `json:"kv_after"`
}

type miscFake struct {
	mu    sync.Mutex
	s     miscScript
	calls []map[string]any
}

func (f *miscFake) rec(call string, args ...any) {
	f.calls = append(f.calls, map[string]any{"call": call, "args": args})
}

func (f *miscFake) Send(_ context.Context, to, subject, text, _ string) (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("mail.send", to, subject, text)
	if f.s.Fail["mail.send"] {
		return false, "smtp down"
	}
	return true, ""
}

func (f *miscFake) hook(_ context.Context, body string) (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rec("hook.run", body)
	if f.s.Fail["hook.run"] {
		return false, "exit 1: boom"
	}
	return true, "done"
}

func miscLoadExtras(t *testing.T) map[string]miscExtra {
	t.Helper()
	raw, err := legacybrand.ReadFixture(filepath.Join("testdata", "golden_misc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Scenarios []miscExtra `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]miscExtra{}
	for _, e := range doc.Scenarios {
		out[e.Name] = e
	}
	return out
}

// miscIsPNG reports scenarios answered with a segno PNG.
func miscIsPNG(sc goldenScenario) bool {
	return sc.Status == 200 && sc.ResponseHeaders["content-type"] == "image/png"
}

func TestMiscGolden(t *testing.T) {
	g := loadGoldenFile(t, "golden_misc.json")
	extras := miscLoadExtras(t)
	dir := t.TempDir()
	pkg := filepath.Join(dir, "pkg.zip")
	for _, e := range extras {
		if e.Misc.PackageB64 != "" {
			b, _ := base64.StdEncoding.DecodeString(e.Misc.PackageB64)
			os.WriteFile(pkg, b, 0o600)
			mt := time.Unix(e.Misc.PackageMtime, 0)
			os.Chtimes(pkg, mt, mt)
			break
		}
	}
	replay := *g
	replay.Scenarios = nil
	var pngs []goldenScenario
	for _, sc := range g.Scenarios {
		sc.ReqSQL = strings.ReplaceAll(sc.ReqSQL, "@PKG@", pkg)
		if miscIsPNG(sc) {
			pngs = append(pngs, sc)
		} else {
			replay.Scenarios = append(replay.Scenarios, sc)
		}
	}
	if len(pngs) == 0 {
		t.Fatal("no PNG scenarios")
	}
	fakes := map[string]*miscFake{}
	var mu sync.Mutex
	setup := func(t *testing.T, a *App, sc *goldenScenario) {
		e := extras[sc.Name]
		f := &miscFake{s: e.Misc}
		mu.Lock()
		fakes[sc.Name] = f
		mu.Unlock()
		a.Mail = f
		UsrSetHookRunner(a, f.hook)
		if e.Misc.NoSegno {
			MiscSetQR(a, nil)
		}
		if len(e.Misc.SetupScript) > 0 {
			var b64 string
			path := filepath.Join(t.TempDir(), "absent.sh")
			if json.Unmarshal(e.Misc.SetupScript, &b64) == nil && b64 != "" {
				raw, _ := base64.StdEncoding.DecodeString(b64)
				os.WriteFile(path, raw, 0o600)
			}
			MiscSetSetupScript(a, path)
		}
		t.Cleanup(func() { UsrForget(a); MiscForget(a) })
	}
	goldenAfter[&replay] = func(t *testing.T, a *App, sc *goldenScenario) {
		mu.Lock()
		f := fakes[sc.Name]
		mu.Unlock()
		got, _ := json.Marshal(f.calls)
		want, _ := json.Marshal(sc.SideCalls)
		if len(f.calls) == 0 && len(sc.SideCalls) == 0 {
			got, want = []byte("[]"), []byte("[]")
		}
		if !jsonEquivalent(got, want) {
			t.Errorf("side calls\n got %s\nwant %s", got, want)
		}
		for k, want := range extras[sc.Name].KVAfter {
			v, ok, err := a.Store.KVGet(context.Background(), k)
			if err != nil {
				t.Fatal(err)
			}
			if (want == nil) != !ok || (want != nil && *want != v) {
				t.Errorf("kv_after %s = %q (%v), want %v", k, v, ok, want)
			}
		}
	}
	replayGolden(t, &replay, setup)
	for _, sc := range pngs {
		sc := sc
		t.Run(sc.Name, func(t *testing.T) {
			a, _ := goldenApp(t, g, sc.World)
			t.Cleanup(func() { UsrForget(a); MiscForget(a) })
			req := httptest.NewRequest(sc.Method, "https://node.example.invalid"+sc.Path, nil)
			req.RemoteAddr = "testclient:50000"
			for k, v := range sc.Headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			a.ServeHTTP(rec, req)
			res := rec.Result()
			if res.StatusCode != sc.Status {
				t.Fatalf("status %d, want %d: %s", res.StatusCode, sc.Status, rec.Body.String())
			}
			got := map[string]string{}
			for k, vs := range res.Header {
				if lk := strings.ToLower(k); lk != "content-length" {
					got[lk] = strings.Join(vs, ", ")
				}
			}
			if !mapsEqual(got, sc.ResponseHeaders) {
				t.Errorf("headers\n got %v\nwant %v", got, sc.ResponseHeaders)
			}
			want, _ := base64.StdEncoding.DecodeString(sc.BodyB64)
			if err := miscSamePNG(rec.Body.Bytes(), want); err != nil {
				t.Error(err)
			}
		})
	}
}

type miscChunk struct {
	typ  string
	data []byte
}

func miscChunks(b []byte) ([]miscChunk, error) {
	if !bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")) {
		return nil, fmt.Errorf("not a PNG")
	}
	b = b[8:]
	var out []miscChunk
	for len(b) >= 12 {
		n := binary.BigEndian.Uint32(b)
		if int(n)+12 > len(b) {
			return nil, fmt.Errorf("truncated chunk")
		}
		out = append(out, miscChunk{string(b[4:8]), b[8 : 8+n]})
		// the CRC is checked by comparing it too
		out = append(out, miscChunk{"crc:" + string(b[4:8]), b[8+n : 12+n]})
		b = b[12+n:]
	}
	if len(b) != 0 {
		return nil, fmt.Errorf("trailing bytes")
	}
	return out, nil
}

// miscSamePNG: identical chunk sequence; IDAT compared inflated (its
// CRC necessarily differs with the deflate stream).
func miscSamePNG(got, want []byte) error {
	gc, err := miscChunks(got)
	if err != nil {
		return fmt.Errorf("go png: %v", err)
	}
	wc, err := miscChunks(want)
	if err != nil {
		return fmt.Errorf("python png: %v", err)
	}
	if len(gc) != len(wc) {
		return fmt.Errorf("chunk count %d, want %d", len(gc), len(wc))
	}
	for i := range gc {
		if gc[i].typ != wc[i].typ {
			return fmt.Errorf("chunk %d %s, want %s", i, gc[i].typ, wc[i].typ)
		}
		switch gc[i].typ {
		case "IDAT":
			a, err1 := miscInflate(gc[i].data)
			b, err2 := miscInflate(wc[i].data)
			if err1 != nil || err2 != nil {
				return fmt.Errorf("inflate: %v %v", err1, err2)
			}
			if !bytes.Equal(a, b) {
				return fmt.Errorf("IDAT scanlines differ (%d vs %d bytes)", len(a), len(b))
			}
			if !bytes.Equal(gc[i].data[:2], wc[i].data[:2]) {
				return fmt.Errorf("zlib header %x, want %x", gc[i].data[:2], wc[i].data[:2])
			}
		case "crc:IDAT":
		default:
			if !bytes.Equal(gc[i].data, wc[i].data) {
				return fmt.Errorf("chunk %s differs", gc[i].typ)
			}
		}
	}
	return nil
}

func miscInflate(b []byte) ([]byte, error) {
	r, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// TestMiscQRMatrices compares the Go encoder with segno.make(text,
// error="m") module by module (version, boosted error level, mask, and
// the overflow error) for every vector in testdata/golden_misc_qr.json.
func TestMiscQRMatrices(t *testing.T) {
	raw, err := legacybrand.ReadFixture(filepath.Join("testdata", "golden_misc_qr.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Segno   string `json:"segno"`
		Vectors []struct {
			Text    string   `json:"text"`
			Error   string   `json:"error"`
			Version any      `json:"version"`
			Level   string   `json:"error_level"`
			Mask    int      `json:"mask"`
			Rows    []string `json:"rows"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Segno != "1.6.6" || len(doc.Vectors) < 200 {
		t.Fatalf("unexpected vector file: segno %s, %d vectors", doc.Segno, len(doc.Vectors))
	}
	versions := map[int]bool{}
	for i, v := range doc.Vectors {
		m, ver, lvl, mask, err := miscQRMatrix(v.Text)
		if v.Error != "" {
			if err != errMiscQROverflow {
				t.Errorf("vector %d (%q...): want %s, got err %v", i, miscRunes(v.Text, 20), v.Error, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("vector %d: %v", i, err)
			continue
		}
		versions[ver] = true
		vname := fmt.Sprint(ver)
		if ver < 1 {
			vname = fmt.Sprintf("M%d", ver+4)
		}
		lname := map[int]string{miscErrL: "L", miscErrM: "M", miscErrQ: "Q", miscErrH: "H"}[lvl]
		if vname != fmt.Sprint(v.Version) || lname != v.Level || mask != v.Mask {
			t.Errorf("vector %d (%q...): version/error/mask %s/%s/%d, want %v/%s/%d", i, miscRunes(v.Text, 20),
				vname, lname, mask, v.Version, v.Level, v.Mask)
			continue
		}
		if len(m) != len(v.Rows) {
			t.Errorf("vector %d: %d rows, want %d", i, len(m), len(v.Rows))
			continue
		}
		for r, row := range m {
			var bits strings.Builder
			pad := (4 - len(row)%4) % 4
			for k := 0; k < pad; k++ {
				bits.WriteByte('0')
			}
			for _, b := range row {
				bits.WriteByte('0' + b)
			}
			var hexRow strings.Builder
			s := bits.String()
			for k := 0; k < len(s); k += 4 {
				n := 0
				for _, c := range s[k : k+4] {
					n = n*2 + int(c-'0')
				}
				fmt.Fprintf(&hexRow, "%x", n)
			}
			if hexRow.String() != v.Rows[r] {
				t.Errorf("vector %d (%q...): row %d differs", i, miscRunes(v.Text, 20), r)
				break
			}
		}
	}
	if !versions[miscVerM2] || !versions[miscVerM4] || !versions[40] || !versions[7] {
		t.Errorf("vectors do not cover micro, version-info and v40 symbols: %v", versions)
	}
}
