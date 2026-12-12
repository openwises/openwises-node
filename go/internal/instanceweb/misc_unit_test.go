package instanceweb

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
	"time"
)

// Multi-range downloads use a random boundary (secrets.token_hex(13) in
// Starlette), so they are checked structurally instead of by golden bytes.
func TestMiscFileMultiRange(t *testing.T) {
	g := loadGoldenFile(t, "golden_misc.json")
	a, _ := goldenApp(t, g, "misc_vendor")
	t.Cleanup(func() { UsrForget(a); MiscForget(a) })
	pkg := filepath.Join(t.TempDir(), "p.zip")
	os.WriteFile(pkg, []byte("0123456789abcdef"), 0o600)
	mt := time.Unix(g.T0, 0)
	os.Chtimes(pkg, mt, mt)
	if _, err := a.Store.DB.Exec("INSERT INTO distributions(id,order_id,buyer_name,delivery_mode,package_path,download_token,status,expires_at,created_at)"+
		" VALUES(1,'o1','b','package',?,'t1','active',?,1)", pkg, g.T0+60); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "https://node.example.invalid/dl/t1", nil)
	req.Header.Set("Range", "bytes=8-9, 0-1, 1-2")
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != 206 {
		t.Fatalf("status %d", rec.Code)
	}
	ct := rec.Header().Get("Content-Type")
	m := regexp.MustCompile(`^multipart/byteranges; boundary=([0-9a-f]{26})$`).FindStringSubmatch(ct)
	if m == nil {
		t.Fatalf("content-type %q", ct)
	}
	b := m[1]
	want := "--" + b + "\r\nContent-Type: application/zip\r\nContent-Range: bytes 0-2/16\r\n\r\n012\r\n" +
		"--" + b + "\r\nContent-Type: application/zip\r\nContent-Range: bytes 8-9/16\r\n\r\n89\r\n--" + b + "--"
	if rec.Body.String() != want {
		t.Errorf("body %q\nwant %q", rec.Body.String(), want)
	}
	if rec.Header().Get("Content-Length") != strconv.Itoa(len(want)) {
		t.Errorf("content-length %s, body %d", rec.Header().Get("Content-Length"), len(want))
	}
}

func TestMiscSetupScriptDefaultPath(t *testing.T) {
	a := &App{StaticDir: filepath.Join("/srv", "release", "platform", "app", "static")}
	t.Cleanup(func() { MiscForget(a) })
	if got := a.miscSetupScriptPath(); got != filepath.Join("/srv", "release", "platform", "scripts", "server-setup.sh") {
		t.Errorf("default path %q", got)
	}
	MiscSetSetupScript(a, "/x/y.sh")
	if got := a.miscSetupScriptPath(); got != "/x/y.sh" {
		t.Errorf("override %q", got)
	}
}
