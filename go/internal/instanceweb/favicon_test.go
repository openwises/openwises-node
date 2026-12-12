package instanceweb

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFaviconServed(t *testing.T) {
	g := loadGolden(t)
	a, _ := goldenApp(t, g, "base")
	a.Fallback = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("/favicon.ico went to the fallback") })
	for _, m := range []string{"GET", "HEAD"} {
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest(m, "https://node.example.invalid/favicon.ico", nil))
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/x-icon" {
			t.Fatalf("%s: status %d type %q", m, rec.Code, rec.Header().Get("Content-Type"))
		}
		if m == "GET" {
			sum := sha256.Sum256(rec.Body.Bytes())
			if hex.EncodeToString(sum[:]) != "80bdcebc6d2fff4c8a3ded528710c37f2bcbb7f6498fa05ff1f94856bf76a174" || !bytes.HasPrefix(rec.Body.Bytes(), []byte{0, 0, 1, 0}) {
				t.Fatal("favicon is not the central site's icon")
			}
		}
	}
}
